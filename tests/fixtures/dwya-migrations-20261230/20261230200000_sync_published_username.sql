-- Candidate only: published handle is the canonical username for authentication.
-- Requires coordinated maintenance (native Auth/Data API/BFF writes stopped).
-- No fallback alias, no Auth UUID/email/credentials updates, no draft-driven rename.
begin;
-- Reconciliation is transactional and deterministic; refuse concurrent writer drift.
lock table dwya_identity.accounts,public.profiles,dwya_identity.name_claims,
 dwya_identity.signup_intents in share row exclusive mode;
do $$
declare blocked bigint;
begin
 -- An invalid/ambiguous mismatch must not be repaired silently.
 -- The profile username and its published snapshot must agree, authenticated owner
 -- must be eligible, both login and public claims must belong to the same owner.
 select count(*) into blocked from public.profiles p
 join dwya_identity.accounts a on a.owner_id=p.owner_id
 where p.username is distinct from a.username and (
  not dwya_identity.valid_username(p.username)
  or p.published->>'username' is distinct from p.username
  or not dwya_identity.owner_ready(a.owner_id)
  or not exists(select 1 from dwya_identity.name_claims c
                where c.username=p.username and c.owner_id=a.owner_id)
  or not exists(select 1 from dwya_identity.name_claims c
                where c.username=a.username and c.owner_id=a.owner_id)
  or not dwya_identity.name_available_to(p.username,a.owner_id)
  or exists(select 1 from dwya_identity.accounts other
            where other.username=p.username and other.owner_id<>a.owner_id)
 );
 if blocked>0 then
  raise exception 'Canonical username reconciliation blocked: % ambiguous or ineligible owner(s)',blocked;
 end if;
 -- Existing reservations are not removed. Drafts, profiles, publication revisions,
 -- UUID, auth email, session state and other account metadata remain unchanged.
 update dwya_identity.accounts a set username=p.username
 from public.profiles p where p.owner_id=a.owner_id and a.username is distinct from p.username;
end $$;

create or replace function dwya_identity.publish_profile(p_owner uuid,p_revision uuid) returns timestamptz
language plpgsql security definer set search_path='' as $$
declare current_revision uuid; d jsonb; payload jsonb; li jsonb; links jsonb:='[]'::jsonb; new_name text; old_public text; old_login text; stamp timestamptz:=now();
begin
 if not dwya_identity.lock_ready(p_owner) or not dwya_identity.publication_allowed(p_owner) then return null; end if;
 select draft,draft_revision into d,current_revision from public.profile_drafts where owner_id=p_owner for update;
 if not found or p_revision is distinct from current_revision then raise exception 'Draft changed' using errcode='40001'; end if;
 if not dwya_identity.validate_draft(p_owner,d,d->>'username') then
  raise exception 'Invalid draft' using errcode='23514';
 end if;
 new_name:=d->>'username';
 select username into old_login from dwya_identity.accounts where owner_id=p_owner;
 select username into old_public from public.profiles where owner_id=p_owner;
 -- A legacy invalid username may remain unchanged, but may never become a new login name.
 if new_name is distinct from old_login and not dwya_identity.valid_username(new_name) then
  raise exception 'Invalid username' using errcode='23514';
 end if;
 if not dwya_identity.valid_username(new_name) and not exists(select 1 from public.profiles
   where owner_id=p_owner and username=new_name) and not exists(select 1 from dwya_identity.accounts
   where owner_id=p_owner and username=new_name) then raise exception 'Invalid username' using errcode='23514'; end if;
 perform dwya_identity.lock_name(new_name);
 if not dwya_identity.name_available_to(new_name,p_owner) then raise exception 'Username already reserved' using errcode='23505'; end if;
 insert into dwya_identity.name_claims(username,owner_id) values(new_name,p_owner) on conflict do nothing;
 if not exists(select 1 from dwya_identity.name_claims where username=new_name and owner_id=p_owner) then
  raise exception 'Username already reserved' using errcode='23505'; end if;
 payload:=jsonb_set(d,'{avatar}',to_jsonb(dwya_identity.public_image_ref(p_owner,d->>'avatar')));
 payload:=jsonb_set(payload,'{appearance,banner}',to_jsonb(dwya_identity.public_image_ref(p_owner,d->'appearance'->>'banner')));
 payload:=jsonb_set(payload,'{seo,image}',to_jsonb(dwya_identity.public_image_ref(p_owner,d->'seo'->>'image')));
 for li in select value from jsonb_array_elements(d->'links') where value->>'visible'='true' loop
  links:=links||jsonb_build_array(jsonb_set(li,'{customIcon}',to_jsonb(dwya_identity.public_image_ref(p_owner,li->>'customIcon'))));
 end loop;
 payload:=jsonb_set(payload,'{links}',links);
 insert into public.profiles(owner_id,username,published,updated_at) values(p_owner,new_name,payload,stamp)
 on conflict(owner_id) do update set username=excluded.username,published=excluded.published,updated_at=stamp;
 -- Same owner UUID, email, credentials, sessions, deletion state and terms acceptance.
 -- Canonical login changes only once the exact validated draft has been published.
 update dwya_identity.accounts set username=new_name
 where owner_id=p_owner and username is distinct from new_name;
 -- Only previous public handle may be released; keep any separate legacy reservations.
 -- The row deletion and canonical claim are atomic; no old login alias is introduced.
 delete from dwya_identity.name_claims c where c.owner_id=p_owner
   and c.username=old_public and c.username<>new_name;
 -- Keep draft's private URL paths; publish projection contains only mediated public URLs.
 update public.profile_drafts set updated_at=stamp where owner_id=p_owner;
 return stamp;
end $$;
commit;
