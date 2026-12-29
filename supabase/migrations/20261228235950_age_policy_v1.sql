-- DWYA candidate age policy. Additive, service role RPC only; never infers ages.
-- Keep existing publication snapshots unchanged, pending private individual review.
-- Enablement requires separate legal/technical approval and owner-only change.
begin;
create table dwya_identity.age_policy (
 singleton boolean primary key default true check(singleton),
 policy_version text not null check(policy_version='dwya-16plus-v1'),
 release_enabled boolean not null default false
);
insert into dwya_identity.age_policy(singleton,policy_version,release_enabled)
 values(true,'dwya-16plus-v1',false);
alter table dwya_identity.age_policy enable row level security;
revoke all on table dwya_identity.age_policy from public,anon,authenticated,service_role;
alter table dwya_identity.accounts
 add column age_band text not null default 'unknown',
 add column age_method text,
 add column age_policy_version text,
 add column age_declared_at timestamptz,
 add column age_review_needed boolean not null default true,
 add column safety_review_required boolean not null default false,
 add constraint accounts_safety_review_unknown check(not safety_review_required or age_band='unknown'),
 add constraint accounts_age_policy_coherent check(
  (age_band='unknown' and age_method is null and age_policy_version is null and age_declared_at is null and age_review_needed)
  or (age_band in ('age16','age17','adult') and age_method is not null and age_method='self_declared'
      and age_policy_version is not null and age_policy_version='dwya-16plus-v1' and age_declared_at is not null
      and (age_band='adult' or age_review_needed)));
alter table dwya_identity.signup_intents
 add column age_band text,
 add column age_method text,
 add column age_policy_version text,
 add column age_declared_at timestamptz,
 add constraint signup_age_policy_coherent check(
  (age_band is null and age_method is null and age_policy_version is null and age_declared_at is null)
  or (age_band is not null and age_band in ('age16','age17','adult')
      and age_method is not null and age_method='self_declared'
      and age_policy_version is not null and age_policy_version='dwya-16plus-v1' and age_declared_at is not null));
-- Old pending intents are retained but cannot enter or complete the new policy gate.
create function dwya_identity.age_admission_enabled() returns boolean
 language sql stable security definer set search_path='' as $$
 select coalesce((select release_enabled and policy_version='dwya-16plus-v1' from dwya_identity.age_policy where singleton),false)
$$;
create function dwya_identity.age_input_ok(p_band text,p_version text) returns boolean
 language sql stable security definer set search_path='' as $$
 select coalesce(p_band in ('age16','age17','adult') and p_version='dwya-16plus-v1' and dwya_identity.age_admission_enabled(),false)
$$;
create function dwya_identity.publication_eligible(p_owner uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select dwya_identity.owner_ready(p_owner) and dwya_identity.age_admission_enabled() and exists(
  select 1 from dwya_identity.accounts a
   where a.owner_id=p_owner and a.age_band='adult' and a.age_policy_version='dwya-16plus-v1' and not a.age_review_needed)
$$;
create function dwya_identity.get_age_status(p_owner uuid) returns jsonb
 language sql stable security definer set search_path='' as $$
 select jsonb_build_object('ageBand',age_band,'declarationVersion',age_policy_version,
  'reviewNeeded',age_review_needed,'safetyReviewRequired',safety_review_required,'publicationAllowed',dwya_identity.publication_eligible(p_owner))
 from dwya_identity.accounts where owner_id=p_owner and dwya_identity.owner_ready(p_owner)
$$;
create function dwya_identity.classify_age(p_owner uuid,p_age_band text,p_policy_version text) returns boolean
 language plpgsql security definer set search_path='' as $$
 begin
  if not dwya_identity.age_input_ok(p_age_band,p_policy_version) or not dwya_identity.lock_ready(p_owner) then return false; end if;
  update dwya_identity.accounts set age_band=p_age_band,age_method='self_declared',
    age_policy_version=p_policy_version,age_declared_at=clock_timestamp()
  where owner_id=p_owner and age_band='unknown' and not safety_review_required;
  -- Explicitly preserve legacy review requirement. No automatic public eligibility.
  return found;
 end $$;
create function dwya_identity.flag_safety_review(p_owner uuid,p_policy_version text) returns boolean
 language plpgsql security definer set search_path='' as $$
 begin
  if p_policy_version is distinct from 'dwya-16plus-v1' or not dwya_identity.lock_ready(p_owner) then return false; end if;
  -- Existing authenticated UNKNOWN only. No age band, DOB or report text is retained.
  update dwya_identity.accounts set safety_review_required=true
   where owner_id=p_owner and age_band='unknown';
  return found;
 end $$;
create function public.dwya_flag_safety_review(p_owner uuid,p_policy_version text) returns boolean
 language sql security invoker set search_path='' as $$ select dwya_identity.flag_safety_review(p_owner,p_policy_version) $$;
revoke all on function dwya_identity.flag_safety_review(uuid,text),public.dwya_flag_safety_review(uuid,text) from public,anon,authenticated;
grant execute on function dwya_identity.flag_safety_review(uuid,text),public.dwya_flag_safety_review(uuid,text) to service_role;
drop function public.dwya_create_signup_intent(text,text,text);
drop function dwya_identity.create_signup_intent(text,text,text);


create function dwya_identity.create_signup_intent(p_email text,p_username text,p_proof text,p_age_band text,p_policy_version text) returns boolean
language plpgsql security definer set search_path='' as $$
declare email_key text; proof_key text;
begin
 if not dwya_identity.age_input_ok(p_age_band,p_policy_version) or not dwya_identity.valid_username(p_username) or p_email is null or char_length(p_email)>254
   or p_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
   or p_proof is null or p_proof !~ '^[a-f0-9]{64}$' then return false; end if;
 email_key:=dwya_identity.hash_text(lower(trim(p_email))); proof_key:=dwya_identity.hash_text(p_proof);
 perform dwya_identity.lock_name(p_username);
 delete from dwya_identity.signup_intents where attempted_owner is null and expires_at<=now() and
   (username=p_username or email_hash=email_key or proof_hash=proof_key);
 if not dwya_identity.name_available_to(p_username,null) then return false; end if;
 insert into dwya_identity.signup_intents(proof_hash,email_hash,username,expires_at,age_band,age_method,age_policy_version,age_declared_at)
 values(proof_key,email_key,p_username,now()+interval '10 minutes',p_age_band,'self_declared',p_policy_version,clock_timestamp()) on conflict do nothing;
 return found;
end $$;

create or replace function dwya_identity.before_user_created(event jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare candidate_email text; proof text; candidate_owner uuid;
begin
 candidate_email:=lower(event->'user'->>'email');
 proof:=coalesce(event->'user'->'user_metadata'->>'dwya_signup_proof',event->'user'->'raw_user_meta_data'->>'dwya_signup_proof');
 begin candidate_owner:=(event->'user'->>'id')::uuid; exception when invalid_text_representation then candidate_owner:=null; end;
 if candidate_email is null or proof is null or proof !~ '^[a-f0-9]{64}$' or candidate_owner is null then
  return jsonb_build_object('error',jsonb_build_object('http_code',403,'message','Registration unavailable'));
 end if;
 update dwya_identity.signup_intents set attempted_owner=candidate_owner,attempted_at=clock_timestamp(),
 expires_at=clock_timestamp()+interval '24 hours'
 where proof_hash=dwya_identity.hash_text(proof) and email_hash=dwya_identity.hash_text(candidate_email)
   and expires_at>now() and attempted_owner is null
   and dwya_identity.age_input_ok(age_band,age_policy_version) and age_method='self_declared' and age_declared_at is not null;
 if not found then return jsonb_build_object('error',jsonb_build_object('http_code',403,'message','Registration unavailable')); end if;
 return '{}'::jsonb;
end $$;

create or replace function dwya_identity.initialize_account(p_owner uuid,p_username text,p_email text,p_proof text,p_draft jsonb)
returns boolean language plpgsql security definer set search_path='' as $$
declare candidate dwya_identity.signup_intents%rowtype;
begin
 if p_owner is null or p_proof is null or p_proof !~ '^[a-f0-9]{64}$' or not dwya_identity.valid_username(p_username) then return false; end if;
 perform dwya_identity.lock_name(p_username);
 select * into candidate from dwya_identity.signup_intents where proof_hash=dwya_identity.hash_text(p_proof)
    and email_hash=dwya_identity.hash_text(lower(trim(p_email))) and username=p_username
    and attempted_owner=p_owner and attempted_at is not null for update;
 if not found or not dwya_identity.age_input_ok(candidate.age_band,candidate.age_policy_version) or candidate.age_method is distinct from 'self_declared' or candidate.age_declared_at is null then return false; end if;
 if not exists(select 1 from auth.users u where u.id=p_owner and lower(u.email)=lower(trim(p_email))
  and u.raw_user_meta_data->>'dwya_signup_proof'=p_proof and not coalesce(u.is_anonymous,false)
  and u.deleted_at is null) then return false; end if;
 if exists(select 1 from dwya_identity.accounts where owner_id=p_owner) then return false; end if;
 if p_draft->>'username' is distinct from p_username or not dwya_identity.validate_draft(p_owner,p_draft,null) then return false; end if;
 if exists(select 1 from dwya_identity.name_claims where username=p_username) then return false; end if;
 if candidate.age_band in ('age16','age17') and coalesce(p_draft->>'location','')<>'' then return false; end if;
 insert into dwya_identity.accounts(owner_id,username,age_band,age_method,age_policy_version,age_declared_at,age_review_needed)
 values(p_owner,p_username,candidate.age_band,candidate.age_method,candidate.age_policy_version,candidate.age_declared_at,candidate.age_band<>'adult');
 insert into dwya_identity.name_claims(username,owner_id) values(p_username,p_owner);
 insert into public.profile_drafts(owner_id,draft) values(p_owner,p_draft);
 delete from dwya_identity.signup_intents where proof_hash=candidate.proof_hash;
 return true;
exception when unique_violation then return false;
end $$;

create or replace function dwya_identity.login_email(p_username text) returns text
language sql stable security definer set search_path='' as $$
 select u.email::text from dwya_identity.accounts a join auth.users u on u.id=a.owner_id
 where a.username=p_username and u.email_confirmed_at is not null
  and u.deleted_at is null and not coalesce(u.is_anonymous,false)
  -- still return the login email for pending deletion: re-auth to complete deletion only.
 union all
 select u.email::text from dwya_identity.signup_intents i join auth.users u on u.id=i.attempted_owner
 where i.username=p_username and i.attempted_at is not null and u.email_confirmed_at is not null
  and u.deleted_at is null and not coalesce(u.is_anonymous,false)
  and i.email_hash=dwya_identity.hash_text(lower(u.email))
  and i.proof_hash=dwya_identity.hash_text(u.raw_user_meta_data->>'dwya_signup_proof')
  and dwya_identity.age_input_ok(i.age_band,i.age_policy_version) and i.age_declared_at is not null
  and not exists(select 1 from dwya_identity.accounts a where a.owner_id=u.id or a.username=p_username)
 limit 1
$$;

create or replace function dwya_identity.pending_signup(p_owner uuid) returns jsonb
language sql stable security definer set search_path='' as $$
 select jsonb_build_object('username',i.username,'email',lower(u.email),'proof',u.raw_user_meta_data->>'dwya_signup_proof')
 from auth.users u join dwya_identity.signup_intents i
  on i.proof_hash=dwya_identity.hash_text(u.raw_user_meta_data->>'dwya_signup_proof')
  and i.email_hash=dwya_identity.hash_text(lower(u.email))
 where u.id=p_owner and u.email_confirmed_at is not null and u.deleted_at is null and not coalesce(u.is_anonymous,false)
 and i.attempted_owner=p_owner and i.attempted_at is not null
 and dwya_identity.age_input_ok(i.age_band,i.age_policy_version) and i.age_declared_at is not null
 and not exists(select 1 from dwya_identity.accounts a where a.owner_id=p_owner)
$$;

create or replace function dwya_identity.review_signup_candidates(p_limit integer) returns jsonb
language sql stable security definer set search_path='' as $$
 select case when p_limit is null or p_limit not between 1 and 100 then '[]'::jsonb else
 coalesce((select jsonb_agg(jsonb_build_object('owner_id',c.attempted_owner,'state',c.state,'expired',c.expired))
 from (select i.attempted_owner, i.expires_at<=now() expired,
  case when a.owner_id is not null or exists(select 1 from public.profile_drafts d where d.owner_id=i.attempted_owner)
       or exists(select 1 from public.profiles p where p.owner_id=i.attempted_owner) then 'provisioned-hold'
   when u.id is null then 'missing-auth'
   when u.deleted_at is not null or coalesce(u.is_anonymous,false)
     or i.email_hash is distinct from dwya_identity.hash_text(lower(u.email))
     or i.proof_hash is distinct from dwya_identity.hash_text(u.raw_user_meta_data->>'dwya_signup_proof') then 'mismatch-hold'
   when i.age_band is null or i.age_declared_at is null or i.age_policy_version is distinct from 'dwya-16plus-v1' then 'mismatch-hold'
   when u.email_confirmed_at is null then 'unconfirmed-hold'
   else 'confirmed-reconcile' end state
 from dwya_identity.signup_intents i left join auth.users u on u.id=i.attempted_owner
 left join dwya_identity.accounts a on a.owner_id=i.attempted_owner
 where i.attempted_owner is not null order by i.attempted_at limit p_limit) c),'[]'::jsonb) end
$$;

create or replace function dwya_identity.save_draft(p_owner uuid,p_draft jsonb) returns uuid
language plpgsql security definer set search_path='' as $$
declare old_username text; old_location text; proposed text; revision uuid:=pg_catalog.gen_random_uuid();
begin
 if not dwya_identity.lock_ready(p_owner) then return null; end if;
 select draft->>'username',draft->>'location' into old_username,old_location from public.profile_drafts where owner_id=p_owner for update;
 if not found or not dwya_identity.validate_draft(p_owner,p_draft,old_username) then return null; end if;
 if exists(select 1 from dwya_identity.accounts a where a.owner_id=p_owner and a.age_band in ('unknown','age16','age17'))
   and coalesce(p_draft->>'location','')<>'' and p_draft->>'location' is distinct from old_location then return null; end if;
 proposed:=p_draft->>'username';
 if not dwya_identity.name_available_to(proposed,p_owner) then raise exception 'Username already reserved' using errcode='23505'; end if;
 update public.profile_drafts set draft=p_draft,updated_at=now(),draft_revision=revision where owner_id=p_owner;
 return case when found then revision else null end;
end $$;

create or replace function dwya_identity.publish_profile(p_owner uuid,p_revision uuid) returns timestamptz
language plpgsql security definer set search_path='' as $$
declare current_revision uuid; d jsonb; payload jsonb; li jsonb; links jsonb:='[]'::jsonb; new_name text; stamp timestamptz:=now();
begin
 if not dwya_identity.lock_ready(p_owner) or not dwya_identity.publication_eligible(p_owner) then return null; end if;
 select draft,draft_revision into d,current_revision from public.profile_drafts where owner_id=p_owner for update;
 if not found or p_revision is distinct from current_revision then raise exception 'Draft changed' using errcode='40001'; end if;
 if not dwya_identity.validate_draft(p_owner,d,d->>'username') then
  raise exception 'Invalid draft' using errcode='23514';
 end if;
 new_name:=d->>'username';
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
 -- Free only this owner's old published claim, but never their immutable login claim.
 delete from dwya_identity.name_claims c where c.owner_id=p_owner and c.username<>new_name
   and not exists(select 1 from dwya_identity.accounts a where a.owner_id=p_owner and a.username=c.username);
 -- Keep draft's private URL paths; publish projection contains only mediated public URLs.
 update public.profile_drafts set updated_at=stamp where owner_id=p_owner;
 return stamp;
end $$;

create or replace function dwya_identity.media_to_publish(p_owner uuid,p_revision uuid) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare answer jsonb; current_revision uuid;
begin
 if not dwya_identity.publication_eligible(p_owner) then return null; end if;
 select draft_revision into current_revision from public.profile_drafts where owner_id=p_owner;
 if not found or p_revision is distinct from current_revision then raise exception 'Draft changed' using errcode='40001'; end if;
 select coalesce(jsonb_agg(distinct m.name),'[]'::jsonb) into answer
 from public.profile_drafts d cross join lateral dwya_identity.image_refs(d.draft,true) i
 join dwya_identity.media_ledger m on (m.name=substr(i,length('/api/profile-settings/media/')+1) or m.parent_name=substr(i,length('/api/profile-settings/media/')+1))
 where d.owner_id=p_owner and d.draft_revision=p_revision and m.owner_id=p_owner and m.state='staged' and i like '/api/profile-settings/media/%';
 return answer;
end $$;

create or replace function dwya_identity.promote_media(p_owner uuid,p_name text,p_revision uuid) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) or not dwya_identity.lock_ready(p_owner) or not dwya_identity.publication_eligible(p_owner) then return false; end if;
 if not exists(select 1 from public.profile_drafts where owner_id=p_owner and draft_revision=p_revision) then raise exception 'Draft changed' using errcode='40001'; end if;
 update dwya_identity.media_ledger m set state='promoted',changed_at=now()
 where m.owner_id=p_owner and m.name=p_name and m.state in ('staged','promoted')
  and exists(select 1 from storage.objects o where o.bucket_id='profile-images-staging'
    and o.name=p_name and dwya_identity.object_size(o.metadata)=m.size_bytes)
  and exists(select 1 from storage.objects o where o.bucket_id='profile-images'
    and o.name=p_name and dwya_identity.object_size(o.metadata)=m.size_bytes)
  and exists(select 1 from public.profile_drafts d cross join lateral dwya_identity.image_refs(d.draft,true) i
    where d.owner_id=p_owner and i='/api/profile-settings/media/'||coalesce(m.parent_name,m.name));
 return found;
end $$;

create function public.dwya_age_admission_enabled() returns boolean
 language sql security invoker set search_path='' as $$ select dwya_identity.age_admission_enabled() $$;
create function public.dwya_get_age_status(p_owner uuid) returns jsonb
 language sql security invoker set search_path='' as $$ select dwya_identity.get_age_status(p_owner) $$;
create function public.dwya_classify_age(p_owner uuid,p_age_band text,p_policy_version text) returns boolean
 language sql security invoker set search_path='' as $$ select dwya_identity.classify_age(p_owner,p_age_band,p_policy_version) $$;
create function public.dwya_create_signup_intent(p_email text,p_username text,p_proof text,p_age_band text,p_policy_version text) returns boolean
 language sql security invoker set search_path='' as $$ select dwya_identity.create_signup_intent(p_email,p_username,p_proof,p_age_band,p_policy_version) $$;
revoke all on function dwya_identity.age_input_ok(text,text),dwya_identity.publication_eligible(uuid) from public,anon,authenticated,service_role;
revoke all on function dwya_identity.age_admission_enabled(),dwya_identity.get_age_status(uuid),dwya_identity.classify_age(uuid,text,text),dwya_identity.create_signup_intent(text,text,text,text,text) from public,anon,authenticated;
grant execute on function dwya_identity.age_admission_enabled(),dwya_identity.get_age_status(uuid),dwya_identity.classify_age(uuid,text,text),dwya_identity.create_signup_intent(text,text,text,text,text) to service_role;
revoke all on function public.dwya_age_admission_enabled(),public.dwya_get_age_status(uuid),public.dwya_classify_age(uuid,text,text),public.dwya_create_signup_intent(text,text,text,text,text) from public,anon,authenticated;
grant execute on function public.dwya_age_admission_enabled(),public.dwya_get_age_status(uuid),public.dwya_classify_age(uuid,text,text),public.dwya_create_signup_intent(text,text,text,text,text) to service_role;
commit;
