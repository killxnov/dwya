-- Candidate only: terms acceptance is neither age assurance nor guardian authority.
-- Existing accounts are not assigned invented consent, all new admissions start closed.
begin;
create table dwya_identity.signup_terms_policy(
 singleton boolean primary key default true check(singleton),
 release_enabled boolean not null default false,
 terms_version text check(terms_version ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'),
 terms_source_hash text check(terms_source_hash ~ '^[0-9a-f]{64}$'),
 legal_reviewed_at timestamptz,
 child_protections_reviewed_at timestamptz,
 operational_reviewed_at timestamptz,
 check(not release_enabled or (terms_version is not null and terms_source_hash is not null
   and legal_reviewed_at is not null and child_protections_reviewed_at is not null and operational_reviewed_at is not null))
);
insert into dwya_identity.signup_terms_policy(singleton) values(true);
alter table dwya_identity.signup_terms_policy enable row level security;
revoke all on table dwya_identity.signup_terms_policy from public,anon,authenticated,service_role;
-- Each accepted terms version permanently identifies one source hash.
create table dwya_identity.signup_terms_versions(
 version text primary key check(version ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'),
 source_hash text not null check(source_hash ~ '^[0-9a-f]{64}$'),
 registered_at timestamptz not null default clock_timestamp()
);
alter table dwya_identity.signup_terms_versions enable row level security;
revoke all on dwya_identity.signup_terms_versions from public,anon,authenticated,service_role;
create function dwya_identity.guard_signup_terms_version() returns trigger
 language plpgsql security definer set search_path='' as $$
 begin
  if new.terms_version is null or new.terms_source_hash is null then return new;end if;
  insert into dwya_identity.signup_terms_versions(version,source_hash) values(new.terms_version,new.terms_source_hash) on conflict(version) do nothing;
  if not exists(select 1 from dwya_identity.signup_terms_versions where version=new.terms_version and source_hash=new.terms_source_hash) then
   raise exception 'Terms version already bound to different source' using errcode='23514';
  end if;
  return new;
 end $$;
revoke all on function dwya_identity.guard_signup_terms_version() from public,anon,authenticated,service_role;
create trigger signup_terms_version_guard before insert or update on dwya_identity.signup_terms_policy
 for each row execute function dwya_identity.guard_signup_terms_version();

alter table dwya_identity.signup_intents add column terms_version text, add column terms_source_hash text, add column terms_accepted_at timestamptz,
 add constraint signup_intent_terms_coherent check((terms_version is null and terms_source_hash is null and terms_accepted_at is null) or
 (terms_version is not null and terms_version ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' and terms_source_hash is not null and terms_source_hash ~ '^[0-9a-f]{64}$' and terms_accepted_at is not null));
alter table dwya_identity.accounts add column terms_version text, add column terms_source_hash text, add column terms_accepted_at timestamptz,
 add constraint account_terms_coherent check((terms_version is null and terms_source_hash is null and terms_accepted_at is null) or
 (terms_version is not null and terms_version ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' and terms_source_hash is not null and terms_source_hash ~ '^[0-9a-f]{64}$' and terms_accepted_at is not null));
create function dwya_identity.signup_terms_match(p_version text,p_hash text) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from dwya_identity.signup_terms_policy where singleton and release_enabled
  and terms_version=p_version and terms_source_hash=p_hash
  and legal_reviewed_at<=now() and child_protections_reviewed_at<=now() and operational_reviewed_at<=now())
$$;
revoke all on function dwya_identity.signup_terms_match(text,text) from public,anon,authenticated,service_role;
create function public.dwya_signup_terms() returns jsonb language sql stable security definer set search_path='' as $$
 select (select jsonb_build_object('version',terms_version,'sourceHash',terms_source_hash)
 from dwya_identity.signup_terms_policy where singleton and dwya_identity.signup_terms_match(terms_version,terms_source_hash))
$$;
revoke all on function public.dwya_signup_terms() from public,anon,authenticated;
grant execute on function public.dwya_signup_terms() to service_role;
-- Explicitly close old 3-argument path, even for an outdated BFF.
create or replace function dwya_identity.create_signup_intent(p_email text,p_username text,p_proof text) returns boolean
language sql security definer set search_path='' as $$select false$$;
create or replace function public.dwya_create_signup_intent(p_email text,p_username text,p_proof text) returns boolean
language sql security invoker set search_path='' as $$ select false $$;
revoke all on function dwya_identity.create_signup_intent(text,text,text),public.dwya_create_signup_intent(text,text,text) from public,anon,authenticated,service_role;
create or replace function dwya_identity.create_signup_intent(p_email text,p_username text,p_proof text,p_terms_version text,p_terms_hash text) returns boolean
language plpgsql security definer set search_path='' as $$
declare email_key text; proof_key text;
begin
 perform 1 from dwya_identity.signup_terms_policy where singleton for share;
 if not dwya_identity.signup_terms_match(p_terms_version,p_terms_hash) then return false;end if;
 if not dwya_identity.valid_username(p_username) or p_email is null or char_length(p_email)>254
   or p_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
   or p_proof is null or p_proof !~ '^[a-f0-9]{64}$' then return false; end if;
 email_key:=dwya_identity.hash_text(lower(trim(p_email))); proof_key:=dwya_identity.hash_text(p_proof);
 perform dwya_identity.lock_name(p_username);
 delete from dwya_identity.signup_intents where attempted_owner is null and expires_at<=now() and
   (username=p_username or email_hash=email_key or proof_hash=proof_key);
 if not dwya_identity.name_available_to(p_username,null) then return false; end if;
 insert into dwya_identity.signup_intents(proof_hash,email_hash,username,expires_at,terms_version,terms_source_hash,terms_accepted_at)
 values(proof_key,email_key,p_username,now()+interval '10 minutes',p_terms_version,p_terms_hash,clock_timestamp()) on conflict do nothing;
 return found;
end $$;
create or replace function dwya_identity.before_user_created(event jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare candidate_email text; proof text; candidate_owner uuid;
begin
 perform 1 from dwya_identity.signup_terms_policy where singleton for share;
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
   and terms_accepted_at is not null and dwya_identity.signup_terms_match(terms_version,terms_source_hash);
 if not found then return jsonb_build_object('error',jsonb_build_object('http_code',403,'message','Registration unavailable')); end if;
 return '{}'::jsonb;
end $$;
create or replace function dwya_identity.initialize_account(p_owner uuid,p_username text,p_email text,p_proof text,p_draft jsonb)
returns boolean language plpgsql security definer set search_path='' as $$
declare candidate dwya_identity.signup_intents%rowtype;
begin
 perform 1 from dwya_identity.signup_terms_policy where singleton for share;
 if p_owner is null or p_proof is null or p_proof !~ '^[a-f0-9]{64}$' or not dwya_identity.valid_username(p_username) then return false; end if;
 perform dwya_identity.lock_name(p_username);
 select * into candidate from dwya_identity.signup_intents where proof_hash=dwya_identity.hash_text(p_proof)
    and email_hash=dwya_identity.hash_text(lower(trim(p_email))) and username=p_username
    and attempted_owner=p_owner and attempted_at is not null for update;
 if not found or candidate.terms_accepted_at is null or not dwya_identity.signup_terms_match(candidate.terms_version,candidate.terms_source_hash) then return false; end if;
 if not exists(select 1 from auth.users u where u.id=p_owner and lower(u.email)=lower(trim(p_email))
  and u.raw_user_meta_data->>'dwya_signup_proof'=p_proof and not coalesce(u.is_anonymous,false)
  and u.deleted_at is null) then return false; end if;
 if exists(select 1 from dwya_identity.accounts where owner_id=p_owner) then return false; end if;
 if p_draft->>'username' is distinct from p_username or not dwya_identity.validate_draft(p_owner,p_draft,null) then return false; end if;
 if exists(select 1 from dwya_identity.name_claims where username=p_username) then return false; end if;
 insert into dwya_identity.accounts(owner_id,username,terms_version,terms_source_hash,terms_accepted_at) values(p_owner,p_username,candidate.terms_version,candidate.terms_source_hash,candidate.terms_accepted_at);
 insert into dwya_identity.name_claims(username,owner_id) values(p_username,p_owner);
 insert into public.profile_drafts(owner_id,draft) values(p_owner,p_draft);
 delete from dwya_identity.signup_intents where proof_hash=candidate.proof_hash;
 return true;
exception when unique_violation then return false;
end $$;
create function public.dwya_create_signup_intent(p_email text,p_username text,p_proof text,p_terms_version text,p_terms_hash text) returns boolean
language sql security invoker set search_path='' as $$select dwya_identity.create_signup_intent(p_email,p_username,p_proof,p_terms_version,p_terms_hash)$$;
revoke all on function dwya_identity.create_signup_intent(text,text,text,text,text),public.dwya_create_signup_intent(text,text,text,text,text) from public,anon,authenticated;
grant execute on function dwya_identity.create_signup_intent(text,text,text,text,text),public.dwya_create_signup_intent(text,text,text,text,text) to service_role;
commit;
