-- 20261226221357_security_hardening_v1.sql sha256 5f9df8846ef20aff3fe74bc5635de9942d032f2db1aaa208b80e84c93b02a457
-- DWYA security hardening (local review only; deploy together with the new BFF).
-- Forward-only migration. Preflight existing name collisions; never rename or delete accounts.
-- Do not roll back privileges in production to the old permissive model: use an incident-safe
-- service-only compatibility release / restore rehearsed backup if deployment fails.


-- Existing managed Supabase storage tables stay managed. Change ONLY our named policies.
revoke all privileges on table public.profiles, public.profile_drafts from public, anon, authenticated;
revoke all privileges on function public.publish_profile() from public, anon, authenticated, service_role;
drop policy if exists "Owner publishes own profile" on public.profiles;
drop policy if exists "Owner updates own profile" on public.profiles;
drop policy if exists "Public profiles" on public.profiles;
drop policy if exists "Owner reads draft" on public.profile_drafts;
drop policy if exists "Owner edits draft" on public.profile_drafts;
drop policy if exists "Owner uploads image" on storage.objects;
drop policy if exists "Owner reads own images" on storage.objects;

-- Current creator is postgres on this project. Supabase-managed role defaults are provider-owned;
-- additionally disable automatic table exposure in dashboard as part of the production checklist.
alter default privileges in schema public revoke all on tables from anon, authenticated;
alter default privileges in schema public revoke all on sequences from anon, authenticated;
alter default privileges in schema public revoke execute on functions from anon, authenticated;
alter default privileges revoke execute on functions from public;
alter default privileges in schema dwya_identity revoke all on tables from anon, authenticated;
alter default privileges in schema dwya_identity revoke all on sequences from anon, authenticated;
alter default privileges in schema dwya_identity revoke execute on functions from anon, authenticated;

alter table dwya_identity.accounts add column deletion_pending boolean not null default false;
alter table dwya_identity.accounts add column sessions_valid_after timestamptz not null default '-infinity';
alter table public.profile_drafts add column draft_revision uuid not null default pg_catalog.gen_random_uuid();

create table dwya_identity.name_claims (
 username text primary key,
 owner_id uuid not null references dwya_identity.accounts(owner_id) on delete cascade
);
create index name_claims_owner_idx on dwya_identity.name_claims(owner_id);
do $$
begin
 if exists (select 1 from public.profiles p join dwya_identity.accounts a
    on p.username=a.username where p.owner_id<>a.owner_id) then
   raise exception 'Preflight: login and published username reservations conflict; resolve explicitly before migration';
 end if;
 if exists (select 1 from public.profiles p left join dwya_identity.accounts a using(owner_id)
     where a.owner_id is null) then
   raise exception 'Preflight: a published profile has no registered identity; reconcile before migration';
 end if;
 -- Newly reserved legal routes must not shadow existing user URLs.
 if exists (select 1 from public.profiles where username in ('privacidade','termos','recuperar-senha')) or
    exists (select 1 from dwya_identity.accounts where username in ('privacidade','termos','recuperar-senha')) then
   raise exception 'Preflight: reserved legal route conflicts with an existing username';
 end if;
end $$;
insert into dwya_identity.name_claims select username,owner_id from dwya_identity.accounts;
insert into dwya_identity.name_claims select username,owner_id from public.profiles on conflict do nothing;

create table dwya_identity.signup_intents (
 proof_hash text primary key,
 email_hash text not null unique,
 username text not null unique,
 expires_at timestamptz not null,
 attempted_owner uuid,
 attempted_at timestamptz,
 created_at timestamptz not null default now()
);
create index signup_intents_exp_idx on dwya_identity.signup_intents(expires_at);
create unique index signup_intents_attempted_owner_idx on dwya_identity.signup_intents(attempted_owner) where attempted_owner is not null;

create table dwya_identity.app_sessions (
 sid uuid primary key,
 provider_sid uuid not null,
 owner_id uuid not null references dwya_identity.accounts(owner_id) on delete cascade,
 created_at timestamptz not null default now(),
 last_seen_at timestamptz not null default clock_timestamp(),
 expires_at timestamptz not null,
 revoked_at timestamptz,
 check(expires_at>created_at and expires_at<=created_at+interval '1 hour')
);
create index app_sessions_owner_idx on dwya_identity.app_sessions(owner_id);
create index app_sessions_exp_idx on dwya_identity.app_sessions(expires_at);

create table dwya_identity.rate_windows (
 scope text not null,
 key_hash text not null,
 window_start timestamptz not null,
 window_seconds integer not null check(window_seconds between 1 and 2678400),
 expires_at timestamptz not null,
 attempts integer not null check(attempts between 1 and 1000000),
 primary key(scope,key_hash,window_start,window_seconds)
);
create index rate_windows_exp_idx on dwya_identity.rate_windows(expires_at);

create table dwya_identity.media_ledger (
 name text primary key,
 owner_id uuid not null references dwya_identity.accounts(owner_id) on delete cascade,
 size_bytes bigint not null check(size_bytes between 1 and 4194304),
 state text not null check(state in ('reserved','staged','promoted','gc_pending')),
 changed_at timestamptz not null default now()
);
create index media_ledger_owner_idx on dwya_identity.media_ledger(owner_id);
create index media_ledger_gc_idx on dwya_identity.media_ledger(changed_at);

create table dwya_identity.audit_events (
 id bigint generated always as identity primary key,
 owner_hash text,
 event text not null,
 outcome text not null,
 created_at timestamptz not null default now()
);
create index audit_events_created_idx on dwya_identity.audit_events(created_at);
-- A pending/deleted account must not silently reappear on a restore. Preserve this
-- separate pseudonymous ledger for 90 days; export it consistently with recovery policy.
create table dwya_identity.deletion_tombstones (
 owner_hash text primary key,
 requested_at timestamptz not null default now()
);

alter table dwya_identity.name_claims enable row level security;
alter table dwya_identity.signup_intents enable row level security;
alter table dwya_identity.app_sessions enable row level security;
alter table dwya_identity.rate_windows enable row level security;
alter table dwya_identity.media_ledger enable row level security;
alter table dwya_identity.audit_events enable row level security;
alter table dwya_identity.deletion_tombstones enable row level security;
revoke all on all tables in schema dwya_identity from public,anon,authenticated,service_role;
revoke all on all sequences in schema dwya_identity from public,anon,authenticated,service_role;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('profile-images-staging','profile-images-staging',false,4194304,array['image/webp']);

create function dwya_identity.hash_text(p_value text) returns text
language sql immutable strict set search_path='' as $$
 select pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_value,'UTF8')),'hex')
$$;

create function dwya_identity.valid_username(p_username text) returns boolean
language sql immutable set search_path='' as $$
 select coalesce(p_username collate "C" ~ '^[a-z0-9_.]{1,14}$' and p_username not in
   ('.','..','admin','gerenciar-site','api','media','assets','images','fonts','uploads',
    'login','signin','logout','signup','perfil','profile','favicon.svg','index.html',
    'robots.txt','sitemap.xml','privacidade','termos','recuperar-senha'),false)
$$;

-- Preserve existing names on edits, but enforce newly reserved names for new ownership.
create or replace function public.dwya_enforce_username_format() returns trigger
language plpgsql security invoker set search_path='' as $$
declare proposed text;
begin
 if tg_table_name='profile_drafts' then
  proposed:=new.draft->>'username';
  if tg_op='UPDATE' then
   if proposed is not distinct from old.draft->>'username' then return new; end if;
  end if;
 else
  proposed:=new.username;
  if tg_op='UPDATE' then
   if proposed is not distinct from old.username then return new; end if;
  elsif tg_table_name='profiles' then
   if exists(select 1 from public.profiles p where p.owner_id=new.owner_id and p.username=proposed) then return new; end if;
  end if;
 end if;
 if not dwya_identity.valid_username(proposed) then
   raise exception 'Invalid or reserved username' using errcode='23514';
 end if;
 return new;
end $$;
alter table public.profiles add constraint profiles_legal_routes_reserved check(lower(username) not in ('privacidade','termos','recuperar-senha'));
alter table dwya_identity.accounts add constraint accounts_legal_routes_reserved check(lower(username) not in ('privacidade','termos','recuperar-senha'));
-- Existing draft conflicts are left intact until corrected by its owner, without publishing.

create function dwya_identity.owner_ready(p_owner uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from dwya_identity.accounts a join auth.users u on u.id=a.owner_id
    where a.owner_id=p_owner and not a.deletion_pending and u.email_confirmed_at is not null
      and not coalesce(u.is_anonymous,false) and u.deleted_at is null
      and (u.banned_until is null or u.banned_until<=now()))
$$;

create function dwya_identity.lock_ready(p_owner uuid) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 perform 1 from dwya_identity.accounts where owner_id=p_owner for update;
 return dwya_identity.owner_ready(p_owner);
end $$;

create function dwya_identity.name_available_to(p_username text,p_owner uuid default null) returns boolean
language sql stable security definer set search_path='' as $$
 select not exists(select 1 from dwya_identity.name_claims c where c.username=p_username
     and c.owner_id is distinct from p_owner)
    and not exists(select 1 from dwya_identity.signup_intents i where i.username=p_username
     and (i.expires_at>now() or i.attempted_owner is not null) and (p_owner is null or i.attempted_owner is distinct from p_owner))
$$;

-- Namespace lock shared by signup and publish. Unique claims remain the final authority.
create function dwya_identity.lock_name(p_username text) returns void
language sql volatile set search_path='' as $$
 select pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:name:'||p_username,0))
$$;

-- Structural validation mirrors the BFF schema. Do not accept attacker-selected extra fields.
create function dwya_identity.text_ok(p_value jsonb,p_min integer,p_max integer) returns boolean
language sql immutable set search_path='' as $$
 select coalesce(jsonb_typeof(p_value)='string' and char_length(p_value#>>'{}') between p_min and p_max,false)
$$;
create function dwya_identity.num_ok(p_value jsonb,p_min numeric,p_max numeric) returns boolean
language plpgsql immutable set search_path='' as $$
begin
 if jsonb_typeof(p_value) is distinct from 'number' then return false; end if;
 return (p_value#>>'{}')::numeric between p_min and p_max;
end $$;
create function dwya_identity.bool_ok(p_value jsonb) returns boolean
language sql immutable set search_path='' as $$
 select coalesce(jsonb_typeof(p_value)='boolean',false)
$$;
create function dwya_identity.media_name_ok(p_owner uuid,p_name text) returns boolean
language sql immutable set search_path='' as $$
 select coalesce(p_owner is not null and p_name collate "C" ~ '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}\.webp$'
   and split_part(p_name,'/',1)=p_owner::text,false)
$$;
create function dwya_identity.image_ok(p_owner uuid,p_value jsonb) returns boolean
language plpgsql stable security definer set search_path='' as $$
declare v text; n text;
begin
 if not dwya_identity.text_ok(p_value,0,200) then return false; end if;
 v:=p_value#>>'{}';
 if v='' or v in ('/images/avatar.webp','/images/mountains.webp','/images/dwya-social.png') then return true; end if;
 if v like '/media/%' then
  n:=substr(v,length('/media/')+1);
  return dwya_identity.media_name_ok(p_owner,n) and exists(select 1 from storage.objects
   where bucket_id='profile-images' and name=n)
   and not exists(select 1 from dwya_identity.media_ledger where name=n and state='gc_pending');
 end if;
 if v like '/api/profile-settings/media/%' then
  n:=substr(v,length('/api/profile-settings/media/')+1);
  return dwya_identity.media_name_ok(p_owner,n) and exists(select 1 from dwya_identity.media_ledger
    where owner_id=p_owner and name=n and state in ('staged','promoted'))
    and exists(select 1 from storage.objects where bucket_id='profile-images-staging' and name=n);
 end if;
 return false;
end $$;

create function dwya_identity.validate_draft(p_owner uuid,p_payload jsonb,p_current_username text) returns boolean
language plpgsql stable security definer set search_path='' as $$
declare l jsonb; a jsonb; s jsonb; u text;
begin
 if jsonb_typeof(p_payload) is distinct from 'object' or octet_length(p_payload::text)>122880 then return false; end if;
 if not (p_payload ?& array['name','username','bio','role','location','available','availability','avatar','links','appearance','seo'])
    or exists(select 1 from jsonb_object_keys(p_payload) k where k not in ('name','username','bio','role','location','available','availability','avatar','links','appearance','seo')) then return false; end if;
 u:=p_payload->>'username';
 if not dwya_identity.text_ok(p_payload->'username',1,40) or
   not coalesce((dwya_identity.valid_username(u) or (u=p_current_username and u not in ('privacidade','termos','recuperar-senha'))),false) then return false; end if;
 if not (dwya_identity.text_ok(p_payload->'name',1,60) and dwya_identity.text_ok(p_payload->'bio',0,240)
  and dwya_identity.text_ok(p_payload->'role',0,80) and dwya_identity.text_ok(p_payload->'location',0,80)
  and dwya_identity.bool_ok(p_payload->'available') and dwya_identity.text_ok(p_payload->'availability',0,60)
  and dwya_identity.image_ok(p_owner,p_payload->'avatar')) then return false; end if;
 if jsonb_typeof(p_payload->'links') is distinct from 'array' then return false; end if;
 if jsonb_array_length(p_payload->'links')>30 then return false; end if;
 for l in select value from jsonb_array_elements(p_payload->'links') loop
  if jsonb_typeof(l) is distinct from 'object' then return false; end if;
  if not (l ?& array['id','title','subtitle','url','icon','customIcon','visible','featured'])
    or exists(select 1 from jsonb_object_keys(l) k where k not in ('id','title','subtitle','url','icon','customIcon','visible','featured')) then return false; end if;
  if not coalesce((dwya_identity.text_ok(l->'id',36,36) and (l->>'id') collate "C" ~ '^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$'
   and dwya_identity.text_ok(l->'title',1,60) and dwya_identity.text_ok(l->'subtitle',0,100)
   and dwya_identity.text_ok(l->'url',1,2048) and (l->>'url') ~* '^(https?://|mailto:)[^[:space:][:cntrl:]]+$'
   and l->>'icon' in ('instagram','github','linkedin','youtube','twitter','mail','globe','figma','music','dribbble','link','coffee','twitch','discord','spotify','applemusic')
   and dwya_identity.image_ok(p_owner,l->'customIcon') and dwya_identity.bool_ok(l->'visible') and dwya_identity.bool_ok(l->'featured')),false) then return false; end if;
 end loop;
 if exists(select 1 from jsonb_array_elements(p_payload->'links') x group by x->>'id' having count(*)>1) then return false; end if;
 a:=p_payload->'appearance'; s:=p_payload->'seo';
 if jsonb_typeof(a) is distinct from 'object' or jsonb_typeof(s) is distinct from 'object' then return false; end if;
 if not (a ?& array['defaultTheme','background','lightBackground','accent','banner','bannerDesktop','bannerMobile','gradient','liquidGlass','glass','blur','effect','intensity','speed','size','opacity'])
 or exists(select 1 from jsonb_object_keys(a) k where k not in ('defaultTheme','background','lightBackground','accent','banner','bannerDesktop','bannerMobile','gradient','liquidGlass','buttonFinish','glass','blur','effect','intensity','speed','size','opacity')) then return false; end if;
 if not coalesce(
  a->>'defaultTheme' in ('dark','light') and a->>'background' ~ '^#[a-fA-F0-9]{6}([a-fA-F0-9]{2})?$'
  and a->>'lightBackground' ~ '^#[a-fA-F0-9]{6}([a-fA-F0-9]{2})?$' and a->>'accent' ~ '^#[a-fA-F0-9]{6}([a-fA-F0-9]{2})?$'
  and dwya_identity.image_ok(p_owner,a->'banner') and dwya_identity.num_ok(a->'bannerDesktop',0,100)
  and dwya_identity.num_ok(a->'bannerMobile',0,100) and dwya_identity.num_ok(a->'gradient',0,100)
  and dwya_identity.bool_ok(a->'liquidGlass') and (not (a ? 'buttonFinish') or a->>'buttonFinish' in ('glass','matte','metal'))
  and dwya_identity.num_ok(a->'glass',8,90) and dwya_identity.num_ok(a->'blur',0,40)
  and a->>'effect' in ('none','rain','snow','orbs') and dwya_identity.num_ok(a->'intensity',1,100)
  and dwya_identity.num_ok(a->'speed',1,100) and dwya_identity.num_ok(a->'size',1,100)
  and dwya_identity.num_ok(a->'opacity',1,100),false) then return false; end if;
 if not (s ?& array['title','description','image']) or
    exists(select 1 from jsonb_object_keys(s) k where k not in ('title','description','image')) then return false; end if;
 return dwya_identity.text_ok(s->'title',1,100) and dwya_identity.text_ok(s->'description',0,200)
   and dwya_identity.image_ok(p_owner,s->'image');
end $$;

-- Bound and reserve the signup intent before invoking Auth. Public native signups never
-- acquire app privileges; optionally install Before User Created hook if the plan supports it.
create function dwya_identity.create_signup_intent(p_email text,p_username text,p_proof text) returns boolean
language plpgsql security definer set search_path='' as $$
declare email_key text; proof_key text;
begin
 if not dwya_identity.valid_username(p_username) or p_email is null or char_length(p_email)>254
   or p_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
   or p_proof is null or p_proof !~ '^[a-f0-9]{64}$' then return false; end if;
 email_key:=dwya_identity.hash_text(lower(trim(p_email))); proof_key:=dwya_identity.hash_text(p_proof);
 perform dwya_identity.lock_name(p_username);
 delete from dwya_identity.signup_intents where attempted_owner is null and expires_at<=now() and
   (username=p_username or email_hash=email_key or proof_hash=proof_key);
 if not dwya_identity.name_available_to(p_username,null) then return false; end if;
 insert into dwya_identity.signup_intents(proof_hash,email_hash,username,expires_at)
 values(proof_key,email_key,p_username,now()+interval '10 minutes') on conflict do nothing;
 return found;
end $$;

create function dwya_identity.before_user_created(event jsonb) returns jsonb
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
   and expires_at>now() and attempted_owner is null;
 if not found then return jsonb_build_object('error',jsonb_build_object('http_code',403,'message','Registration unavailable')); end if;
 return '{}'::jsonb;
end $$;
grant usage on schema dwya_identity to supabase_auth_admin;
grant execute on function dwya_identity.before_user_created(jsonb) to supabase_auth_admin;

create or replace function dwya_identity.username_available(p_username text) returns boolean
language sql stable security definer set search_path='' as $$
 select dwya_identity.valid_username(p_username) and dwya_identity.name_available_to(p_username,null)
$$;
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
  and not exists(select 1 from dwya_identity.accounts a where a.owner_id=u.id or a.username=p_username)
 limit 1
$$;
create or replace function dwya_identity.initialize_account(p_owner uuid,p_username text,p_email text,p_proof text,p_draft jsonb)
returns boolean language plpgsql security definer set search_path='' as $$
declare candidate dwya_identity.signup_intents%rowtype;
begin
 if p_owner is null or p_proof is null or p_proof !~ '^[a-f0-9]{64}$' or not dwya_identity.valid_username(p_username) then return false; end if;
 perform dwya_identity.lock_name(p_username);
 select * into candidate from dwya_identity.signup_intents where proof_hash=dwya_identity.hash_text(p_proof)
    and email_hash=dwya_identity.hash_text(lower(trim(p_email))) and username=p_username
    and attempted_owner=p_owner and attempted_at is not null for update;
 if not found then return false; end if;
 if not exists(select 1 from auth.users u where u.id=p_owner and lower(u.email)=lower(trim(p_email))
  and u.raw_user_meta_data->>'dwya_signup_proof'=p_proof and not coalesce(u.is_anonymous,false)
  and u.deleted_at is null) then return false; end if;
 if exists(select 1 from dwya_identity.accounts where owner_id=p_owner) then return false; end if;
 if p_draft->>'username' is distinct from p_username or not dwya_identity.validate_draft(p_owner,p_draft,null) then return false; end if;
 if exists(select 1 from dwya_identity.name_claims where username=p_username) then return false; end if;
 insert into dwya_identity.accounts(owner_id,username) values(p_owner,p_username);
 insert into dwya_identity.name_claims(username,owner_id) values(p_username,p_owner);
 insert into public.profile_drafts(owner_id,draft) values(p_owner,p_draft);
 delete from dwya_identity.signup_intents where proof_hash=candidate.proof_hash;
 return true;
exception when unique_violation then return false;
end $$;

-- All app access is through service-only RPCs; public objects are served via BFF checks.
update storage.buckets set public=false where id='profile-images';

create function dwya_identity.get_draft(p_owner uuid) returns jsonb
language sql stable security definer set search_path='' as $$
 select jsonb_build_object('draft',d.draft,'updated_at',d.updated_at,'draft_revision',d.draft_revision,
  'published_username',p.username,'published_at',p.updated_at,'published',p.published)
 from public.profile_drafts d left join public.profiles p using(owner_id)
 where d.owner_id=p_owner and dwya_identity.owner_ready(p_owner)
$$;
-- Project only schema-valid, explicitly published fields; legacy malformed rows are retained
-- but not served until the owner repairs the draft. Never serve private staging paths.
create function dwya_identity.get_public_profile(p_username text) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare p public.profiles%rowtype; safe_doc jsonb;
begin
 select * into p from public.profiles where username=p_username;
 if not found or not dwya_identity.owner_ready(p.owner_id) or
   p.published->>'username' is distinct from p.username or
   not dwya_identity.validate_draft(p.owner_id,p.published,p.username) then return null; end if;
 if p.published->>'avatar' like '/api/profile-settings/media/%'
   or p.published->'appearance'->>'banner' like '/api/profile-settings/media/%'
   or p.published->'seo'->>'image' like '/api/profile-settings/media/%'
   or exists(select 1 from jsonb_array_elements(p.published->'links') li where li->>'customIcon' like '/api/profile-settings/media/%')
   then return null; end if;
 safe_doc:=jsonb_set(p.published,'{links}',coalesce((select jsonb_agg(li) from jsonb_array_elements(p.published->'links') li
    where li->>'visible'='true'),'[]'::jsonb));
 return jsonb_build_object('published',safe_doc,'updated_at',p.updated_at);
end $$;

-- Structural media references only: never scan arbitrary strings or user-provided keys.
create function dwya_identity.image_refs(p_doc jsonb,p_public boolean default false) returns setof text
language sql immutable set search_path='' as $$
 select v from (select p_doc->>'avatar' v union all select p_doc->'appearance'->>'banner'
  union all select p_doc->'seo'->>'image'
  union all select x->>'customIcon' from jsonb_array_elements(
   case when jsonb_typeof(p_doc->'links')='array' then p_doc->'links' else '[]'::jsonb end) x
   where not p_public or x->>'visible'='true') refs
 where v is not null and v<>''
$$;

create function dwya_identity.save_draft(p_owner uuid,p_draft jsonb) returns uuid
language plpgsql security definer set search_path='' as $$
declare old_username text; proposed text; revision uuid:=pg_catalog.gen_random_uuid();
begin
 if not dwya_identity.lock_ready(p_owner) then return null; end if;
 select draft->>'username' into old_username from public.profile_drafts where owner_id=p_owner for update;
 if not found or not dwya_identity.validate_draft(p_owner,p_draft,old_username) then return null; end if;
 proposed:=p_draft->>'username';
 if not dwya_identity.name_available_to(proposed,p_owner) then raise exception 'Username already reserved' using errcode='23505'; end if;
 update public.profile_drafts set draft=p_draft,updated_at=now(),draft_revision=revision where owner_id=p_owner;
 return case when found then revision else null end;
end $$;

-- A publish may only use the exact draft revision returned by the save operation.
create function dwya_identity.media_to_publish(p_owner uuid,p_revision uuid) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare answer jsonb; current_revision uuid;
begin
 if not dwya_identity.owner_ready(p_owner) then return null; end if;
 select draft_revision into current_revision from public.profile_drafts where owner_id=p_owner;
 if not found or p_revision is distinct from current_revision then raise exception 'Draft changed' using errcode='40001'; end if;
 select coalesce(jsonb_agg(distinct substr(i,length('/api/profile-settings/media/')+1)),'[]'::jsonb) into answer
 from public.profile_drafts d cross join lateral dwya_identity.image_refs(d.draft,true) i
 join dwya_identity.media_ledger m on m.name=substr(i,length('/api/profile-settings/media/')+1)
 where d.owner_id=p_owner and d.draft_revision=p_revision and m.owner_id=p_owner and m.state='staged' and i like '/api/profile-settings/media/%';
 return answer;
end $$;
create function dwya_identity.public_image_ref(p_owner uuid,p_v text) returns text
language plpgsql stable security definer set search_path='' as $$
declare n text;
begin
 if p_v not like '/api/profile-settings/media/%' then return p_v; end if;
 n:=substr(p_v,length('/api/profile-settings/media/')+1);
 if not dwya_identity.media_name_ok(p_owner,n) or not exists(select 1 from dwya_identity.media_ledger
   where owner_id=p_owner and name=n and state='promoted') or not exists(select 1 from storage.objects
   where bucket_id='profile-images' and name=n) then
   raise exception 'Unpublished or missing image' using errcode='23514';
 end if;
 return '/media/'||n;
end $$;

create function dwya_identity.publish_profile(p_owner uuid,p_revision uuid) returns timestamptz
language plpgsql security definer set search_path='' as $$
declare current_revision uuid; d jsonb; payload jsonb; li jsonb; links jsonb:='[]'::jsonb; new_name text; stamp timestamptz:=now();
begin
 if not dwya_identity.lock_ready(p_owner) then return null; end if;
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

create function dwya_identity.media_is_public(p_owner uuid,p_name text) returns boolean
language sql stable security definer set search_path='' as $$
 select dwya_identity.media_name_ok(p_owner,p_name) and dwya_identity.owner_ready(p_owner)
 and exists(select 1 from public.profiles p cross join lateral dwya_identity.image_refs(p.published,true) i
   where p.owner_id=p_owner and i='/media/'||p_name)
 and not exists(select 1 from dwya_identity.media_ledger where name=p_name and state='gc_pending')
$$;

-- Persistent BFF session registry. Never refresh the absolute expiry or reuse a revoked SID.
create function dwya_identity.create_session(p_owner uuid,p_sid uuid,p_exp timestamptz,p_provider_sid uuid) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if p_sid is null or p_provider_sid is null or p_exp is null or p_exp<=now() or p_exp>now()+interval '1 hour' or not dwya_identity.lock_ready(p_owner) then return false; end if;
 if not exists(select 1 from auth.sessions s join dwya_identity.accounts a on a.owner_id=s.user_id
   where s.id=p_provider_sid and s.user_id=p_owner and s.created_at>a.sessions_valid_after) then return false; end if;
 -- Bound concurrent active sessions per account; revoked rows persist until absolute expiry.
 if (select count(*) from dwya_identity.app_sessions where owner_id=p_owner and expires_at>now())>=32 then return false; end if;
 insert into dwya_identity.app_sessions(sid,provider_sid,owner_id,expires_at) values(p_sid,p_provider_sid,p_owner,p_exp) on conflict do nothing;
 return found;
end $$;
-- Account sessions expire after 30 minutes of inactivity. Touch at most every five
-- minutes: conservative early expiry up to five minutes, no write for every request.
create function dwya_identity.session_valid(p_owner uuid,p_sid uuid,p_touch boolean) returns boolean
language plpgsql security definer set search_path='' as $$
declare checked_at timestamptz:=clock_timestamp(); seen timestamptz;
begin
 if not dwya_identity.owner_ready(p_owner) then return false; end if;
 select b.last_seen_at into seen from dwya_identity.app_sessions b
 join auth.sessions s on s.id=b.provider_sid and s.user_id=b.owner_id
 join dwya_identity.accounts a on a.owner_id=b.owner_id
 where b.owner_id=p_owner and b.sid=p_sid and b.revoked_at is null and b.expires_at>checked_at
 and b.last_seen_at>checked_at-interval '30 minutes' and s.created_at>a.sessions_valid_after;
 if not found then return false; end if;
 if p_touch is not true or seen>=checked_at-interval '5 minutes' then return true; end if;
 update dwya_identity.app_sessions b set last_seen_at=checked_at
 where b.owner_id=p_owner and b.sid=p_sid and b.revoked_at is null and b.expires_at>checked_at
 and b.last_seen_at>checked_at-interval '30 minutes' and b.last_seen_at<checked_at-interval '5 minutes'
 and exists(select 1 from auth.sessions s join dwya_identity.accounts a on a.owner_id=s.user_id
   where s.id=b.provider_sid and s.user_id=b.owner_id and s.created_at>a.sessions_valid_after and not a.deletion_pending);
 if found then return true; end if;
 -- A concurrent request may have already touched the same active session.
 return exists(select 1 from dwya_identity.app_sessions b join auth.sessions s on s.id=b.provider_sid and s.user_id=b.owner_id
   join dwya_identity.accounts a on a.owner_id=b.owner_id
   where b.owner_id=p_owner and b.sid=p_sid and b.revoked_at is null and b.expires_at>checked_at
   and b.last_seen_at>=checked_at-interval '5 minutes' and s.created_at>a.sessions_valid_after and not a.deletion_pending);
end $$;
-- Compare the native session's actual associated factor, not merely its JWT AAL claim.
-- Approval of factor IDs is a separate server-side per-admin allowlist in the BFF.
create function dwya_identity.admin_factor_valid(p_owner uuid,p_native_sid uuid,p_factor_id uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select dwya_identity.owner_ready(p_owner) and exists(
   select 1 from auth.sessions s
   join auth.mfa_factors f on f.id=s.factor_id and f.user_id=s.user_id
   join dwya_identity.accounts a on a.owner_id=s.user_id
   where s.id=p_native_sid and s.user_id=p_owner and s.factor_id=p_factor_id
     and s.aal::text='aal2' and f.factor_type::text='totp' and f.status::text='verified'
     and s.created_at>a.sessions_valid_after and (s.not_after is null or s.not_after>now())
     and not a.deletion_pending)
$$;

create function dwya_identity.revoke_session(p_owner uuid,p_sid uuid) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 update dwya_identity.app_sessions set revoked_at=coalesce(revoked_at,now()) where owner_id=p_owner and sid=p_sid;
 return found;
end $$;
create function dwya_identity.revoke_all_sessions(p_owner uuid) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 update dwya_identity.accounts set sessions_valid_after=clock_timestamp() where owner_id=p_owner;
 if not found then return false; end if;
 update dwya_identity.app_sessions set revoked_at=coalesce(revoked_at,now()) where owner_id=p_owner;
 return true;
end $$;
create function dwya_identity.mark_deletion(p_owner uuid) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 update dwya_identity.accounts set deletion_pending=true where owner_id=p_owner;
 if not found then return false; end if;
 perform dwya_identity.revoke_all_sessions(p_owner);
 insert into dwya_identity.deletion_tombstones(owner_hash) values(dwya_identity.hash_text(p_owner::text)) on conflict do nothing;
 return true;
end $$;
create function dwya_identity.deletion_pending(p_owner uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from dwya_identity.accounts where owner_id=p_owner and deletion_pending)
$$;
-- A failed deletion can remove some objects. Never silently reactivate that account.
create function dwya_identity.cancel_deletion(p_owner uuid) returns boolean
language sql immutable set search_path='' as $$ select false $$;

-- Cross-instance atomic, fixed-window quota. Clients cannot set scope/key/limit through Data API.
create function dwya_identity.consume_quota(p_scope text,p_key text,p_limit integer,p_window_seconds integer) returns boolean
language plpgsql security definer set search_path='' as $$
declare win timestamptz; expiration timestamptz; keyhash text;
begin
 if p_scope is null or p_scope !~ '^[a-z][a-z0-9:_-]{1,63}$' or p_key is null or p_key !~ '^[a-f0-9]{64}$'
   or p_limit is null or p_limit not between 1 and 1000000
   or p_window_seconds is null or p_window_seconds not between 1 and 2678400 then return false; end if;
 keyhash:=dwya_identity.hash_text(p_key);
 win:=to_timestamp(floor(extract(epoch from now())/p_window_seconds)*p_window_seconds);
 expiration:=win+make_interval(secs=>p_window_seconds);
 -- One narrow global lock prevents unbounded insertion across function instances/scopes.
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:quota',0));
 delete from dwya_identity.rate_windows where (scope,key_hash,window_start,window_seconds) in
   (select scope,key_hash,window_start,window_seconds from dwya_identity.rate_windows where expires_at<=now() limit 64);
 if not exists(select 1 from dwya_identity.rate_windows where scope=p_scope and key_hash=keyhash and window_start=win and window_seconds=p_window_seconds)
    and (select count(*) from dwya_identity.rate_windows)>=50000 then return false; end if;
 insert into dwya_identity.rate_windows(scope,key_hash,window_start,window_seconds,expires_at,attempts)
 values(p_scope,keyhash,win,p_window_seconds,expiration,1)
 on conflict(scope,key_hash,window_start,window_seconds) do update
 set attempts=dwya_identity.rate_windows.attempts+1 where dwya_identity.rate_windows.attempts<p_limit;
 return found;
end $$;

-- Backing storage is not mutated via SQL. Ledger tracks reservations; actual bytes are
-- accounted from Storage-managed object metadata. A physical two-bucket copy is budgeted.
create function dwya_identity.object_size(p_metadata jsonb) returns bigint
language sql immutable set search_path='' as $$
 select case when p_metadata->>'size' ~ '^[0-9]{1,12}$'
  then greatest(1,(p_metadata->>'size')::bigint) else 4194304 end
$$;

create function dwya_identity.reserve_media(p_owner uuid,p_name text,p_bytes bigint) returns boolean
language plpgsql security definer set search_path='' as $$
declare own_count bigint; total_count bigint; actual_bytes bigint; own_bytes bigint; pending_total bigint; pending_own bigint;
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) or p_bytes is null or p_bytes not between 1 and 4194304
   or not dwya_identity.lock_ready(p_owner) then return false; end if;
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:media',0));
 -- Old reservations can be pruned only when no physical object exists.
 delete from dwya_identity.media_ledger m where m.state='reserved' and m.changed_at<now()-interval '30 minutes'
  and not exists(select 1 from storage.objects o where o.name=m.name and o.bucket_id in ('profile-images','profile-images-staging'));
 select coalesce(sum(dwya_identity.object_size(metadata)),0),count(*) into actual_bytes,total_count
  from storage.objects where bucket_id in ('profile-images','profile-images-staging');
 select coalesce(sum(dwya_identity.object_size(metadata)),0),count(*) into own_bytes,own_count
  from storage.objects where bucket_id in ('profile-images','profile-images-staging') and name like p_owner::text||'/%';
 -- Conservative estimate: reserve twice the staged upload bytes, then one future public copy.
 select coalesce(sum(case state when 'reserved' then size_bytes*2 when 'staged' then size_bytes else 0 end),0),
  coalesce(sum(case when owner_id=p_owner then case state when 'reserved' then size_bytes*2 when 'staged' then size_bytes else 0 end else 0 end),0)
  into pending_total,pending_own from dwya_identity.media_ledger;
 if actual_bytes+pending_total+p_bytes*2>750*1024*1024 or own_bytes+pending_own+p_bytes*2>32*1024*1024
  or total_count+(select count(*) from dwya_identity.media_ledger where state='reserved')>=50000
  or own_count+(select count(*) from dwya_identity.media_ledger where owner_id=p_owner and state='reserved')>=64 then return false; end if;
 if exists(select 1 from storage.objects where name=p_name and bucket_id in ('profile-images','profile-images-staging')) then return false; end if;
 insert into dwya_identity.media_ledger(name,owner_id,size_bytes,state) values(p_name,p_owner,p_bytes,'reserved')
 on conflict do nothing;
 return found;
end $$;

create function dwya_identity.finalize_media(p_owner uuid,p_name text) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) or not dwya_identity.lock_ready(p_owner) then return false; end if;
 update dwya_identity.media_ledger m set state='staged',changed_at=now()
  where m.name=p_name and m.owner_id=p_owner and m.state='reserved' and exists(select 1 from storage.objects o
   where o.bucket_id='profile-images-staging' and o.name=p_name and dwya_identity.object_size(o.metadata)=m.size_bytes);
 return found;
end $$;

create function dwya_identity.promote_media(p_owner uuid,p_name text,p_revision uuid) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) or not dwya_identity.lock_ready(p_owner) then return false; end if;
 if not exists(select 1 from public.profile_drafts where owner_id=p_owner and draft_revision=p_revision) then raise exception 'Draft changed' using errcode='40001'; end if;
 update dwya_identity.media_ledger m set state='promoted',changed_at=now()
 where m.owner_id=p_owner and m.name=p_name and m.state in ('staged','promoted')
  and exists(select 1 from storage.objects o where o.bucket_id='profile-images-staging'
    and o.name=p_name and dwya_identity.object_size(o.metadata)=m.size_bytes)
  and exists(select 1 from storage.objects o where o.bucket_id='profile-images'
    and o.name=p_name and dwya_identity.object_size(o.metadata)=m.size_bytes)
  and exists(select 1 from public.profile_drafts d cross join lateral dwya_identity.image_refs(d.draft,true) i
    where d.owner_id=p_owner and i='/api/profile-settings/media/'||p_name);
 return found;
end $$;

create function dwya_identity.media_referenced(p_owner uuid,p_name text) returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.profile_drafts d cross join lateral dwya_identity.image_refs(d.draft,false) i
   where d.owner_id=p_owner and i in ('/api/profile-settings/media/'||p_name,'/media/'||p_name))
  or exists(select 1 from public.profiles p cross join lateral dwya_identity.image_refs(p.published,true) i
   where p.owner_id=p_owner and i='/media/'||p_name)
$$;
create function dwya_identity.release_media(p_owner uuid,p_name text) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) then return false; end if;
 perform 1 from dwya_identity.accounts where owner_id=p_owner for update;
 if not found then return false; end if;
 if dwya_identity.media_referenced(p_owner,p_name) or exists(select 1 from storage.objects
   where name=p_name and bucket_id in ('profile-images','profile-images-staging')) then return false; end if;
 delete from dwya_identity.media_ledger where owner_id=p_owner and name=p_name;
 return found;
end $$;

-- Claim before removing object bytes via SDK, not SQL. Active draft/public references
-- are never claimed. gc_pending blocks new draft references while cleanup is in flight.
create function dwya_identity.claim_media_gc(p_limit integer) returns jsonb
language plpgsql security definer set search_path='' as $$
declare answer jsonb;
begin
 if p_limit is null or p_limit not between 1 and 100 then return '[]'::jsonb; end if;
 with eligible as (
  select m.name from dwya_identity.media_ledger m join dwya_identity.accounts a using(owner_id)
  where m.changed_at<now()-interval '24 hours' and not a.deletion_pending
    and not dwya_identity.media_referenced(m.owner_id,m.name)
  order by m.changed_at limit p_limit for update of a,m skip locked
 ), claimed as (
  update dwya_identity.media_ledger m set state='gc_pending',changed_at=now()
  from eligible e where m.name=e.name returning m.owner_id,m.name
 ) select coalesce(jsonb_agg(jsonb_build_object('owner_id',owner_id,'name',name)),'[]'::jsonb) into answer from claimed;
 return answer;
end $$;

create function dwya_identity.pending_signup(p_owner uuid) returns jsonb
language sql stable security definer set search_path='' as $$
 select jsonb_build_object('username',i.username,'email',lower(u.email),'proof',u.raw_user_meta_data->>'dwya_signup_proof')
 from auth.users u join dwya_identity.signup_intents i
  on i.proof_hash=dwya_identity.hash_text(u.raw_user_meta_data->>'dwya_signup_proof')
  and i.email_hash=dwya_identity.hash_text(lower(u.email))
 where u.id=p_owner and u.email_confirmed_at is not null and u.deleted_at is null and not coalesce(u.is_anonymous,false)
 and i.attempted_owner=p_owner and i.attempted_at is not null
 and not exists(select 1 from dwya_identity.accounts a where a.owner_id=p_owner)
$$;

-- Preserve authenticated attempts until provisioned. Expiry limits hook admission and
-- marks candidates for manual review; it must not silently erase reconciliation evidence.
-- Dry-run results deliberately exclude email, proof hash, tokens and account attributes.
create function dwya_identity.review_signup_candidates(p_limit integer) returns jsonb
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
   when u.email_confirmed_at is null then 'unconfirmed-hold'
   else 'confirmed-reconcile' end state
 from dwya_identity.signup_intents i left join auth.users u on u.id=i.attempted_owner
 left join dwya_identity.accounts a on a.owner_id=i.attempted_owner
 where i.attempted_owner is not null order by i.attempted_at limit p_limit) c),'[]'::jsonb) end
$$;

-- Explicit operator action ONLY for an expired attempted reservation with no Auth row
-- and no provisioned data. Never delete a GoTrue auth.users record (confirmed or not).
create function dwya_identity.release_missing_signup(p_owner uuid) returns boolean
language plpgsql security definer set search_path='' as $$
declare candidate dwya_identity.signup_intents%rowtype;
begin
 if p_owner is null then return false; end if;
 select * into candidate from dwya_identity.signup_intents where attempted_owner=p_owner;
 if not found then return false; end if;
 perform dwya_identity.lock_name(candidate.username);
 select * into candidate from dwya_identity.signup_intents where attempted_owner=p_owner for update;
 if not found or candidate.attempted_at is null or candidate.expires_at>clock_timestamp()
   or exists(select 1 from auth.users where id=p_owner)
   or exists(select 1 from dwya_identity.accounts where owner_id=p_owner)
   or exists(select 1 from public.profile_drafts where owner_id=p_owner)
   or exists(select 1 from public.profiles where owner_id=p_owner)
   or exists(select 1 from dwya_identity.name_claims where owner_id=p_owner) then return false; end if;
 delete from dwya_identity.signup_intents where proof_hash=candidate.proof_hash;
 return found;
end $$;
create function dwya_identity.audit_event(p_owner uuid,p_event text,p_outcome text) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if p_event is null or p_event !~ '^[a-z][a-z0-9:_-]{1,63}$' or p_outcome is null
  or p_outcome not in ('success','denied','failure','ok','failed','blocked','error') then return false; end if;
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:audit',0));
 delete from dwya_identity.audit_events where id in (select id from dwya_identity.audit_events
    where created_at<=now()-interval '30 days' limit 64);
 if (select count(*) from dwya_identity.audit_events)>=100000 then return false; end if;
 insert into dwya_identity.audit_events(owner_hash,event,outcome)
 values(dwya_identity.hash_text(p_owner::text),p_event,p_outcome);
 return true;
end $$;

-- A bounded maintenance operation (schedule on the authorized backend/worker, not external logs).
create function dwya_identity.prune_security_state() returns jsonb
language plpgsql security definer set search_path='' as $$
declare intents integer; sessions integer; windows integer; logs integer; tombstones integer;
begin
 delete from dwya_identity.signup_intents where proof_hash in (select proof_hash from dwya_identity.signup_intents where attempted_owner is null and expires_at<=now() limit 1000);
 get diagnostics intents=row_count;
 delete from dwya_identity.app_sessions where sid in (select sid from dwya_identity.app_sessions where expires_at<=now() limit 1000);
 get diagnostics sessions=row_count;
 delete from dwya_identity.rate_windows where (scope,key_hash,window_start,window_seconds) in
  (select scope,key_hash,window_start,window_seconds from dwya_identity.rate_windows where expires_at<=now() limit 1000);
 get diagnostics windows=row_count;
 delete from dwya_identity.audit_events where id in (select id from dwya_identity.audit_events where created_at<=now()-interval '30 days' limit 1000);
 get diagnostics logs=row_count;
 delete from dwya_identity.deletion_tombstones where owner_hash in (select owner_hash from dwya_identity.deletion_tombstones
    where requested_at<=now()-interval '90 days' limit 1000);
 get diagnostics tombstones=row_count;
 return jsonb_build_object('intents',intents,'sessions',sessions,'windows',windows,'logs',logs,'tombstones',tombstones);
end $$;

-- Public invoker adapters only; functions that need elevated rights remain in private schema.
create function public.dwya_get_draft(p_owner uuid) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.get_draft(p_owner) $$;
create function public.dwya_get_public_profile(p_username text) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.get_public_profile(p_username) $$;
create function public.dwya_save_draft(p_owner uuid,p_draft jsonb) returns uuid
language sql security invoker set search_path='' as $$ select dwya_identity.save_draft(p_owner,p_draft) $$;
create function public.dwya_publish_profile(p_owner uuid,p_revision uuid) returns timestamptz
language sql security invoker set search_path='' as $$ select dwya_identity.publish_profile(p_owner,p_revision) $$;
create function public.dwya_create_signup_intent(p_email text,p_username text,p_proof text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.create_signup_intent(p_email,p_username,p_proof) $$;
create function public.dwya_pending_signup(p_owner uuid) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.pending_signup(p_owner) $$;
create function public.dwya_create_session(p_owner uuid,p_sid uuid,p_exp timestamptz,p_provider_sid uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.create_session(p_owner,p_sid,p_exp,p_provider_sid) $$;
create function public.dwya_session_valid(p_owner uuid,p_sid uuid,p_touch boolean) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.session_valid(p_owner,p_sid,p_touch) $$;
create function public.dwya_admin_factor_valid(p_owner uuid,p_native_sid uuid,p_factor_id uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.admin_factor_valid(p_owner,p_native_sid,p_factor_id) $$;

create function public.dwya_revoke_session(p_owner uuid,p_sid uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.revoke_session(p_owner,p_sid) $$;
create function public.dwya_revoke_all_sessions(p_owner uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.revoke_all_sessions(p_owner) $$;
create function public.dwya_consume_quota(p_scope text,p_key text,p_limit integer,p_window_seconds integer) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.consume_quota(p_scope,p_key,p_limit,p_window_seconds) $$;
create function public.dwya_mark_deletion(p_owner uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.mark_deletion(p_owner) $$;
create function public.dwya_deletion_pending(p_owner uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.deletion_pending(p_owner) $$;
create function public.dwya_cancel_deletion(p_owner uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.cancel_deletion(p_owner) $$;
create function public.dwya_reserve_media(p_owner uuid,p_name text,p_bytes bigint) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.reserve_media(p_owner,p_name,p_bytes) $$;
create function public.dwya_finalize_media(p_owner uuid,p_name text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.finalize_media(p_owner,p_name) $$;
create function public.dwya_promote_media(p_owner uuid,p_name text,p_revision uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.promote_media(p_owner,p_name,p_revision) $$;
create function public.dwya_release_media(p_owner uuid,p_name text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.release_media(p_owner,p_name) $$;
create function public.dwya_media_to_publish(p_owner uuid,p_revision uuid) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.media_to_publish(p_owner,p_revision) $$;
create function public.dwya_media_is_public(p_owner uuid,p_name text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.media_is_public(p_owner,p_name) $$;
create function public.dwya_claim_media_gc(p_limit integer) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.claim_media_gc(p_limit) $$;
create function public.dwya_review_signup_candidates(p_limit integer) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.review_signup_candidates(p_limit) $$;
create function public.dwya_release_missing_signup(p_owner uuid) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.release_missing_signup(p_owner) $$;
create function public.dwya_audit_event(p_owner uuid,p_event text,p_outcome text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.audit_event(p_owner,p_event,p_outcome) $$;
create function public.dwya_prune_security_state() returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.prune_security_state() $$;

revoke all on all functions in schema dwya_identity from public,anon,authenticated,service_role;
grant execute on function dwya_identity.before_user_created(jsonb) to supabase_auth_admin;
revoke all on function public.dwya_login_email(text) from public,anon,authenticated;
grant execute on function public.dwya_login_email(text) to service_role;
grant execute on function dwya_identity.login_email(text) to service_role;
revoke all on function public.dwya_username_available(text) from public,anon,authenticated;
grant execute on function public.dwya_username_available(text) to service_role;
grant execute on function dwya_identity.username_available(text) to service_role;
revoke all on function public.dwya_initialize_account(uuid,text,text,text,jsonb) from public,anon,authenticated;
grant execute on function public.dwya_initialize_account(uuid,text,text,text,jsonb) to service_role;
grant execute on function dwya_identity.initialize_account(uuid,text,text,text,jsonb) to service_role;
revoke all on function public.dwya_get_draft(uuid) from public,anon,authenticated;
grant execute on function public.dwya_get_draft(uuid) to service_role;
grant execute on function dwya_identity.get_draft(uuid) to service_role;
revoke all on function public.dwya_get_public_profile(text) from public,anon,authenticated;
grant execute on function public.dwya_get_public_profile(text) to service_role;
grant execute on function dwya_identity.get_public_profile(text) to service_role;
revoke all on function public.dwya_save_draft(uuid,jsonb) from public,anon,authenticated;
grant execute on function public.dwya_save_draft(uuid,jsonb) to service_role;
grant execute on function dwya_identity.save_draft(uuid,jsonb) to service_role;
revoke all on function public.dwya_publish_profile(uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_publish_profile(uuid,uuid) to service_role;
grant execute on function dwya_identity.publish_profile(uuid,uuid) to service_role;
revoke all on function public.dwya_create_signup_intent(text,text,text) from public,anon,authenticated;
grant execute on function public.dwya_create_signup_intent(text,text,text) to service_role;
grant execute on function dwya_identity.create_signup_intent(text,text,text) to service_role;
revoke all on function public.dwya_pending_signup(uuid) from public,anon,authenticated;
grant execute on function public.dwya_pending_signup(uuid) to service_role;
grant execute on function dwya_identity.pending_signup(uuid) to service_role;
revoke all on function public.dwya_create_session(uuid,uuid,timestamptz,uuid) from public,anon,authenticated;
grant execute on function public.dwya_create_session(uuid,uuid,timestamptz,uuid) to service_role;
grant execute on function dwya_identity.create_session(uuid,uuid,timestamptz,uuid) to service_role;
revoke all on function public.dwya_session_valid(uuid,uuid,boolean) from public,anon,authenticated;
grant execute on function public.dwya_session_valid(uuid,uuid,boolean) to service_role;
grant execute on function dwya_identity.session_valid(uuid,uuid,boolean) to service_role;
revoke all on function public.dwya_admin_factor_valid(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_admin_factor_valid(uuid,uuid,uuid) to service_role;
grant execute on function dwya_identity.admin_factor_valid(uuid,uuid,uuid) to service_role;

revoke all on function public.dwya_revoke_session(uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_revoke_session(uuid,uuid) to service_role;
grant execute on function dwya_identity.revoke_session(uuid,uuid) to service_role;
revoke all on function public.dwya_revoke_all_sessions(uuid) from public,anon,authenticated;
grant execute on function public.dwya_revoke_all_sessions(uuid) to service_role;
grant execute on function dwya_identity.revoke_all_sessions(uuid) to service_role;
revoke all on function public.dwya_consume_quota(text,text,integer,integer) from public,anon,authenticated;
grant execute on function public.dwya_consume_quota(text,text,integer,integer) to service_role;
grant execute on function dwya_identity.consume_quota(text,text,integer,integer) to service_role;
revoke all on function public.dwya_mark_deletion(uuid) from public,anon,authenticated;
grant execute on function public.dwya_mark_deletion(uuid) to service_role;
grant execute on function dwya_identity.mark_deletion(uuid) to service_role;
revoke all on function public.dwya_deletion_pending(uuid) from public,anon,authenticated;
grant execute on function public.dwya_deletion_pending(uuid) to service_role;
grant execute on function dwya_identity.deletion_pending(uuid) to service_role;
revoke all on function public.dwya_cancel_deletion(uuid) from public,anon,authenticated;
grant execute on function public.dwya_cancel_deletion(uuid) to service_role;
grant execute on function dwya_identity.cancel_deletion(uuid) to service_role;
revoke all on function public.dwya_reserve_media(uuid,text,bigint) from public,anon,authenticated;
grant execute on function public.dwya_reserve_media(uuid,text,bigint) to service_role;
grant execute on function dwya_identity.reserve_media(uuid,text,bigint) to service_role;
revoke all on function public.dwya_finalize_media(uuid,text) from public,anon,authenticated;
grant execute on function public.dwya_finalize_media(uuid,text) to service_role;
grant execute on function dwya_identity.finalize_media(uuid,text) to service_role;
revoke all on function public.dwya_promote_media(uuid,text,uuid) from public,anon,authenticated;
grant execute on function public.dwya_promote_media(uuid,text,uuid) to service_role;
grant execute on function dwya_identity.promote_media(uuid,text,uuid) to service_role;
revoke all on function public.dwya_release_media(uuid,text) from public,anon,authenticated;
grant execute on function public.dwya_release_media(uuid,text) to service_role;
grant execute on function dwya_identity.release_media(uuid,text) to service_role;
revoke all on function public.dwya_media_to_publish(uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_media_to_publish(uuid,uuid) to service_role;
grant execute on function dwya_identity.media_to_publish(uuid,uuid) to service_role;
revoke all on function public.dwya_media_is_public(uuid,text) from public,anon,authenticated;
grant execute on function public.dwya_media_is_public(uuid,text) to service_role;
grant execute on function dwya_identity.media_is_public(uuid,text) to service_role;
revoke all on function public.dwya_claim_media_gc(integer) from public,anon,authenticated;
grant execute on function public.dwya_claim_media_gc(integer) to service_role;
grant execute on function dwya_identity.claim_media_gc(integer) to service_role;
revoke all on function public.dwya_review_signup_candidates(integer) from public,anon,authenticated;
grant execute on function public.dwya_review_signup_candidates(integer) to service_role;
grant execute on function dwya_identity.review_signup_candidates(integer) to service_role;
revoke all on function public.dwya_release_missing_signup(uuid) from public,anon,authenticated;
grant execute on function public.dwya_release_missing_signup(uuid) to service_role;
grant execute on function dwya_identity.release_missing_signup(uuid) to service_role;
revoke all on function public.dwya_audit_event(uuid,text,text) from public,anon,authenticated;
grant execute on function public.dwya_audit_event(uuid,text,text) to service_role;
grant execute on function dwya_identity.audit_event(uuid,text,text) to service_role;
revoke all on function public.dwya_prune_security_state() from public,anon,authenticated;
grant execute on function public.dwya_prune_security_state() to service_role;
grant execute on function dwya_identity.prune_security_state() to service_role;

-- Eliminate generic app-table access even for service-role BFF clients; all access goes through the checked RPC surface.
revoke all on table public.profiles,public.profile_drafts from service_role;
revoke execute on function public.dwya_enforce_username_format() from public,anon,authenticated,service_role;


-- 20261227234717_responsive_media.sql sha256 80f9ff1e177648fb20e1fd3417d98e860e995ff1d7c0e3ae3377c92568721a44
-- Responsive upload groups, private ledger and immutable storage object names.
-- No change to buckets, existing profile JSON, media URLs, or existing assets.
alter table dwya_identity.media_ledger
 add column parent_name text,
 add column pixel_width integer check(pixel_width between 1 and 1920),
 add constraint media_owner_name_unique unique(owner_id,name),
 add constraint media_variant_shape check(parent_name is null or
   (parent_name<>name and pixel_width is not null and pixel_width in (192,256,640,1024))),
 add constraint media_parent_fk foreign key(owner_id,parent_name)
   references dwya_identity.media_ledger(owner_id,name) deferrable initially deferred,
 add constraint media_parent_width_unique unique(parent_name,pixel_width);
create index media_parent_lookup_idx on dwya_identity.media_ledger(owner_id,parent_name);

create or replace function dwya_identity.image_ok(p_owner uuid,p_value jsonb) returns boolean
language plpgsql stable security definer set search_path='' as $$
declare v text; n text;
begin
 if not dwya_identity.text_ok(p_value,0,200) then return false; end if;
 v:=p_value#>>'{}';
 if v='' or v in ('/images/avatar.webp','/images/mountains.webp','/images/dwya-social.png') then return true; end if;
 if v like '/media/%' then
  n:=substr(v,length('/media/')+1);
  return dwya_identity.media_name_ok(p_owner,n) and exists(select 1 from storage.objects
   where bucket_id='profile-images' and name=n)
   and not exists(select 1 from dwya_identity.media_ledger where name=n and (state<>'promoted' or parent_name is not null))
     and not exists(select 1 from dwya_identity.media_ledger child where child.owner_id=p_owner and child.parent_name=n and
       (child.state<>'promoted' or not exists(select 1 from storage.objects o where o.bucket_id='profile-images' and o.name=child.name and dwya_identity.object_size(o.metadata)=child.size_bytes)));
 end if;
 if v like '/api/profile-settings/media/%' then
  n:=substr(v,length('/api/profile-settings/media/')+1);
  return dwya_identity.media_name_ok(p_owner,n) and exists(select 1 from dwya_identity.media_ledger
    where owner_id=p_owner and name=n and parent_name is null and state in ('staged','promoted'))
    and exists(select 1 from storage.objects where bucket_id='profile-images-staging' and name=n)
    and not exists(select 1 from dwya_identity.media_ledger where owner_id=p_owner and parent_name=n and state='gc_pending');
 end if;
 return false;
end $$;

create or replace function dwya_identity.reserve_media(p_owner uuid,p_name text,p_bytes bigint) returns boolean
language plpgsql security definer set search_path='' as $$
declare own_count bigint; total_count bigint; actual_bytes bigint; own_bytes bigint; pending_total bigint; pending_own bigint;
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) or p_bytes is null or p_bytes not between 1 and 4194304
   or not dwya_identity.lock_ready(p_owner) then return false; end if;
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:media',0));
 -- Old reservations can be pruned only when no physical object exists.
 delete from dwya_identity.media_ledger m where m.state='reserved' and m.parent_name is null and m.changed_at<now()-interval '30 minutes'
  and not exists(select 1 from storage.objects o where o.name=m.name and o.bucket_id in ('profile-images','profile-images-staging'))
  and not exists(select 1 from dwya_identity.media_ledger child where child.owner_id=m.owner_id and child.parent_name=m.name);
 select coalesce(sum(dwya_identity.object_size(metadata)),0),count(*) into actual_bytes,total_count
  from storage.objects where bucket_id in ('profile-images','profile-images-staging');
 select coalesce(sum(dwya_identity.object_size(metadata)),0),count(*) into own_bytes,own_count
  from storage.objects where bucket_id in ('profile-images','profile-images-staging') and name like p_owner::text||'/%';
 -- Conservative estimate: reserve twice the staged upload bytes, then one future public copy.
 select coalesce(sum(case state when 'reserved' then size_bytes*2 when 'staged' then size_bytes else 0 end),0),
  coalesce(sum(case when owner_id=p_owner then case state when 'reserved' then size_bytes*2 when 'staged' then size_bytes else 0 end else 0 end),0)
  into pending_total,pending_own from dwya_identity.media_ledger;
 if actual_bytes+pending_total+p_bytes*2>750*1024*1024 or own_bytes+pending_own+p_bytes*2>32*1024*1024
  or total_count+(select coalesce(sum(case state when 'reserved' then 2 when 'staged' then 1 else 0 end),0) from dwya_identity.media_ledger)+2>50000
  or own_count+(select coalesce(sum(case state when 'reserved' then 2 when 'staged' then 1 else 0 end),0) from dwya_identity.media_ledger where owner_id=p_owner)+2>64 then return false; end if;
 if exists(select 1 from storage.objects where name=p_name and bucket_id in ('profile-images','profile-images-staging')) then return false; end if;
 insert into dwya_identity.media_ledger(name,owner_id,size_bytes,state) values(p_name,p_owner,p_bytes,'reserved')
 on conflict do nothing;
 return found;
end $$;

create or replace function dwya_identity.finalize_media(p_owner uuid,p_name text) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) or not dwya_identity.lock_ready(p_owner) then return false; end if;
 update dwya_identity.media_ledger m set state='staged',changed_at=now()
  where m.name=p_name and m.owner_id=p_owner and m.state='reserved' and m.parent_name is null
   and not exists(select 1 from dwya_identity.media_ledger child where child.owner_id=p_owner and child.parent_name=p_name) and exists(select 1 from storage.objects o
   where o.bucket_id='profile-images-staging' and o.name=p_name and dwya_identity.object_size(o.metadata)=m.size_bytes);
 return found;
end $$;

-- Reserve an entire image group or roll it all back, followed by a separate
-- all-or-nothing finalize after the immutable blob writes have completed.
create function dwya_identity.reserve_media_set(p_owner uuid,p_entries jsonb) returns boolean
language plpgsql security definer set search_path='' as $$
declare entry jsonb; parent text; parent_width integer; entry_name text; entry_width integer; entry_bytes bigint; n int:=0;
begin
 if jsonb_typeof(p_entries) is distinct from 'array' then return false; end if;
 if jsonb_array_length(p_entries) not between 1 and 3
    or not dwya_identity.lock_ready(p_owner) then return false; end if;
 for entry in select value from jsonb_array_elements(p_entries) loop
  if jsonb_typeof(entry) is distinct from 'object' or not (entry ?& array['name','bytes','width'])
    or (entry-array['name','bytes','width'])<>'{}'::jsonb
    or jsonb_typeof(entry->'name') is distinct from 'string'
    or jsonb_typeof(entry->'bytes') is distinct from 'number'
    or jsonb_typeof(entry->'width') is distinct from 'number'
    or entry->>'bytes' !~ '^[0-9]{1,7}$' or entry->>'width' !~ '^[0-9]{1,4}$'
   then raise exception 'Invalid media group' using errcode='PZ001'; end if;
  entry_name:=entry->>'name'; entry_width:=(entry->>'width')::integer; entry_bytes:=(entry->>'bytes')::bigint;
  if entry_width not between 1 and 1920 or not dwya_identity.media_name_ok(p_owner,entry_name)
    then raise exception 'Invalid media group' using errcode='PZ001'; end if;
  if n=0 then parent:=entry_name; parent_width:=entry_width;
  elsif entry_width not in (192,256,640,1024) or entry_width>=parent_width
    or exists(select 1 from dwya_identity.media_ledger where owner_id=p_owner and parent_name=parent and pixel_width=entry_width)
    then raise exception 'Invalid media group' using errcode='PZ001'; end if;
  if not dwya_identity.reserve_media(p_owner,entry_name,entry_bytes) then raise exception 'Media quota exceeded' using errcode='PZ001'; end if;
  update dwya_identity.media_ledger set pixel_width=entry_width,parent_name=case when n=0 then null else parent end
   where owner_id=p_owner and name=entry_name and state='reserved';
  n:=n+1;
 end loop;
 return true;
exception when sqlstate 'PZ001' then return false;
end $$;

create function dwya_identity.finalize_media_set(p_owner uuid,p_name text) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) or not dwya_identity.lock_ready(p_owner) then return false; end if;
 if not exists(select 1 from dwya_identity.media_ledger where owner_id=p_owner and name=p_name and parent_name is null and pixel_width is not null and state='reserved')
 then return false; end if;
 if exists(select 1 from dwya_identity.media_ledger m where owner_id=p_owner and (name=p_name or parent_name=p_name) and
    (m.state<>'reserved' or not exists(select 1 from storage.objects o where o.bucket_id='profile-images-staging' and o.name=m.name and dwya_identity.object_size(o.metadata)=m.size_bytes)))
 then return false; end if;
 update dwya_identity.media_ledger set state='staged',changed_at=now() where owner_id=p_owner and (name=p_name or parent_name=p_name);
 return found;
end $$;

create or replace function dwya_identity.media_to_publish(p_owner uuid,p_revision uuid) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare answer jsonb; current_revision uuid;
begin
 if not dwya_identity.owner_ready(p_owner) then return null; end if;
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
 if not dwya_identity.media_name_ok(p_owner,p_name) or not dwya_identity.lock_ready(p_owner) then return false; end if;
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

create or replace function dwya_identity.public_image_ref(p_owner uuid,p_v text) returns text
language plpgsql stable security definer set search_path='' as $$
declare n text;
begin
 if p_v not like '/api/profile-settings/media/%' then return p_v; end if;
 n:=substr(p_v,length('/api/profile-settings/media/')+1);
 if not dwya_identity.media_name_ok(p_owner,n) or not exists(select 1 from dwya_identity.media_ledger
   where owner_id=p_owner and name=n and parent_name is null and state='promoted') or not exists(select 1 from storage.objects
   where bucket_id='profile-images' and name=n)
  or exists(select 1 from dwya_identity.media_ledger child where child.owner_id=p_owner and child.parent_name=n and
    (child.state<>'promoted' or not exists(select 1 from storage.objects o where o.bucket_id='profile-images' and o.name=child.name and dwya_identity.object_size(o.metadata)=child.size_bytes))) then
   raise exception 'Unpublished or missing image' using errcode='23514';
 end if;
 return '/media/'||n;
end $$;

create or replace function dwya_identity.media_is_public(p_owner uuid,p_name text) returns boolean
language sql stable security definer set search_path='' as $$
 select dwya_identity.media_name_ok(p_owner,p_name) and dwya_identity.owner_ready(p_owner)
 and exists(select 1 from public.profiles p cross join lateral dwya_identity.image_refs(p.published,true) i
   where p.owner_id=p_owner and i='/media/'||p_name)
 and not exists(select 1 from dwya_identity.media_ledger where name=p_name and (state<>'promoted' or parent_name is not null))
$$;

-- Resolve only an explicitly published *parent*. Child UUIDs are never returned to clients.
-- Absent old/legacy variant may use the original; corrupt/GC-pending mappings fail closed.
create function dwya_identity.resolve_public_media(p_owner uuid,p_name text,p_width integer) returns text
language plpgsql stable security definer set search_path='' as $$
declare child dwya_identity.media_ledger%rowtype;
begin
 if p_width is not null and p_width not in (192,256,640,1024) then return null; end if;
 if not dwya_identity.media_is_public(p_owner,p_name) then return null; end if;
 if p_width is null then return p_name; end if;
 select * into child from dwya_identity.media_ledger where owner_id=p_owner and parent_name=p_name and pixel_width=p_width;
 if not found then return p_name; end if;
 if child.state<>'promoted' or not exists(select 1 from storage.objects o where o.bucket_id='profile-images' and o.name=child.name and dwya_identity.object_size(o.metadata)=child.size_bytes) then return null; end if;
 return child.name;
end $$;

create function dwya_identity.private_media_ready(p_owner uuid,p_name text) returns boolean
language sql stable security definer set search_path='' as $$
 select dwya_identity.owner_ready(p_owner) and dwya_identity.media_name_ok(p_owner,p_name)
 and exists(select 1 from dwya_identity.media_ledger where owner_id=p_owner and name=p_name and parent_name is null and state in ('staged','promoted'))
$$;

create function dwya_identity.public_media_variants(p_owner uuid,p_doc jsonb) returns jsonb
language sql stable security definer set search_path='' as $$
 select coalesce(jsonb_object_agg('/media/'||p.name,
      (select jsonb_agg(item order by (item->>'width')::integer) from (
       select jsonb_build_object('url','/media/'||p.name||'?w='||m.pixel_width,'width',m.pixel_width) item
       from dwya_identity.media_ledger m
       where m.owner_id=p_owner and m.parent_name=p.name and m.state='promoted'
         and exists(select 1 from storage.objects o where o.bucket_id='profile-images' and o.name=m.name and dwya_identity.object_size(o.metadata)=m.size_bytes)
       union all select jsonb_build_object('url','/media/'||p.name,'width',p.pixel_width)
      ) candidates)
   ),'{}'::jsonb)
 from dwya_identity.media_ledger p
 where p.owner_id=p_owner and p.parent_name is null and p.state='promoted' and p.pixel_width>=64
 and '/media/'||p.name in (p_doc->>'avatar',p_doc->'appearance'->>'banner')
 and dwya_identity.media_is_public(p_owner,p.name)
 and exists(select 1 from dwya_identity.media_ledger m where m.owner_id=p_owner and m.parent_name=p.name and m.state='promoted'
   and exists(select 1 from storage.objects o where o.bucket_id='profile-images' and o.name=m.name and dwya_identity.object_size(o.metadata)=m.size_bytes))
$$;

create or replace function dwya_identity.get_public_profile(p_username text) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare p public.profiles%rowtype; safe_doc jsonb;
begin
 select * into p from public.profiles where username=p_username;
 if not found or not dwya_identity.owner_ready(p.owner_id) or
   p.published->>'username' is distinct from p.username or
   not dwya_identity.validate_draft(p.owner_id,p.published,p.username) then return null; end if;
 if p.published->>'avatar' like '/api/profile-settings/media/%'
   or p.published->'appearance'->>'banner' like '/api/profile-settings/media/%'
   or p.published->'seo'->>'image' like '/api/profile-settings/media/%'
   or exists(select 1 from jsonb_array_elements(p.published->'links') li where li->>'customIcon' like '/api/profile-settings/media/%')
   then return null; end if;
 safe_doc:=jsonb_set(p.published,'{links}',coalesce((select jsonb_agg(li) from jsonb_array_elements(p.published->'links') li
    where li->>'visible'='true'),'[]'::jsonb));
 return jsonb_build_object('published',safe_doc,'updated_at',p.updated_at,'media_variants',dwya_identity.public_media_variants(p.owner_id,safe_doc));
end $$;

create or replace function dwya_identity.media_referenced(p_owner uuid,p_name text) returns boolean
language sql stable security definer set search_path='' as $$
 with ref as (select coalesce((select parent_name from dwya_identity.media_ledger where owner_id=p_owner and name=p_name),p_name) n)
 select exists(select 1 from public.profile_drafts d cross join lateral dwya_identity.image_refs(d.draft,false) i
   where d.owner_id=p_owner and i in ('/api/profile-settings/media/'||(select n from ref),'/media/'||(select n from ref)))
  or exists(select 1 from public.profiles p cross join lateral dwya_identity.image_refs(p.published,true) i
   where p.owner_id=p_owner and i='/media/'||(select n from ref))
$$;

create or replace function dwya_identity.release_media(p_owner uuid,p_name text) returns boolean
language plpgsql security definer set search_path='' as $$
begin
 if not dwya_identity.media_name_ok(p_owner,p_name) then return false; end if;
 perform 1 from dwya_identity.accounts where owner_id=p_owner for update;
 if not found then return false; end if;
 if exists(select 1 from dwya_identity.media_ledger child where child.owner_id=p_owner and child.parent_name=p_name)
  or dwya_identity.media_referenced(p_owner,p_name) or exists(select 1 from storage.objects
   where name=p_name and bucket_id in ('profile-images','profile-images-staging')) then return false; end if;
 delete from dwya_identity.media_ledger where owner_id=p_owner and name=p_name;
 return found;
end $$;

create or replace function dwya_identity.claim_media_gc(p_limit integer) returns jsonb
language plpgsql security definer set search_path='' as $$
declare answer jsonb;
begin
 if p_limit is null or p_limit not between 1 and 100 then return '[]'::jsonb; end if;
 with eligible as (
  select m.name from dwya_identity.media_ledger m join dwya_identity.accounts a using(owner_id)
  where m.changed_at<now()-interval '24 hours' and not a.deletion_pending
    and not dwya_identity.media_referenced(m.owner_id,m.name)
     and not exists(select 1 from dwya_identity.media_ledger child where child.owner_id=m.owner_id and child.parent_name=m.name)
  order by m.changed_at limit p_limit for update of a,m skip locked
 ), claimed as (
  update dwya_identity.media_ledger m set state='gc_pending',changed_at=now()
  from eligible e where m.name=e.name returning m.owner_id,m.name
 ) select coalesce(jsonb_agg(jsonb_build_object('owner_id',owner_id,'name',name)),'[]'::jsonb) into answer from claimed;
 return answer;
end $$;

create function public.dwya_reserve_media_set(p_owner uuid,p_entries jsonb) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.reserve_media_set(p_owner,p_entries) $$;
revoke all on function public.dwya_reserve_media_set(uuid,jsonb) from public,anon,authenticated;
grant execute on function public.dwya_reserve_media_set(uuid,jsonb) to service_role;
revoke all on function dwya_identity.reserve_media_set(uuid,jsonb) from public,anon,authenticated;
grant execute on function dwya_identity.reserve_media_set(uuid,jsonb) to service_role;

create function public.dwya_finalize_media_set(p_owner uuid,p_name text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.finalize_media_set(p_owner,p_name) $$;
revoke all on function public.dwya_finalize_media_set(uuid,text) from public,anon,authenticated;
grant execute on function public.dwya_finalize_media_set(uuid,text) to service_role;
revoke all on function dwya_identity.finalize_media_set(uuid,text) from public,anon,authenticated;
grant execute on function dwya_identity.finalize_media_set(uuid,text) to service_role;

create function public.dwya_resolve_public_media(p_owner uuid,p_name text,p_width integer) returns text
language sql security invoker set search_path='' as $$ select dwya_identity.resolve_public_media(p_owner,p_name,p_width) $$;
revoke all on function public.dwya_resolve_public_media(uuid,text,integer) from public,anon,authenticated;
grant execute on function public.dwya_resolve_public_media(uuid,text,integer) to service_role;
revoke all on function dwya_identity.resolve_public_media(uuid,text,integer) from public,anon,authenticated;
grant execute on function dwya_identity.resolve_public_media(uuid,text,integer) to service_role;

create function public.dwya_private_media_ready(p_owner uuid,p_name text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.private_media_ready(p_owner,p_name) $$;
revoke all on function public.dwya_private_media_ready(uuid,text) from public,anon,authenticated;
grant execute on function public.dwya_private_media_ready(uuid,text) to service_role;
revoke all on function dwya_identity.private_media_ready(uuid,text) from public,anon,authenticated;
grant execute on function dwya_identity.private_media_ready(uuid,text) to service_role;

revoke all on function dwya_identity.public_media_variants(uuid,jsonb) from public,anon,authenticated,service_role;

-- 20261229235000_deletion_only_sessions.sql sha256 313e06f6aa1c15ca49b2b7cbcfaa181aa7152f04f6040ae1f5f0507470f4883c
-- Local candidate: one-purpose authenticated deletion continuation. Never reopens owner_ready.

create table dwya_identity.deletion_sessions(
 owner_id uuid primary key references dwya_identity.accounts(owner_id) on delete cascade,
 sid uuid not null unique, provider_sid uuid not null unique,
 created_at timestamptz not null default clock_timestamp(),
 expires_at timestamptz not null,
 check(expires_at>created_at and expires_at<=created_at+interval '5 minutes')
);
create table dwya_identity.deletion_attempts(
 owner_id uuid primary key references dwya_identity.accounts(owner_id) on delete cascade,
 attempt_id uuid not null unique, expires_at timestamptz not null
);
alter table dwya_identity.deletion_sessions enable row level security;
alter table dwya_identity.deletion_attempts enable row level security;
revoke all on table dwya_identity.deletion_sessions,dwya_identity.deletion_attempts from public,anon,authenticated,service_role;
create function dwya_identity.pending_native_session_valid(p_owner uuid,p_native_sid uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select exists(select 1 from dwya_identity.accounts a
 join auth.users u on u.id=a.owner_id join auth.sessions s on s.user_id=a.owner_id
 where a.owner_id=p_owner and a.deletion_pending and u.email_confirmed_at is not null and u.deleted_at is null
  and not coalesce(u.is_anonymous,false) and (u.banned_until is null or u.banned_until<=now())
  and s.id=p_native_sid and s.created_at>a.sessions_valid_after and (s.not_after is null or s.not_after>now()))
 $$;
create function dwya_identity.create_deletion_session(p_owner uuid,p_sid uuid,p_native_sid uuid,p_exp timestamptz) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare stamp timestamptz:=clock_timestamp();
 begin
 if p_sid is null or p_native_sid is null or p_exp is null or p_exp<=stamp or p_exp>stamp+interval '5 minutes' then return false;end if;
 perform 1 from dwya_identity.accounts where owner_id=p_owner for update;
 if not found or not dwya_identity.pending_native_session_valid(p_owner,p_native_sid) then return false;end if;
 insert into dwya_identity.deletion_sessions(owner_id,sid,provider_sid,created_at,expires_at)
 values(p_owner,p_sid,p_native_sid,stamp,p_exp)
 on conflict(owner_id) do update set sid=excluded.sid,provider_sid=excluded.provider_sid,created_at=excluded.created_at,expires_at=excluded.expires_at
 where dwya_identity.deletion_sessions.sid<>excluded.sid and dwya_identity.deletion_sessions.provider_sid<>excluded.provider_sid;
 return found;
 end $$;
create function dwya_identity.deletion_session_valid(p_owner uuid,p_sid uuid,p_native_sid uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select dwya_identity.pending_native_session_valid(p_owner,p_native_sid) and exists(
   select 1 from dwya_identity.deletion_sessions d where d.owner_id=p_owner and d.sid=p_sid and d.provider_sid=p_native_sid
    and d.expires_at>now())
 $$;
create function dwya_identity.revoke_deletion_session(p_owner uuid,p_sid uuid,p_native_sid uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 delete from dwya_identity.deletion_sessions where owner_id=p_owner and sid=p_sid and provider_sid=p_native_sid;
 return found;
 end$$;
-- A lease coordinates the initial deletion and all retries across processes.
-- Renewal must occur before each bounded provider operation; expired claims
-- cannot be revived. The account never leaves deletion_pending on failure.
create function dwya_identity.begin_deletion(p_owner uuid,p_normal_sid uuid,p_attempt uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 if p_attempt is null or not dwya_identity.lock_ready(p_owner) or not dwya_identity.session_valid(p_owner,p_normal_sid,false) then return false;end if;
 if not dwya_identity.mark_deletion(p_owner) then return false;end if;
 insert into dwya_identity.deletion_attempts(owner_id,attempt_id,expires_at) values(p_owner,p_attempt,clock_timestamp()+interval '2 minutes');
 return true;
 end$$;
create function dwya_identity.claim_deletion_retry(p_owner uuid,p_sid uuid,p_native_sid uuid,p_attempt uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 if p_attempt is null then return false;end if;
 perform 1 from dwya_identity.accounts where owner_id=p_owner for update;
 if not found or not dwya_identity.deletion_session_valid(p_owner,p_sid,p_native_sid) then return false;end if;
 insert into dwya_identity.deletion_attempts(owner_id,attempt_id,expires_at)
 values(p_owner,p_attempt,clock_timestamp()+interval '2 minutes')
 on conflict(owner_id) do update set attempt_id=excluded.attempt_id,expires_at=excluded.expires_at
 where dwya_identity.deletion_attempts.expires_at<=clock_timestamp() and dwya_identity.deletion_attempts.attempt_id<>excluded.attempt_id;
 if not found then return false;end if;
 if not dwya_identity.revoke_deletion_session(p_owner,p_sid,p_native_sid) then raise exception 'Deletion claim changed' using errcode='40001';end if;
 return true;
 end$$;
create function dwya_identity.renew_deletion_attempt(p_owner uuid,p_attempt uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 update dwya_identity.deletion_attempts d set expires_at=clock_timestamp()+interval '2 minutes'
 where d.owner_id=p_owner and d.attempt_id=p_attempt and d.expires_at>clock_timestamp() and
 exists(select 1 from dwya_identity.accounts a where a.owner_id=p_owner and a.deletion_pending);
 return found;
 end$$;
create function dwya_identity.finish_deletion_attempt(p_owner uuid,p_attempt uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 delete from dwya_identity.deletion_attempts where owner_id=p_owner and attempt_id=p_attempt;
 return found;
 end$$;
revoke all on function dwya_identity.pending_native_session_valid(uuid,uuid) from public,anon,authenticated,service_role;
create function public.dwya_create_deletion_session(p_owner uuid,p_sid uuid,p_native_sid uuid,p_exp timestamptz) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.create_deletion_session(p_owner,p_sid,p_native_sid,p_exp)$$;
revoke all on function public.dwya_create_deletion_session(uuid,uuid,uuid,timestamptz),dwya_identity.create_deletion_session(uuid,uuid,uuid,timestamptz) from public,anon,authenticated;
grant execute on function public.dwya_create_deletion_session(uuid,uuid,uuid,timestamptz),dwya_identity.create_deletion_session(uuid,uuid,uuid,timestamptz) to service_role;
create function public.dwya_deletion_session_valid(p_owner uuid,p_sid uuid,p_native_sid uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.deletion_session_valid(p_owner,p_sid,p_native_sid)$$;
revoke all on function public.dwya_deletion_session_valid(uuid,uuid,uuid),dwya_identity.deletion_session_valid(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_deletion_session_valid(uuid,uuid,uuid),dwya_identity.deletion_session_valid(uuid,uuid,uuid) to service_role;
create function public.dwya_revoke_deletion_session(p_owner uuid,p_sid uuid,p_native_sid uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.revoke_deletion_session(p_owner,p_sid,p_native_sid)$$;
revoke all on function public.dwya_revoke_deletion_session(uuid,uuid,uuid),dwya_identity.revoke_deletion_session(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_revoke_deletion_session(uuid,uuid,uuid),dwya_identity.revoke_deletion_session(uuid,uuid,uuid) to service_role;
create function public.dwya_begin_deletion(p_owner uuid,p_normal_sid uuid,p_attempt uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.begin_deletion(p_owner,p_normal_sid,p_attempt)$$;
revoke all on function public.dwya_begin_deletion(uuid,uuid,uuid),dwya_identity.begin_deletion(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_begin_deletion(uuid,uuid,uuid),dwya_identity.begin_deletion(uuid,uuid,uuid) to service_role;
create function public.dwya_claim_deletion_retry(p_owner uuid,p_sid uuid,p_native_sid uuid,p_attempt uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.claim_deletion_retry(p_owner,p_sid,p_native_sid,p_attempt)$$;
revoke all on function public.dwya_claim_deletion_retry(uuid,uuid,uuid,uuid),dwya_identity.claim_deletion_retry(uuid,uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_claim_deletion_retry(uuid,uuid,uuid,uuid),dwya_identity.claim_deletion_retry(uuid,uuid,uuid,uuid) to service_role;
create function public.dwya_renew_deletion_attempt(p_owner uuid,p_attempt uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.renew_deletion_attempt(p_owner,p_attempt)$$;
revoke all on function public.dwya_renew_deletion_attempt(uuid,uuid),dwya_identity.renew_deletion_attempt(uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_renew_deletion_attempt(uuid,uuid),dwya_identity.renew_deletion_attempt(uuid,uuid) to service_role;
create function public.dwya_finish_deletion_attempt(p_owner uuid,p_attempt uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.finish_deletion_attempt(p_owner,p_attempt)$$;
revoke all on function public.dwya_finish_deletion_attempt(uuid,uuid),dwya_identity.finish_deletion_attempt(uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_finish_deletion_attempt(uuid,uuid),dwya_identity.finish_deletion_attempt(uuid,uuid) to service_role;


-- 20261230150000_moderation_generic_v1.sql sha256 92a8a683ccc1ef75f403ecadc250b2a46dc20579b854b66840007a9a6830bcc8
-- DWYA generic moderation queue: private reports and reversible restrictions. No automatic retention
-- destruction, no proof of legal compliance; capacity and operator retention are release gates.

create table dwya_identity.moderation_reports(
 id uuid primary key default pg_catalog.gen_random_uuid(),
 target_owner uuid references dwya_identity.accounts(owner_id) on delete set null,
 username_snapshot text not null check(char_length(username_snapshot) between 1 and 40),
 kind text not null check(kind in ('signal','formal')),
 category text not null check(category in ('child_safety','harassment','privacy','impersonation','illegal_content','other')),
 description text check(description is null or char_length(description) between 1 and 800),
 reporter_name text check(reporter_name is null or char_length(reporter_name) between 1 and 120),
 reporter_email text check(reporter_email is null or char_length(reporter_email) between 1 and 254),
 created_at timestamptz not null default clock_timestamp(),
 state text not null default 'open' check(state in ('open','dismissed','restricted','restored','sustained')),
 reason text check(reason is null or char_length(reason) between 1 and 800),
 decision_at timestamptz,
 appeal_state text not null default 'none' check(appeal_state in ('none','pending','restored','sustained')),
 appeal_reason text check(appeal_reason is null or char_length(appeal_reason) between 1 and 800),
 appeal_decision_reason text check(appeal_decision_reason is null or char_length(appeal_decision_reason) between 1 and 800),
 check((kind='signal' and reporter_name is null and reporter_email is null) or (kind='formal' and reporter_name is not null and reporter_email is not null)),
 check((state='open' and reason is null and decision_at is null) or (state<>'open' and reason is not null and decision_at is not null)),
 check((appeal_state='none' and appeal_reason is null and appeal_decision_reason is null)
  or (appeal_state='pending' and state='restricted' and appeal_reason is not null and appeal_decision_reason is null)
  or (appeal_state='restored' and state='restored' and appeal_reason is not null and appeal_decision_reason is not null)
  or (appeal_state='sustained' and state in ('sustained','restored') and appeal_reason is not null and appeal_decision_reason is not null))
);
create index moderation_target_state_idx on dwya_identity.moderation_reports(target_owner,state);
create index moderation_queue_idx on dwya_identity.moderation_reports(created_at desc,id desc);
create table dwya_identity.moderation_audit(
 id uuid primary key default pg_catalog.gen_random_uuid(),
 report_id uuid not null references dwya_identity.moderation_reports(id) on delete restrict,
 actor uuid references dwya_identity.accounts(owner_id) on delete set null,
 event text not null check(event in ('detail','dismiss','restrict','restore','appeal_submitted','appeal_restored','appeal_sustained')),
 decision_reason text check(decision_reason is null or char_length(decision_reason) between 1 and 800),
 created_at timestamptz not null default clock_timestamp()
);
create index moderation_audit_report_idx on dwya_identity.moderation_audit(report_id,created_at);
alter table dwya_identity.moderation_reports enable row level security;
alter table dwya_identity.moderation_audit enable row level security;
revoke all on table dwya_identity.moderation_reports,dwya_identity.moderation_audit from public,anon,authenticated,service_role;
create function dwya_identity.is_public_suspended(p_owner uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select exists(select 1 from dwya_identity.moderation_reports
  where target_owner=p_owner and state in ('restricted','sustained'))
$$;
create function dwya_identity.moderation_log(p_actor uuid,p_report uuid,p_event text,p_reason text default null) returns boolean
 language plpgsql security definer set search_path='' as $$
 begin
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:moderation-audit',0));
  if (select count(*) from dwya_identity.moderation_audit)>=20000 then
   raise exception 'Moderation temporarily unavailable' using errcode='54000'; end if;
  insert into dwya_identity.moderation_audit(report_id,actor,event,decision_reason) values(p_report,p_actor,p_event,p_reason);
  return true;
 end $$;
-- The BFF must also validate the private admin UUID + factor allowlist. Native AAL2
-- factor binding is checked again here; service key is not an end-user authorization.
create function dwya_identity.moderation_admin_ok(p_actor uuid,p_native_sid uuid,p_factor_id uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select coalesce(dwya_identity.admin_factor_valid(p_actor,p_native_sid,p_factor_id),false)
$$;
create function dwya_identity.report_profile(p_username text,p_kind text,p_category text,p_description text,p_reporter_name text,p_reporter_email text) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare owner uuid; details text:=nullif(trim(p_description),''); reporter text:=nullif(trim(p_reporter_name),''); contact text:=nullif(trim(p_reporter_email),'');
 begin
  if p_username is null or char_length(p_username) not between 1 and 40
    or p_kind is null or p_kind not in ('signal','formal') or p_category is null
    or p_category not in ('child_safety','harassment','privacy','impersonation','illegal_content','other')
    or (p_description is not null and char_length(p_description)>800)
    or (p_reporter_name is not null and char_length(p_reporter_name)>120)
    or (p_reporter_email is not null and char_length(p_reporter_email)>254)
    or (p_kind='signal' and (reporter is not null or contact is not null))
    or (p_kind='formal' and (reporter is null or contact is null or contact !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$')) then return false; end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:moderation-queue',0));
  if (select count(*) from dwya_identity.moderation_reports)>=5000
   or (p_kind='signal' and (select count(*) from dwya_identity.moderation_reports where kind='signal')>=4000) then
   raise exception 'Moderation temporarily unavailable' using errcode='54000'; end if;
  select a.owner_id into owner from public.profiles p join dwya_identity.accounts a using(owner_id)
   where p.username=p_username and dwya_identity.owner_ready(a.owner_id) for key share of a;
  if not found then return false; end if;
  if (select count(*) from dwya_identity.moderation_reports r where r.target_owner=owner and r.state in ('open','restricted','sustained'))>=50
   or (p_kind='signal' and (select count(*) from dwya_identity.moderation_reports r where r.target_owner=owner and r.kind='signal' and r.state in ('open','restricted','sustained'))>=40) then
   raise exception 'Moderation temporarily unavailable' using errcode='54000'; end if;
  insert into dwya_identity.moderation_reports(target_owner,username_snapshot,kind,category,description,reporter_name,reporter_email)
   values(owner,p_username,p_kind,p_category,details,reporter,contact);
  return true;
 end $$;
create function dwya_identity.admin_reports(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_limit integer,p_cursor uuid) returns jsonb
 language plpgsql stable security definer set search_path='' as $$
 declare cursor_at timestamptz; answer jsonb; next_id uuid;
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) or p_limit is null or p_limit not between 1 and 50 then return null; end if;
  if p_cursor is not null then
   select created_at into cursor_at from dwya_identity.moderation_reports where id=p_cursor;
   if not found then return jsonb_build_object('reports','[]'::jsonb,'nextCursor',null); end if;
  end if;
  with page as (
   select id,created_at,kind,category,state,appeal_state,decision_at from dwya_identity.moderation_reports
    where p_cursor is null or (created_at,id)<(cursor_at,p_cursor)
    order by created_at desc,id desc limit p_limit+1
  ), clipped as (select * from page order by created_at desc,id desc limit p_limit)
  select coalesce(jsonb_agg(jsonb_build_object('id',id,'createdAt',created_at,'kind',kind,'category',category,
    'state',state,'appealState',appeal_state,'decisionAt',decision_at) order by created_at desc,id desc),'[]'::jsonb),
    case when (select count(*) from page)>p_limit then (array_agg(id order by created_at desc,id desc))[p_limit] else null end
   into answer,next_id from clipped;
  return jsonb_build_object('reports',answer,'nextCursor',next_id);
 end $$;
create function dwya_identity.admin_report_detail(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_report uuid) returns jsonb
 language plpgsql security definer set search_path='' as $$
 declare r dwya_identity.moderation_reports%rowtype;
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) then return null; end if;
  select * into r from dwya_identity.moderation_reports where id=p_report for key share;
  if not found then return null; end if;
  perform dwya_identity.moderation_log(p_actor,p_report,'detail');
  return jsonb_build_object('id',r.id,'username',r.username_snapshot,'kind',r.kind,'category',r.category,'state',r.state,
   'createdAt',r.created_at,'decisionAt',r.decision_at,'appealState',r.appeal_state,'description',r.description,
   'reporterName',r.reporter_name,'reporterEmail',r.reporter_email,'reason',r.reason,
   'appealReason',r.appeal_reason,'appealDecisionReason',r.appeal_decision_reason);
 end $$;
create function dwya_identity.admin_resolve_report(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_report uuid,p_action text,p_reason text) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare owner uuid; changed boolean:=false; why text:=nullif(trim(p_reason),'');
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) or p_action is null or p_action not in ('dismiss','restrict','restore')
   or why is null or char_length(p_reason)>800 then return false; end if;
  select target_owner into owner from dwya_identity.moderation_reports where id=p_report;
  if not found then return false; end if;
  -- Same account lock as publish/media promotion; no update can race with restriction.
  if owner is not null then perform 1 from dwya_identity.accounts where owner_id=owner for update; end if;
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) then return false; end if;
  if p_action in ('dismiss','restrict') then
   update dwya_identity.moderation_reports set state=case p_action when 'dismiss' then 'dismissed' else 'restricted' end,
       reason=why,decision_at=clock_timestamp() where id=p_report and state='open';
   changed:=found;
  else
   update dwya_identity.moderation_reports set state='restored',reason=why,decision_at=clock_timestamp(),
      appeal_state=case when appeal_state='pending' then 'restored' else appeal_state end,
      appeal_decision_reason=case when appeal_state='pending' then why else appeal_decision_reason end
    where id=p_report and state in ('restricted','sustained');
   changed:=found;
  end if;
  if not changed then return false; end if;
  perform dwya_identity.moderation_log(p_actor,p_report,p_action,why);
  return true;
 end $$;
create function dwya_identity.owner_moderation(p_owner uuid) returns jsonb
 language sql stable security definer set search_path='' as $$
 select case when not dwya_identity.owner_ready(p_owner) then null else jsonb_build_object('notices',coalesce(
  (select jsonb_agg(jsonb_build_object('id',r.id,'state',r.state,'decisionAt',r.decision_at,'appealState',r.appeal_state,
   'reason',r.reason,'appealReason',r.appeal_reason,'appealDecisionReason',r.appeal_decision_reason)
    order by r.decision_at desc,r.id desc)
   from (select * from dwya_identity.moderation_reports where target_owner=p_owner and state in ('restricted','restored','sustained')
     order by case when state in ('restricted','sustained') then 0 else 1 end,decision_at desc,id desc limit 50) r),'[]'::jsonb)) end
$$;
create function dwya_identity.submit_appeal(p_owner uuid,p_report uuid,p_reason text) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare why text:=nullif(trim(p_reason),'');
 begin
  if why is null or char_length(p_reason)>800 or not dwya_identity.lock_ready(p_owner) then return false; end if;
  update dwya_identity.moderation_reports set appeal_state='pending',appeal_reason=why
    where id=p_report and target_owner=p_owner and state='restricted' and appeal_state='none';
  if not found then return false; end if;
  perform dwya_identity.moderation_log(p_owner,p_report,'appeal_submitted');
  return true;
 end $$;
create function dwya_identity.admin_resolve_appeal(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_report uuid,p_action text,p_reason text) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare owner uuid; why text:=nullif(trim(p_reason),'');
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) or p_action is null or p_action not in ('restore','sustain')
   or why is null or char_length(p_reason)>800 then return false; end if;
  select target_owner into owner from dwya_identity.moderation_reports where id=p_report;
  if not found then return false; end if;
  if owner is not null then perform 1 from dwya_identity.accounts where owner_id=owner for update; end if;
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) then return false; end if;
  update dwya_identity.moderation_reports set state=case when p_action='restore' then 'restored' else 'sustained' end,
     appeal_state=case when p_action='restore' then 'restored' else 'sustained' end,appeal_decision_reason=why
    where id=p_report and state='restricted' and appeal_state='pending';
  if not found then return false; end if;
  perform dwya_identity.moderation_log(p_actor,p_report,case when p_action='restore' then 'appeal_restored' else 'appeal_sustained' end,why);
  return true;
 end $$;


-- No age declaration or age-policy state on this pre-age candidate.
-- Public moderation restriction never revokes a legitimate owner's private
-- access, export, account deletion, correction or ability to appeal.
create function dwya_identity.publication_allowed(p_owner uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select coalesce(dwya_identity.owner_ready(p_owner) and not dwya_identity.is_public_suspended(p_owner),false)
$$;
create function public.dwya_publication_allowed(p_owner uuid) returns boolean
 language sql security invoker set search_path='' as $$ select dwya_identity.publication_allowed(p_owner) $$;
revoke all on function dwya_identity.publication_allowed(uuid),public.dwya_publication_allowed(uuid) from public,anon,authenticated;
grant execute on function dwya_identity.publication_allowed(uuid),public.dwya_publication_allowed(uuid) to service_role;

-- Retention must not silently reverse an active restriction after pruning its
-- history. Account deletion keeps the existing FK SET NULL path; this guard
-- is only for active reports with a surviving target account.
create function dwya_identity.guard_active_moderation_report_delete() returns trigger
 language plpgsql set search_path='' as $$
 begin
  if old.target_owner is not null and old.state in ('restricted','sustained') then
   raise exception 'Active moderation restriction must be resolved before retention' using errcode='23514';
  end if;
  return old;
 end $$;
revoke all on function dwya_identity.guard_active_moderation_report_delete() from public,anon,authenticated,service_role;
create trigger active_moderation_report_delete_guard before delete on dwya_identity.moderation_reports
 for each row execute function dwya_identity.guard_active_moderation_report_delete();

create or replace function dwya_identity.get_public_profile(p_username text) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare p public.profiles%rowtype; safe_doc jsonb;
begin
 select * into p from public.profiles where username=p_username;
 if not found or not dwya_identity.owner_ready(p.owner_id) or dwya_identity.is_public_suspended(p.owner_id) or
   p.published->>'username' is distinct from p.username or
   not dwya_identity.validate_draft(p.owner_id,p.published,p.username) then return null; end if;
 if p.published->>'avatar' like '/api/profile-settings/media/%'
   or p.published->'appearance'->>'banner' like '/api/profile-settings/media/%'
   or p.published->'seo'->>'image' like '/api/profile-settings/media/%'
   or exists(select 1 from jsonb_array_elements(p.published->'links') li where li->>'customIcon' like '/api/profile-settings/media/%')
   then return null; end if;
 safe_doc:=jsonb_set(p.published,'{links}',coalesce((select jsonb_agg(li) from jsonb_array_elements(p.published->'links') li
    where li->>'visible'='true'),'[]'::jsonb));
 return jsonb_build_object('published',safe_doc,'updated_at',p.updated_at,'media_variants',dwya_identity.public_media_variants(p.owner_id,safe_doc));
end $$;

create or replace function dwya_identity.media_is_public(p_owner uuid,p_name text) returns boolean
language sql stable security definer set search_path='' as $$
 select dwya_identity.media_name_ok(p_owner,p_name) and dwya_identity.owner_ready(p_owner) and not dwya_identity.is_public_suspended(p_owner)
 and exists(select 1 from public.profiles p cross join lateral dwya_identity.image_refs(p.published,true) i
   where p.owner_id=p_owner and i='/media/'||p_name)
 and not exists(select 1 from dwya_identity.media_ledger where name=p_name and (state<>'promoted' or parent_name is not null))
$$;

create function public.dwya_report_profile(p_username text,p_kind text,p_category text,p_description text,p_reporter_name text,p_reporter_email text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.report_profile(p_username,p_kind,p_category,p_description,p_reporter_name,p_reporter_email) $$;
revoke all on function public.dwya_report_profile(text,text,text,text,text,text),dwya_identity.report_profile(text,text,text,text,text,text) from public,anon,authenticated;
grant execute on function public.dwya_report_profile(text,text,text,text,text,text),dwya_identity.report_profile(text,text,text,text,text,text) to service_role;

create function public.dwya_admin_reports(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_limit integer,p_cursor uuid) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.admin_reports(p_actor,p_native_sid,p_factor_id,p_limit,p_cursor) $$;
revoke all on function public.dwya_admin_reports(uuid,uuid,uuid,integer,uuid),dwya_identity.admin_reports(uuid,uuid,uuid,integer,uuid) from public,anon,authenticated;
grant execute on function public.dwya_admin_reports(uuid,uuid,uuid,integer,uuid),dwya_identity.admin_reports(uuid,uuid,uuid,integer,uuid) to service_role;

create function public.dwya_admin_report_detail(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_report uuid) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.admin_report_detail(p_actor,p_native_sid,p_factor_id,p_report) $$;
revoke all on function public.dwya_admin_report_detail(uuid,uuid,uuid,uuid),dwya_identity.admin_report_detail(uuid,uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_admin_report_detail(uuid,uuid,uuid,uuid),dwya_identity.admin_report_detail(uuid,uuid,uuid,uuid) to service_role;

create function public.dwya_admin_resolve_report(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_report uuid,p_action text,p_reason text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.admin_resolve_report(p_actor,p_native_sid,p_factor_id,p_report,p_action,p_reason) $$;
revoke all on function public.dwya_admin_resolve_report(uuid,uuid,uuid,uuid,text,text),dwya_identity.admin_resolve_report(uuid,uuid,uuid,uuid,text,text) from public,anon,authenticated;
grant execute on function public.dwya_admin_resolve_report(uuid,uuid,uuid,uuid,text,text),dwya_identity.admin_resolve_report(uuid,uuid,uuid,uuid,text,text) to service_role;

create function public.dwya_owner_moderation(p_owner uuid) returns jsonb
language sql security invoker set search_path='' as $$ select dwya_identity.owner_moderation(p_owner) $$;
revoke all on function public.dwya_owner_moderation(uuid),dwya_identity.owner_moderation(uuid) from public,anon,authenticated;
grant execute on function public.dwya_owner_moderation(uuid),dwya_identity.owner_moderation(uuid) to service_role;

create function public.dwya_submit_appeal(p_owner uuid,p_report uuid,p_reason text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.submit_appeal(p_owner,p_report,p_reason) $$;
revoke all on function public.dwya_submit_appeal(uuid,uuid,text),dwya_identity.submit_appeal(uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.dwya_submit_appeal(uuid,uuid,text),dwya_identity.submit_appeal(uuid,uuid,text) to service_role;

create function public.dwya_admin_resolve_appeal(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_report uuid,p_action text,p_reason text) returns boolean
language sql security invoker set search_path='' as $$ select dwya_identity.admin_resolve_appeal(p_actor,p_native_sid,p_factor_id,p_report,p_action,p_reason) $$;
revoke all on function public.dwya_admin_resolve_appeal(uuid,uuid,uuid,uuid,text,text),dwya_identity.admin_resolve_appeal(uuid,uuid,uuid,uuid,text,text) from public,anon,authenticated;
grant execute on function public.dwya_admin_resolve_appeal(uuid,uuid,uuid,uuid,text,text),dwya_identity.admin_resolve_appeal(uuid,uuid,uuid,uuid,text,text) to service_role;

revoke all on function dwya_identity.is_public_suspended(uuid),dwya_identity.moderation_log(uuid,uuid,text,text),dwya_identity.moderation_admin_ok(uuid,uuid,uuid) from public,anon,authenticated,service_role;


-- The authoritative write and promotion checks use the existing account lock.
create or replace function dwya_identity.publish_profile(p_owner uuid,p_revision uuid) returns timestamptz
language plpgsql security definer set search_path='' as $$
declare current_revision uuid; d jsonb; payload jsonb; li jsonb; links jsonb:='[]'::jsonb; new_name text; stamp timestamptz:=now();
begin
 if not dwya_identity.lock_ready(p_owner) or not dwya_identity.publication_allowed(p_owner) then return null; end if;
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
 if not dwya_identity.publication_allowed(p_owner) then return null; end if;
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
 if not dwya_identity.media_name_ok(p_owner,p_name) or not dwya_identity.lock_ready(p_owner) or not dwya_identity.publication_allowed(p_owner) then return false; end if;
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



-- 20261230150100_moderation_priority_v2.sql sha256 a8bd69c0f46158ad3c309215cc61e4eea256e3155cbdabba1ccbc30f8cf5be06
-- DWYA candidate: child-safety triage order only, no automatic judgment.
-- A reporter-selected category does not establish facts, identity or guilt.
-- Category is immutable through existing app RPCs; review/appeal changes
-- state without changing the sort key. Keep UUID cursor and JSON shape.

create index moderation_queue_child_safety_idx on dwya_identity.moderation_reports
 ((category='child_safety') desc,created_at desc,id desc);
create or replace function dwya_identity.admin_reports(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_limit integer,p_cursor uuid) returns jsonb
 language plpgsql stable security definer set search_path='' as $$
 declare cursor_at timestamptz; cursor_child_safety boolean; answer jsonb; next_id uuid;
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) or p_limit is null or p_limit not between 1 and 50 then return null; end if;
  if p_cursor is not null then
   select created_at,(category='child_safety') into cursor_at,cursor_child_safety from dwya_identity.moderation_reports where id=p_cursor;
   if not found then return jsonb_build_object('reports','[]'::jsonb,'nextCursor',null); end if;
  end if;
  with page as (
   select id,created_at,kind,category,state,appeal_state,decision_at,(category='child_safety') as child_safety_priority from dwya_identity.moderation_reports
    where p_cursor is null or ((category='child_safety'),created_at,id)<(cursor_child_safety,cursor_at,p_cursor)
    order by child_safety_priority desc,created_at desc,id desc limit p_limit+1
  ), clipped as (select * from page order by child_safety_priority desc,created_at desc,id desc limit p_limit)
  select coalesce(jsonb_agg(jsonb_build_object('id',id,'createdAt',created_at,'kind',kind,'category',category,
    'state',state,'appealState',appeal_state,'decisionAt',decision_at) order by child_safety_priority desc,created_at desc,id desc),'[]'::jsonb),
    case when (select count(*) from page)>p_limit then (array_agg(id order by child_safety_priority desc,created_at desc,id desc))[p_limit] else null end
   into answer,next_id from clipped;
  return jsonb_build_object('reports',answer,'nextCursor',next_id);
 end $$;
-- CREATE OR REPLACE preserves ACL; explicit least privilege defense in depth.
revoke all on function dwya_identity.admin_reports(uuid,uuid,uuid,integer,uuid)
 from public,anon,authenticated;
grant execute on function dwya_identity.admin_reports(uuid,uuid,uuid,integer,uuid) to service_role;


-- 20261230150200_report_reference_generic_v2.sql sha256 7550a5ef034d72b2527fb181d8ca2003df0df54bdfee2560b315d49bd4c59cb6
-- DWYA generic candidate, after moderation and triage priority.
-- Opaque version refers to a stored public publication, not raw material, age,
-- content merit, reporter identity or claimed authority.

alter table public.profiles add column publication_revision uuid not null default pg_catalog.gen_random_uuid();
create unique index profiles_publication_revision_idx on public.profiles(publication_revision);
create function dwya_identity.guard_publication_revision() returns trigger
 language plpgsql set search_path='' as $$
 begin
  if tg_op='INSERT' then new.publication_revision:=pg_catalog.gen_random_uuid();
  elsif new.published is distinct from old.published or new.username is distinct from old.username
   then new.publication_revision:=pg_catalog.gen_random_uuid();
  else new.publication_revision:=old.publication_revision; end if;
  return new;
 end $$;
revoke all on function dwya_identity.guard_publication_revision() from public,anon,authenticated,service_role;
create trigger publication_revision_guard before insert or update on public.profiles
 for each row execute function dwya_identity.guard_publication_revision();
revoke all on table public.profiles from public,anon,authenticated,service_role;

alter table dwya_identity.moderation_reports
 add column observed_publication_revision uuid,
 add column reference_kind text not null default 'whole_profile',
 add column reference_field text,
 add column reference_link_id uuid,
 add column reference_status text not null default 'version_unconfirmed',
 add column reporter_role_declared text,
 add constraint moderation_reference_shape check(
  (reference_kind='whole_profile' and reference_field is null and reference_link_id is null)
  or (reference_kind='profile_text' and reference_field is not null and reference_field in ('name','bio','role','location','availability') and reference_link_id is null)
  or (reference_kind='profile_media' and reference_field is not null and reference_field in ('avatar','banner','seo_image') and reference_link_id is null)
  or (reference_kind in ('link','link_icon') and reference_field is null and reference_link_id is not null)),
 add constraint moderation_reference_status check(reference_status in ('matched','unavailable','version_unconfirmed','ambiguous')
  and (reference_status<>'matched' or observed_publication_revision is not null)),
 add constraint moderation_declared_role check(reporter_role_declared is null or
   (kind='formal' and reporter_role_declared in ('victim','representative','public_prosecutor','police','rights_entity','other')));
revoke all on table dwya_identity.moderation_reports from public,anon,authenticated,service_role;

create or replace function dwya_identity.get_public_profile(p_username text) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare p public.profiles%rowtype; safe_doc jsonb;
begin
 select * into p from public.profiles where username=p_username;
 if not found or not dwya_identity.owner_ready(p.owner_id) or dwya_identity.is_public_suspended(p.owner_id) or
   p.published->>'username' is distinct from p.username or
   not dwya_identity.validate_draft(p.owner_id,p.published,p.username) then return null; end if;
 if p.published->>'avatar' like '/api/profile-settings/media/%'
   or p.published->'appearance'->>'banner' like '/api/profile-settings/media/%'
   or p.published->'seo'->>'image' like '/api/profile-settings/media/%'
   or exists(select 1 from jsonb_array_elements(p.published->'links') li where li->>'customIcon' like '/api/profile-settings/media/%')
   then return null; end if;
 safe_doc:=jsonb_set(p.published,'{links}',coalesce((select jsonb_agg(li) from jsonb_array_elements(p.published->'links') li
    where li->>'visible'='true'),'[]'::jsonb));
 return jsonb_build_object('published',safe_doc,'updated_at',p.updated_at,'report_revision',p.publication_revision,'media_variants',dwya_identity.public_media_variants(p.owner_id,safe_doc));
end $$;

create function dwya_identity.report_profile_referenced(p_username text,p_kind text,p_category text,p_description text,p_reporter_name text,p_reporter_email text,
 p_observed_version uuid,p_reference_kind text,p_reference_field text,p_reference_link_id uuid,p_projection_match boolean,p_reporter_role text) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare owner uuid; revision uuid; projection jsonb; doc jsonb; candidate jsonb; candidate_count integer; image_ref text; ref_status text:='unavailable'; details text:=nullif(trim(p_description),''); reporter text:=nullif(trim(p_reporter_name),''); contact text:=nullif(trim(p_reporter_email),'');
 begin
  if p_username is null or char_length(p_username) not between 1 and 40
    or p_kind is null or p_kind not in ('signal','formal') or p_category is null
    or p_category not in ('child_safety','harassment','privacy','impersonation','illegal_content','other')
    or (p_description is not null and char_length(p_description)>800)
    or (p_reporter_name is not null and char_length(p_reporter_name)>120)
    or (p_reporter_email is not null and char_length(p_reporter_email)>254)
    or (p_kind='signal' and (reporter is not null or contact is not null))
    or (p_kind='formal' and (reporter is null or contact is null or contact !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$'))
    or (p_reporter_role is not null and (p_kind<>'formal' or p_reporter_role not in ('victim','representative','public_prosecutor','police','rights_entity','other')))
    or not coalesce(
       (p_reference_kind='whole_profile' and p_reference_field is null and p_reference_link_id is null)
       or (p_reference_kind='profile_text' and p_reference_field in ('name','bio','role','location','availability') and p_reference_link_id is null)
       or (p_reference_kind='profile_media' and p_reference_field in ('avatar','banner','seo_image') and p_reference_link_id is null)
       or (p_reference_kind in ('link','link_icon') and p_reference_field is null and p_reference_link_id is not null),false)
  then return false; end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:moderation-queue',0));
  if (select count(*) from dwya_identity.moderation_reports)>=5000
   or (p_kind='signal' and (select count(*) from dwya_identity.moderation_reports where kind='signal')>=4000) then
   raise exception 'Moderation temporarily unavailable' using errcode='54000'; end if;
  -- Initial lookup is not authoritative. Acquire the same account lock used
  -- by publication, deletion and moderation, then re-read profile + version.
  -- FOR SHARE on profile row also rejects concurrent change with stricter
  -- transaction isolation rather than matching an older snapshot silently.
  select p.owner_id into owner from public.profiles p where p.username=p_username;
  if not found or not dwya_identity.lock_ready(owner) then return false; end if;
  select p.publication_revision into revision from public.profiles p
   where p.owner_id=owner and p.username=p_username for share;
  if not found then return false; end if;
  if (select count(*) from dwya_identity.moderation_reports r where r.target_owner=owner and r.state in ('open','restricted','sustained'))>=50
   or (p_kind='signal' and (select count(*) from dwya_identity.moderation_reports r where r.target_owner=owner and r.kind='signal' and r.state in ('open','restricted','sustained'))>=40) then
   raise exception 'Moderation temporarily unavailable' using errcode='54000'; end if;
  -- Current public projection only, under locks. Do not return it to submitter
  -- or persist its content. Missing, stale and unsafe references still file
  -- a neutral report when target exists, but are not validated evidence.
  projection:=dwya_identity.get_public_profile(p_username);
  if projection is not null and projection->>'report_revision'=revision::text then
   if p_observed_version is distinct from revision then
    ref_status:='version_unconfirmed';
   else
    doc:=projection->'published';
    if p_reference_kind='whole_profile' then
     if p_projection_match is true then ref_status:='matched'; end if;
    elsif p_reference_kind='profile_text' then
     if p_projection_match is true and dwya_identity.text_ok(doc->p_reference_field,1,240)
       and nullif(trim(doc->>p_reference_field),'') is not null
       and (p_reference_field<>'availability' or doc->'available'='true'::jsonb)
     then ref_status:='matched'; end if;
    elsif p_reference_kind='profile_media' then
     image_ref:=case p_reference_field when 'avatar' then doc->>'avatar'
       when 'banner' then doc->'appearance'->>'banner' when 'seo_image' then doc->'seo'->>'image' end;
    else
     select count(*)::integer into candidate_count from jsonb_array_elements(doc->'links') li
      where lower(li->>'id')=p_reference_link_id::text and li->'visible'='true'::jsonb;
     if candidate_count>1 then ref_status:='ambiguous';
     elsif candidate_count=1 then
      select li into candidate from jsonb_array_elements(doc->'links') li
       where lower(li->>'id')=p_reference_link_id::text and li->'visible'='true'::jsonb;
      if p_reference_kind='link' then
       if p_projection_match is true then ref_status:='matched'; end if;
      else image_ref:=candidate->>'customIcon'; end if;
     end if;
    end if;
    if p_projection_match is true and image_ref is not null and
      (image_ref in ('/images/avatar.webp','/images/mountains.webp','/images/dwya-social.png')
       or (image_ref like '/media/%' and dwya_identity.media_is_public(owner,substr(image_ref,length('/media/')+1))))
    then ref_status:='matched'; end if;
   end if;
  end if;
  insert into dwya_identity.moderation_reports(target_owner,username_snapshot,kind,category,description,reporter_name,reporter_email,
   observed_publication_revision,reference_kind,reference_field,reference_link_id,reference_status,reporter_role_declared)
   values(owner,p_username,p_kind,p_category,details,reporter,contact,p_observed_version,
    p_reference_kind,p_reference_field,p_reference_link_id,ref_status,p_reporter_role);
  return true;
 end $$;

-- Old callers keep their contract and neutral handling; no fabricated version
-- or assertion from the server when the reporter did not supply one.
create or replace function dwya_identity.report_profile(p_username text,p_kind text,p_category text,p_description text,p_reporter_name text,p_reporter_email text)
 returns boolean language sql security definer set search_path='' as $$
 select dwya_identity.report_profile_referenced(p_username,p_kind,p_category,p_description,p_reporter_name,p_reporter_email,
  null,'whole_profile',null,null,false,null)
$$;
create function public.dwya_report_profile_referenced(p_username text,p_kind text,p_category text,p_description text,p_reporter_name text,p_reporter_email text,
 p_observed_version uuid,p_reference_kind text,p_reference_field text,p_reference_link_id uuid,p_projection_match boolean,p_reporter_role text)
 returns boolean language sql security invoker set search_path='' as $$
 select dwya_identity.report_profile_referenced(p_username,p_kind,p_category,p_description,p_reporter_name,p_reporter_email,
  p_observed_version,p_reference_kind,p_reference_field,p_reference_link_id,p_projection_match,p_reporter_role)
$$;
revoke all on function dwya_identity.report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text),
 public.dwya_report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text) from public,anon,authenticated;
grant execute on function dwya_identity.report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text),
 public.dwya_report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text) to service_role;

create or replace function dwya_identity.admin_report_detail(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_report uuid) returns jsonb
 language plpgsql security definer set search_path='' as $$
 declare r dwya_identity.moderation_reports%rowtype;
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) then return null; end if;
  select * into r from dwya_identity.moderation_reports where id=p_report for key share;
  if not found then return null; end if;
  perform dwya_identity.moderation_log(p_actor,p_report,'detail');
  return jsonb_build_object('id',r.id,'username',r.username_snapshot,'kind',r.kind,'category',r.category,'state',r.state,
   'createdAt',r.created_at,'decisionAt',r.decision_at,'appealState',r.appeal_state,'description',r.description,
   'reporterName',r.reporter_name,'reporterEmail',r.reporter_email,'reason',r.reason,
   'appealReason',r.appeal_reason,'appealDecisionReason',r.appeal_decision_reason,
   'reference',jsonb_build_object('kind',r.reference_kind,'field',r.reference_field,'linkId',r.reference_link_id,
     'observedVersion',r.observed_publication_revision,'status',r.reference_status),
   'reporterRoleDeclared',r.reporter_role_declared);
 end $$;
-- Existing service-only public projection and detail ACLs remain unchanged;
-- operator detail still requires native AAL2 and logs access before returning.


-- 20261230190000_signup_terms_acceptance.sql sha256 8337ecd6b25b56759b8c1de7d1afc9e545befddfc47b620f97d955ece4bc6c7c
-- Candidate only: terms acceptance is neither age assurance nor guardian authority.
-- Existing accounts are not assigned invented consent, all new admissions start closed.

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


-- 20261230200000_sync_published_username.sql sha256 6b6c10b8741d78f8ef6ebc9085978cea525e00a8e231f3d975fc157b117ffb24
-- Candidate only: published handle is the canonical username for authentication.
-- Requires coordinated maintenance (native Auth/Data API/BFF writes stopped).
-- No fallback alias, no Auth UUID/email/credentials updates, no draft-driven rename.

-- Reconciliation is transactional and deterministic; refuse concurrent writer drift.
do $$
declare blocked bigint;
begin
 lock table dwya_identity.accounts,public.profiles,dwya_identity.name_claims,
  dwya_identity.signup_intents in share row exclusive mode;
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

