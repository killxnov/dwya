-- DWYA security hardening (local review only; deploy together with the new BFF).
-- Forward-only migration. Preflight existing name collisions; never rename or delete accounts.
-- Do not roll back privileges in production to the old permissive model: use an incident-safe
-- service-only compatibility release / restore rehearsed backup if deployment fails.
begin;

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
commit;
