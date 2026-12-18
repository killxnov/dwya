-- Login names are separate from public profile URLs. Email stays in Supabase Auth.
create schema dwya_identity;
revoke all on schema dwya_identity from public, anon, authenticated;
grant usage on schema dwya_identity to service_role;

create table dwya_identity.accounts (
  owner_id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique
    check (username ~ '^[a-z0-9][a-z0-9_.-]{0,39}$'
      and username not in ('admin','api','media','assets','images','fonts','login','signin','logout','signup'))
);
alter table dwya_identity.accounts enable row level security;
revoke all on dwya_identity.accounts from public, anon, authenticated;

-- Keep existing owners able to sign in with their current published name or draft name.
with candidates as (
  select p.owner_id, p.username, 1 as priority from public.profiles p
  union all
  select d.owner_id, lower(d.draft->>'username'), 2 from public.profile_drafts d
), eligible as (
  select distinct on (owner_id) owner_id, username, priority from candidates
  where username ~ '^[a-z0-9][a-z0-9_.-]{0,39}$'
    and username not in ('admin','api','media','assets','images','fonts','login','signin','logout','signup')
  order by owner_id, priority, username
)
insert into dwya_identity.accounts(owner_id, username)
select owner_id, username from eligible order by priority, owner_id
on conflict do nothing;

create function dwya_identity.login_email(p_username text)
returns text language sql stable security definer set search_path = '' as $$
  select u.email::text from dwya_identity.accounts a
  join auth.users u on u.id = a.owner_id
  where a.username = p_username and u.email_confirmed_at is not null
$$;

create function dwya_identity.username_available(p_username text)
returns boolean language sql stable security definer set search_path = '' as $$
  select not exists (select 1 from dwya_identity.accounts a where a.username = p_username)
     and not exists (select 1 from public.profiles p where p.username = p_username)
$$;

create function dwya_identity.initialize_account(p_owner uuid, p_username text, p_email text, p_proof text, p_draft jsonb)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not exists (
    select 1 from auth.users u
    where u.id = p_owner and lower(u.email) = p_email
      and u.raw_user_meta_data->>'dwya_signup_proof' = p_proof
  ) then return false; end if;
  if p_proof is null or length(p_proof) <> 64 or p_draft->>'username' is distinct from p_username then
    return false;
  end if;
  if exists (select 1 from public.profiles p where p.username = p_username and p.owner_id <> p_owner) then
    raise exception 'Login name is already in use' using errcode = '23505';
  end if;
  insert into dwya_identity.accounts(owner_id, username) values (p_owner, p_username)
  on conflict (owner_id) do nothing;
  if not found then return false; end if;
  insert into public.profile_drafts(owner_id, draft) values (p_owner, p_draft)
  on conflict (owner_id) do nothing;
  return true;
end;
$$;
revoke all on all functions in schema dwya_identity from public, anon, authenticated;
grant execute on all functions in schema dwya_identity to service_role;

-- PostgREST entry points are invoker-only. Neither public role can call them.
create function public.dwya_login_email(p_username text) returns text
language sql stable security invoker set search_path = '' as $$
  select dwya_identity.login_email(p_username)
$$;
create function public.dwya_username_available(p_username text) returns boolean
language sql stable security invoker set search_path = '' as $$
  select dwya_identity.username_available(p_username)
$$;
create function public.dwya_initialize_account(p_owner uuid, p_username text, p_email text, p_proof text, p_draft jsonb)
returns boolean language sql security invoker set search_path = '' as $$
  select dwya_identity.initialize_account(p_owner, p_username, p_email, p_proof, p_draft)
$$;
revoke all on function public.dwya_login_email(text), public.dwya_username_available(text),
public.dwya_initialize_account(uuid,text,text,text,jsonb) from public, anon, authenticated;
grant execute on function public.dwya_login_email(text), public.dwya_username_available(text),
public.dwya_initialize_account(uuid,text,text,text,jsonb) to service_role;
