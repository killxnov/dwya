-- Preserve existing login names and URLs, but enforce the new rule on assignments.
-- The two original CHECKs are replaced by a trigger so legacy rows can stay unchanged.
create function public.dwya_enforce_username_format()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
declare
  proposed text;
begin
  if tg_table_name = 'profile_drafts' then
    proposed := new.draft->>'username';
    if tg_op = 'UPDATE' then
      if proposed is not distinct from old.draft->>'username' then return new; end if;
    end if;
  else
    proposed := new.username;
    if tg_op = 'UPDATE' then
      if proposed is not distinct from old.username then return new; end if;
    elsif tg_table_name = 'profiles' then
      -- publish_profile uses INSERT ... ON CONFLICT to republish existing URLs.
      if exists (select 1 from public.profiles p where p.owner_id = new.owner_id and p.username = proposed) then
        return new;
      end if;
    end if;
  end if;

  if proposed is null or proposed collate "C" !~ '^[a-z0-9_.]{1,14}$'
    or proposed in ('.', '..', 'admin', 'gerenciar-site', 'api', 'media', 'assets',
      'images', 'fonts', 'uploads', 'login', 'signin', 'logout', 'signup',
      'perfil', 'profile', 'favicon.svg', 'index.html') then
    raise exception 'Nome de usuário inválido ou reservado.' using errcode = '23514';
  end if;
  return new;
end;
$$;

revoke execute on function public.dwya_enforce_username_format() from public, anon, authenticated;

alter table public.profiles drop constraint profiles_username_check;
alter table dwya_identity.accounts drop constraint accounts_username_check;

create trigger profiles_username_format
before insert or update of username on public.profiles
for each row execute function public.dwya_enforce_username_format();

create trigger accounts_username_format
before insert or update of username on dwya_identity.accounts
for each row execute function public.dwya_enforce_username_format();

create trigger profile_drafts_username_format
before insert or update of draft on public.profile_drafts
for each row execute function public.dwya_enforce_username_format();
