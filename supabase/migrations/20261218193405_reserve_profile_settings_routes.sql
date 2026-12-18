-- Reserve the personal settings routes before the web app begins serving them.
alter table public.profiles
  add constraint profiles_profile_settings_username_reserved
  check (lower(username) not in ('perfil', 'profile'));
alter table public.profile_drafts
  add constraint drafts_profile_settings_username_reserved
  check (lower(draft->>'username') not in ('perfil', 'profile'));
alter table dwya_identity.accounts
  add constraint accounts_profile_settings_username_reserved
  check (lower(username) not in ('perfil', 'profile'));
