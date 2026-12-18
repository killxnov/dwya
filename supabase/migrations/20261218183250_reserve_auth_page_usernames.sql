-- Keep the new authentication pages out of the public profile namespace.
-- Validation intentionally fails if either name is already published.
alter table public.profiles
  add constraint profiles_auth_page_username_reserved
  check (username not in ('signin', 'logout'));
