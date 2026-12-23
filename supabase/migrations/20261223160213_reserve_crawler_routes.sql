-- Reserve infrastructure URLs without renaming or deleting any existing account.
-- The transaction fails if an existing username conflicts: review ownership first.
begin;
alter table public.profiles
  add constraint profiles_crawler_routes_reserved
  check (lower(username) not in ('robots.txt', 'sitemap.xml'));
alter table public.profile_drafts
  add constraint drafts_crawler_routes_reserved
  check (lower(draft->>'username') not in ('robots.txt', 'sitemap.xml'));
alter table dwya_identity.accounts
  add constraint accounts_crawler_routes_reserved
  check (lower(username) not in ('robots.txt', 'sitemap.xml'));
commit;
