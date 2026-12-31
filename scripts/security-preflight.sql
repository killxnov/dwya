-- DWYA pre-release inventory. READ ONLY, counts only. Never executes a migration.
-- Do not run against production until Dan approves the specific preflight and access.
-- Run against a synthetic copy of the OLD schema to find release blockers.
begin transaction read only;
set local statement_timeout = '10s';
set local lock_timeout = '2s';

with documents as (
 select 'published'::text as kind, owner_id, username, published as doc from public.profiles
 union all
 select 'draft'::text as kind, owner_id, draft->>'username', draft as doc from public.profile_drafts
), refs as (
 select d.kind,d.owner_id,v.ref
 from documents d cross join lateral (values(d.doc->>'avatar',d.doc->'appearance'->>'banner',d.doc->'seo'->>'image')) v(ref)
 union all
 select d.kind,d.owner_id,l.item->>'customIcon'
 from documents d cross join lateral jsonb_array_elements(case when jsonb_typeof(d.doc->'links')='array' then d.doc->'links' else '[]'::jsonb end) l(item)
), relevant_media as (
 select kind,owner_id,ref,
 substr(ref,length('/media/')+1) as object_name
 from refs where ref is not null and ref<>'' and ref not in
 ('/images/avatar.webp','/images/mountains.webp','/images/dwya-social.png')
), legacy as (
 select o.name,o.metadata from storage.objects o where o.bucket_id='profile-images'
), shape_issue as (
 select * from documents d where jsonb_typeof(d.doc) is distinct from 'object'
 or not coalesce(d.doc ?& array['name','username','bio','role','location','available','availability','avatar','links','appearance','seo'],false)
 or jsonb_typeof(d.doc->'links') is distinct from 'array'
 or jsonb_typeof(d.doc->'appearance') is distinct from 'object'
 or jsonb_typeof(d.doc->'seo') is distinct from 'object'
 or (d.kind='published' and d.doc->>'username' is distinct from d.username)
)
select jsonb_build_object(
 'accounts_count',(select count(*) from dwya_identity.accounts),
 'published_count',(select count(*) from public.profiles),
 'draft_count',(select count(*) from public.profile_drafts),
 'blocking_login_published_name_conflicts',(select count(*) from public.profiles p join dwya_identity.accounts a using(username) where p.owner_id<>a.owner_id),
 'blocking_published_without_identity',(select count(*) from public.profiles p left join dwya_identity.accounts a using(owner_id) where a.owner_id is null),
 'blocking_new_reserved_accounts',(select count(*) from dwya_identity.accounts where lower(username) in ('privacidade','termos','recuperar-senha')),
 'blocking_new_reserved_profiles',(select count(*) from public.profiles where lower(username) in ('privacidade','termos','recuperar-senha')),
 'review_drafts_without_identity',(select count(*) from public.profile_drafts d left join dwya_identity.accounts a using(owner_id) where a.owner_id is null),
 'review_published_shape',(select count(*) from shape_issue where kind='published'),
 'review_draft_shape',(select count(*) from shape_issue where kind='draft'),
 'review_published_media_invalid',(select count(*) from relevant_media r where r.kind='published' and (r.ref not like '/media/%' or r.object_name !~ ('^'||r.owner_id::text||'/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}[.]webp$'))),
 'review_draft_media_invalid',(select count(*) from relevant_media r where r.kind='draft' and (r.ref not like '/media/%' or r.object_name !~ ('^'||r.owner_id::text||'/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}[.]webp$'))),
 'review_missing_legacy_media',(select count(*) from relevant_media r where r.ref like '/media/%' and not exists (select 1 from legacy l where l.name=r.object_name)),
 'review_storage_noncanonical_paths',(select count(*) from legacy l where l.name !~ '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}/[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}[.]webp$'),
 'review_storage_unknown_or_large_size',(select count(*) from legacy l where case when l.metadata->>'size' ~ '^[0-9]{1,12}$' then (l.metadata->>'size')::bigint not between 1 and 4194304 else true end),
 'review_unreferenced_legacy_objects',(select count(*) from legacy l where not exists (select 1 from relevant_media r where r.ref='/media/'||l.name))
) as aggregate_preflight;
rollback;
