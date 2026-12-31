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
