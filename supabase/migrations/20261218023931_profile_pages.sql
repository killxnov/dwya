create table public.profiles (
 owner_id uuid primary key references auth.users(id) on delete cascade,
 username text not null unique check (username ~ '^[a-z0-9][a-z0-9_.-]{0,39}$' and username not in ('admin','api','media','assets','images','fonts','login','signup')),
 published jsonb not null,
 updated_at timestamptz not null default now()
);
create table public.profile_drafts (
 owner_id uuid primary key references auth.users(id) on delete cascade,
 draft jsonb not null,
 updated_at timestamptz not null default now()
);
alter table public.profiles enable row level security;
alter table public.profile_drafts enable row level security;
grant select on public.profiles to anon, authenticated;
grant insert,update on public.profiles to authenticated;
grant select,update on public.profile_drafts to authenticated;
revoke all on public.profile_drafts from anon;
create policy "Public profiles" on public.profiles for select to anon,authenticated using(true);
create policy "Owner publishes own profile" on public.profiles for insert to authenticated with check((select auth.uid())=owner_id);
create policy "Owner updates own profile" on public.profiles for update to authenticated using((select auth.uid())=owner_id) with check((select auth.uid())=owner_id);
create policy "Owner reads draft" on public.profile_drafts for select to authenticated using((select auth.uid())=owner_id);
create policy "Owner edits draft" on public.profile_drafts for update to authenticated using((select auth.uid())=owner_id) with check((select auth.uid())=owner_id);
create function public.publish_profile() returns timestamptz language plpgsql security invoker set search_path='' as $$
declare payload jsonb; stamp timestamptz:=now();
begin
 select draft into payload from public.profile_drafts where owner_id=auth.uid();
 if payload is null then raise exception 'No authorized profile'; end if;
 payload:=jsonb_set(payload,'{links}',coalesce((select jsonb_agg(link) from jsonb_array_elements(payload->'links') link where link->>'visible'='true'),'[]'::jsonb));
 insert into public.profiles(owner_id,username,published,updated_at) values(auth.uid(),lower(payload->>'username'),payload,stamp)
 on conflict(owner_id) do update set username=excluded.username,published=excluded.published,updated_at=stamp;
 update public.profile_drafts set updated_at=stamp where owner_id=auth.uid();
 return stamp;
end $$;
revoke all on function public.publish_profile() from public,anon;
grant execute on function public.publish_profile() to authenticated;
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values('profile-images','profile-images',true,4194304,array['image/webp']);
create policy "Owner uploads image" on storage.objects for insert to authenticated with check(bucket_id='profile-images' and (storage.foldername(name))[1]=(select auth.uid())::text);
create policy "Owner reads own images" on storage.objects for select to authenticated using(bucket_id='profile-images' and (storage.foldername(name))[1]=(select auth.uid())::text);
