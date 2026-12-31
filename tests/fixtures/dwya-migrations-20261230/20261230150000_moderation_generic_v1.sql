-- DWYA generic moderation queue: private reports and reversible restrictions. No automatic retention
-- destruction, no proof of legal compliance; capacity and operator retention are release gates.
begin;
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

commit;
