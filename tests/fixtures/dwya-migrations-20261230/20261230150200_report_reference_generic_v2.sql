-- DWYA generic candidate, after moderation and triage priority.
-- Opaque version refers to a stored public publication, not raw material, age,
-- content merit, reporter identity or claimed authority.
begin;
alter table public.profiles add column publication_revision uuid not null default pg_catalog.gen_random_uuid();
create unique index profiles_publication_revision_idx on public.profiles(publication_revision);
create function dwya_identity.guard_publication_revision() returns trigger
 language plpgsql set search_path='' as $$
 begin
  if tg_op='INSERT' then new.publication_revision:=pg_catalog.gen_random_uuid();
  elsif new.published is distinct from old.published or new.username is distinct from old.username
   then new.publication_revision:=pg_catalog.gen_random_uuid();
  else new.publication_revision:=old.publication_revision; end if;
  return new;
 end $$;
revoke all on function dwya_identity.guard_publication_revision() from public,anon,authenticated,service_role;
create trigger publication_revision_guard before insert or update on public.profiles
 for each row execute function dwya_identity.guard_publication_revision();
revoke all on table public.profiles from public,anon,authenticated,service_role;

alter table dwya_identity.moderation_reports
 add column observed_publication_revision uuid,
 add column reference_kind text not null default 'whole_profile',
 add column reference_field text,
 add column reference_link_id uuid,
 add column reference_status text not null default 'version_unconfirmed',
 add column reporter_role_declared text,
 add constraint moderation_reference_shape check(
  (reference_kind='whole_profile' and reference_field is null and reference_link_id is null)
  or (reference_kind='profile_text' and reference_field is not null and reference_field in ('name','bio','role','location','availability') and reference_link_id is null)
  or (reference_kind='profile_media' and reference_field is not null and reference_field in ('avatar','banner','seo_image') and reference_link_id is null)
  or (reference_kind in ('link','link_icon') and reference_field is null and reference_link_id is not null)),
 add constraint moderation_reference_status check(reference_status in ('matched','unavailable','version_unconfirmed','ambiguous')
  and (reference_status<>'matched' or observed_publication_revision is not null)),
 add constraint moderation_declared_role check(reporter_role_declared is null or
   (kind='formal' and reporter_role_declared in ('victim','representative','public_prosecutor','police','rights_entity','other')));
revoke all on table dwya_identity.moderation_reports from public,anon,authenticated,service_role;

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
 return jsonb_build_object('published',safe_doc,'updated_at',p.updated_at,'report_revision',p.publication_revision,'media_variants',dwya_identity.public_media_variants(p.owner_id,safe_doc));
end $$;

create function dwya_identity.report_profile_referenced(p_username text,p_kind text,p_category text,p_description text,p_reporter_name text,p_reporter_email text,
 p_observed_version uuid,p_reference_kind text,p_reference_field text,p_reference_link_id uuid,p_projection_match boolean,p_reporter_role text) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare owner uuid; revision uuid; projection jsonb; doc jsonb; candidate jsonb; candidate_count integer; image_ref text; ref_status text:='unavailable'; details text:=nullif(trim(p_description),''); reporter text:=nullif(trim(p_reporter_name),''); contact text:=nullif(trim(p_reporter_email),'');
 begin
  if p_username is null or char_length(p_username) not between 1 and 40
    or p_kind is null or p_kind not in ('signal','formal') or p_category is null
    or p_category not in ('child_safety','harassment','privacy','impersonation','illegal_content','other')
    or (p_description is not null and char_length(p_description)>800)
    or (p_reporter_name is not null and char_length(p_reporter_name)>120)
    or (p_reporter_email is not null and char_length(p_reporter_email)>254)
    or (p_kind='signal' and (reporter is not null or contact is not null))
    or (p_kind='formal' and (reporter is null or contact is null or contact !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$'))
    or (p_reporter_role is not null and (p_kind<>'formal' or p_reporter_role not in ('victim','representative','public_prosecutor','police','rights_entity','other')))
    or not coalesce(
       (p_reference_kind='whole_profile' and p_reference_field is null and p_reference_link_id is null)
       or (p_reference_kind='profile_text' and p_reference_field in ('name','bio','role','location','availability') and p_reference_link_id is null)
       or (p_reference_kind='profile_media' and p_reference_field in ('avatar','banner','seo_image') and p_reference_link_id is null)
       or (p_reference_kind in ('link','link_icon') and p_reference_field is null and p_reference_link_id is not null),false)
  then return false; end if;
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:moderation-queue',0));
  if (select count(*) from dwya_identity.moderation_reports)>=5000
   or (p_kind='signal' and (select count(*) from dwya_identity.moderation_reports where kind='signal')>=4000) then
   raise exception 'Moderation temporarily unavailable' using errcode='54000'; end if;
  -- Initial lookup is not authoritative. Acquire the same account lock used
  -- by publication, deletion and moderation, then re-read profile + version.
  -- FOR SHARE on profile row also rejects concurrent change with stricter
  -- transaction isolation rather than matching an older snapshot silently.
  select p.owner_id into owner from public.profiles p where p.username=p_username;
  if not found or not dwya_identity.lock_ready(owner) then return false; end if;
  select p.publication_revision into revision from public.profiles p
   where p.owner_id=owner and p.username=p_username for share;
  if not found then return false; end if;
  if (select count(*) from dwya_identity.moderation_reports r where r.target_owner=owner and r.state in ('open','restricted','sustained'))>=50
   or (p_kind='signal' and (select count(*) from dwya_identity.moderation_reports r where r.target_owner=owner and r.kind='signal' and r.state in ('open','restricted','sustained'))>=40) then
   raise exception 'Moderation temporarily unavailable' using errcode='54000'; end if;
  -- Current public projection only, under locks. Do not return it to submitter
  -- or persist its content. Missing, stale and unsafe references still file
  -- a neutral report when target exists, but are not validated evidence.
  projection:=dwya_identity.get_public_profile(p_username);
  if projection is not null and projection->>'report_revision'=revision::text then
   if p_observed_version is distinct from revision then
    ref_status:='version_unconfirmed';
   else
    doc:=projection->'published';
    if p_reference_kind='whole_profile' then
     if p_projection_match is true then ref_status:='matched'; end if;
    elsif p_reference_kind='profile_text' then
     if p_projection_match is true and dwya_identity.text_ok(doc->p_reference_field,1,240)
       and nullif(trim(doc->>p_reference_field),'') is not null
       and (p_reference_field<>'availability' or doc->'available'='true'::jsonb)
     then ref_status:='matched'; end if;
    elsif p_reference_kind='profile_media' then
     image_ref:=case p_reference_field when 'avatar' then doc->>'avatar'
       when 'banner' then doc->'appearance'->>'banner' when 'seo_image' then doc->'seo'->>'image' end;
    else
     select count(*)::integer into candidate_count from jsonb_array_elements(doc->'links') li
      where lower(li->>'id')=p_reference_link_id::text and li->'visible'='true'::jsonb;
     if candidate_count>1 then ref_status:='ambiguous';
     elsif candidate_count=1 then
      select li into candidate from jsonb_array_elements(doc->'links') li
       where lower(li->>'id')=p_reference_link_id::text and li->'visible'='true'::jsonb;
      if p_reference_kind='link' then
       if p_projection_match is true then ref_status:='matched'; end if;
      else image_ref:=candidate->>'customIcon'; end if;
     end if;
    end if;
    if p_projection_match is true and image_ref is not null and
      (image_ref in ('/images/avatar.webp','/images/mountains.webp','/images/dwya-social.png')
       or (image_ref like '/media/%' and dwya_identity.media_is_public(owner,substr(image_ref,length('/media/')+1))))
    then ref_status:='matched'; end if;
   end if;
  end if;
  insert into dwya_identity.moderation_reports(target_owner,username_snapshot,kind,category,description,reporter_name,reporter_email,
   observed_publication_revision,reference_kind,reference_field,reference_link_id,reference_status,reporter_role_declared)
   values(owner,p_username,p_kind,p_category,details,reporter,contact,p_observed_version,
    p_reference_kind,p_reference_field,p_reference_link_id,ref_status,p_reporter_role);
  return true;
 end $$;

-- Old callers keep their contract and neutral handling; no fabricated version
-- or assertion from the server when the reporter did not supply one.
create or replace function dwya_identity.report_profile(p_username text,p_kind text,p_category text,p_description text,p_reporter_name text,p_reporter_email text)
 returns boolean language sql security definer set search_path='' as $$
 select dwya_identity.report_profile_referenced(p_username,p_kind,p_category,p_description,p_reporter_name,p_reporter_email,
  null,'whole_profile',null,null,false,null)
$$;
create function public.dwya_report_profile_referenced(p_username text,p_kind text,p_category text,p_description text,p_reporter_name text,p_reporter_email text,
 p_observed_version uuid,p_reference_kind text,p_reference_field text,p_reference_link_id uuid,p_projection_match boolean,p_reporter_role text)
 returns boolean language sql security invoker set search_path='' as $$
 select dwya_identity.report_profile_referenced(p_username,p_kind,p_category,p_description,p_reporter_name,p_reporter_email,
  p_observed_version,p_reference_kind,p_reference_field,p_reference_link_id,p_projection_match,p_reporter_role)
$$;
revoke all on function dwya_identity.report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text),
 public.dwya_report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text) from public,anon,authenticated;
grant execute on function dwya_identity.report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text),
 public.dwya_report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text) to service_role;

create or replace function dwya_identity.admin_report_detail(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_report uuid) returns jsonb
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
   'appealReason',r.appeal_reason,'appealDecisionReason',r.appeal_decision_reason,
   'reference',jsonb_build_object('kind',r.reference_kind,'field',r.reference_field,'linkId',r.reference_link_id,
     'observedVersion',r.observed_publication_revision,'status',r.reference_status),
   'reporterRoleDeclared',r.reporter_role_declared);
 end $$;
-- Existing service-only public projection and detail ACLs remain unchanged;
-- operator detail still requires native AAL2 and logs access before returning.
commit;
