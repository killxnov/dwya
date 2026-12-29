-- DWYA age review decision workflow. Default closed: self-declared adult is NOT verified age.
-- Separate legal assessment of proportionate low-risk self-declaration is mandatory.
-- This marker cannot establish legal compliance; keep both gates off until documented review.
begin;
alter table dwya_identity.age_policy
 add column adult_self_declaration_accepted boolean not null default false,
 add column adult_policy_basis text,
 add column adult_criteria_reviewed_at timestamptz,
 add constraint adult_policy_basis_coherent check(
  (not adult_self_declaration_accepted and adult_policy_basis is null and adult_criteria_reviewed_at is null)
  or (adult_self_declaration_accepted and adult_policy_basis is not null
      and adult_policy_basis='low_risk_self_declaration_accepted' and adult_criteria_reviewed_at is not null));
-- No service RPC grants any policy-gate update.
revoke all on table dwya_identity.age_policy from public,anon,authenticated,service_role;
create function dwya_identity.adult_declaration_policy_allowed() returns boolean
 language sql stable security definer set search_path='' as $$
 select coalesce((select adult_self_declaration_accepted and policy_version='dwya-16plus-v1'
  and adult_policy_basis='low_risk_self_declaration_accepted' and adult_criteria_reviewed_at is not null
  from dwya_identity.age_policy where singleton),false)
$$;
create table dwya_identity.age_review_decisions(
 id uuid primary key default pg_catalog.gen_random_uuid(),
 target_owner uuid references dwya_identity.accounts(owner_id) on delete set null,
 actor uuid references dwya_identity.accounts(owner_id) on delete set null,
 policy_version text not null check(policy_version='dwya-16plus-v1'),
 action text not null check(action in ('approve','deny')),
 reason_code text not null check(
  (action='approve' and reason_code='low_risk_self_declaration_accepted')
  or (action='deny' and reason_code in ('insufficient_assurance','legal_review_required','safety_concern','moderation_restricted'))),
 created_at timestamptz not null default clock_timestamp()
);
create index age_review_decisions_target_idx on dwya_identity.age_review_decisions(target_owner,created_at desc,id desc);
alter table dwya_identity.age_review_decisions enable row level security;
-- Application append-only; owner-level retention and deletion remain reviewed operational gates.
-- FK SET NULL minimizes identifiers if accounts are deleted; no age verification material exists.
revoke all on table dwya_identity.age_review_decisions from public,anon,authenticated,service_role;
create function dwya_identity.admin_resolve_age_review(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_owner uuid,p_policy_version text,p_action text,p_reason_code text) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare account_row dwya_identity.accounts%rowtype; previous_action text; previous_reason text;
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id)
   or p_policy_version is distinct from 'dwya-16plus-v1' or p_action is null or p_reason_code is null
   or not ((p_action='approve' and p_reason_code='low_risk_self_declaration_accepted')
       or (p_action='deny' and p_reason_code in ('insufficient_assurance','legal_review_required','safety_concern','moderation_restricted')))
   or not dwya_identity.lock_ready(p_owner) then return false; end if;
  select * into account_row from dwya_identity.accounts where owner_id=p_owner;
  if not found or not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) then return false; end if;
  if p_action='approve' then
   if not dwya_identity.age_admission_enabled() or not dwya_identity.adult_declaration_policy_allowed()
    or account_row.age_band<>'adult' or account_row.age_method is distinct from 'self_declared'
    or account_row.age_policy_version is distinct from p_policy_version or account_row.age_declared_at is null
    or not account_row.age_review_needed or account_row.safety_review_required
    or dwya_identity.is_public_suspended(p_owner) then return false; end if;
   -- Existing published snapshot untouched; eligibility only permits later explicit publish.
   update dwya_identity.accounts set age_review_needed=false where owner_id=p_owner;
  else
   select action,reason_code into previous_action,previous_reason from dwya_identity.age_review_decisions
    where target_owner=p_owner order by created_at desc,id desc limit 1;
   if account_row.age_review_needed and previous_action='deny' and previous_reason=p_reason_code then return false; end if;
   update dwya_identity.accounts set age_review_needed=true where owner_id=p_owner;
  end if;
  -- Atomic append; exhaustion aborts transaction including prior status update.
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('dwya:age-review-decisions',0));
  if (select count(*) from dwya_identity.age_review_decisions)>=10000 then
   raise exception 'Age review temporarily unavailable' using errcode='54000'; end if;
  insert into dwya_identity.age_review_decisions(target_owner,actor,policy_version,action,reason_code)
   values(p_owner,p_actor,p_policy_version,p_action,p_reason_code);
  return true;
 end $$;
create function public.dwya_admin_resolve_age_review(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_owner uuid,p_policy_version text,p_action text,p_reason_code text) returns boolean
 language sql security invoker set search_path='' as $$
 select dwya_identity.admin_resolve_age_review(p_actor,p_native_sid,p_factor_id,p_owner,p_policy_version,p_action,p_reason_code)
$$;
revoke all on function dwya_identity.adult_declaration_policy_allowed() from public,anon,authenticated,service_role;
revoke all on function dwya_identity.admin_resolve_age_review(uuid,uuid,uuid,uuid,text,text,text),public.dwya_admin_resolve_age_review(uuid,uuid,uuid,uuid,text,text,text) from public,anon,authenticated;
grant execute on function dwya_identity.admin_resolve_age_review(uuid,uuid,uuid,uuid,text,text,text),public.dwya_admin_resolve_age_review(uuid,uuid,uuid,uuid,text,text,text) to service_role;


create or replace function dwya_identity.publication_eligible(p_owner uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select dwya_identity.owner_ready(p_owner) and dwya_identity.age_admission_enabled() and dwya_identity.adult_declaration_policy_allowed() and not dwya_identity.is_public_suspended(p_owner) and exists(
  select 1 from dwya_identity.accounts a
   where a.owner_id=p_owner and a.age_band='adult' and a.age_policy_version='dwya-16plus-v1' and not a.age_review_needed and not a.safety_review_required)
$$;

create or replace function dwya_identity.admin_age_reviews(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_limit integer,p_cursor uuid) returns jsonb
 language plpgsql stable security definer set search_path='' as $$
 declare answer jsonb; next_id uuid;
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) or p_limit is null or p_limit not between 1 and 50 then return null; end if;
  with page as (
   select a.owner_id,a.username,a.age_review_needed,a.safety_review_required,
    exists(select 1 from public.profiles p where p.owner_id=a.owner_id) as has_published
   from dwya_identity.accounts a where (a.age_review_needed or a.safety_review_required or exists(select 1 from dwya_identity.age_review_decisions d where d.target_owner=a.owner_id))
    and not a.deletion_pending and (p_cursor is null or a.owner_id>p_cursor)
   order by a.owner_id limit p_limit+1
  ), clipped as (select * from page order by owner_id limit p_limit)
  select coalesce(jsonb_agg(jsonb_build_object('ownerId',owner_id,'username',username,'reviewNeeded',age_review_needed,
      'safetyReviewRequired',safety_review_required,'hasPublished',has_published) order by owner_id),'[]'::jsonb),
    case when (select count(*) from page)>p_limit then (array_agg(owner_id order by owner_id))[p_limit] else null end
   into answer,next_id from clipped;
  return jsonb_build_object('reviews',answer,'nextCursor',next_id);
 end $$;

commit;
