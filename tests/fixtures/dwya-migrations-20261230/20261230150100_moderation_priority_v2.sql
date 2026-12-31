-- DWYA candidate: child-safety triage order only, no automatic judgment.
-- A reporter-selected category does not establish facts, identity or guilt.
-- Category is immutable through existing app RPCs; review/appeal changes
-- state without changing the sort key. Keep UUID cursor and JSON shape.
begin;
create index moderation_queue_child_safety_idx on dwya_identity.moderation_reports
 ((category='child_safety') desc,created_at desc,id desc);
create or replace function dwya_identity.admin_reports(p_actor uuid,p_native_sid uuid,p_factor_id uuid,p_limit integer,p_cursor uuid) returns jsonb
 language plpgsql stable security definer set search_path='' as $$
 declare cursor_at timestamptz; cursor_child_safety boolean; answer jsonb; next_id uuid;
 begin
  if not dwya_identity.moderation_admin_ok(p_actor,p_native_sid,p_factor_id) or p_limit is null or p_limit not between 1 and 50 then return null; end if;
  if p_cursor is not null then
   select created_at,(category='child_safety') into cursor_at,cursor_child_safety from dwya_identity.moderation_reports where id=p_cursor;
   if not found then return jsonb_build_object('reports','[]'::jsonb,'nextCursor',null); end if;
  end if;
  with page as (
   select id,created_at,kind,category,state,appeal_state,decision_at,(category='child_safety') as child_safety_priority from dwya_identity.moderation_reports
    where p_cursor is null or ((category='child_safety'),created_at,id)<(cursor_child_safety,cursor_at,p_cursor)
    order by child_safety_priority desc,created_at desc,id desc limit p_limit+1
  ), clipped as (select * from page order by child_safety_priority desc,created_at desc,id desc limit p_limit)
  select coalesce(jsonb_agg(jsonb_build_object('id',id,'createdAt',created_at,'kind',kind,'category',category,
    'state',state,'appealState',appeal_state,'decisionAt',decision_at) order by child_safety_priority desc,created_at desc,id desc),'[]'::jsonb),
    case when (select count(*) from page)>p_limit then (array_agg(id order by child_safety_priority desc,created_at desc,id desc))[p_limit] else null end
   into answer,next_id from clipped;
  return jsonb_build_object('reports',answer,'nextCursor',next_id);
 end $$;
-- CREATE OR REPLACE preserves ACL; explicit least privilege defense in depth.
revoke all on function dwya_identity.admin_reports(uuid,uuid,uuid,integer,uuid)
 from public,anon,authenticated;
grant execute on function dwya_identity.admin_reports(uuid,uuid,uuid,integer,uuid) to service_role;
commit;
