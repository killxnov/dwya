-- Local candidate: one-purpose authenticated deletion continuation. Never reopens owner_ready.
begin;
create table dwya_identity.deletion_sessions(
 owner_id uuid primary key references dwya_identity.accounts(owner_id) on delete cascade,
 sid uuid not null unique, provider_sid uuid not null unique,
 created_at timestamptz not null default clock_timestamp(),
 expires_at timestamptz not null,
 check(expires_at>created_at and expires_at<=created_at+interval '5 minutes')
);
create table dwya_identity.deletion_attempts(
 owner_id uuid primary key references dwya_identity.accounts(owner_id) on delete cascade,
 attempt_id uuid not null unique, expires_at timestamptz not null
);
alter table dwya_identity.deletion_sessions enable row level security;
alter table dwya_identity.deletion_attempts enable row level security;
revoke all on table dwya_identity.deletion_sessions,dwya_identity.deletion_attempts from public,anon,authenticated,service_role;
create function dwya_identity.pending_native_session_valid(p_owner uuid,p_native_sid uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select exists(select 1 from dwya_identity.accounts a
 join auth.users u on u.id=a.owner_id join auth.sessions s on s.user_id=a.owner_id
 where a.owner_id=p_owner and a.deletion_pending and u.email_confirmed_at is not null and u.deleted_at is null
  and not coalesce(u.is_anonymous,false) and (u.banned_until is null or u.banned_until<=now())
  and s.id=p_native_sid and s.created_at>a.sessions_valid_after and (s.not_after is null or s.not_after>now()))
 $$;
create function dwya_identity.create_deletion_session(p_owner uuid,p_sid uuid,p_native_sid uuid,p_exp timestamptz) returns boolean
 language plpgsql security definer set search_path='' as $$
 declare stamp timestamptz:=clock_timestamp();
 begin
 if p_sid is null or p_native_sid is null or p_exp is null or p_exp<=stamp or p_exp>stamp+interval '5 minutes' then return false;end if;
 perform 1 from dwya_identity.accounts where owner_id=p_owner for update;
 if not found or not dwya_identity.pending_native_session_valid(p_owner,p_native_sid) then return false;end if;
 insert into dwya_identity.deletion_sessions(owner_id,sid,provider_sid,created_at,expires_at)
 values(p_owner,p_sid,p_native_sid,stamp,p_exp)
 on conflict(owner_id) do update set sid=excluded.sid,provider_sid=excluded.provider_sid,created_at=excluded.created_at,expires_at=excluded.expires_at
 where dwya_identity.deletion_sessions.sid<>excluded.sid and dwya_identity.deletion_sessions.provider_sid<>excluded.provider_sid;
 return found;
 end $$;
create function dwya_identity.deletion_session_valid(p_owner uuid,p_sid uuid,p_native_sid uuid) returns boolean
 language sql stable security definer set search_path='' as $$
 select dwya_identity.pending_native_session_valid(p_owner,p_native_sid) and exists(
   select 1 from dwya_identity.deletion_sessions d where d.owner_id=p_owner and d.sid=p_sid and d.provider_sid=p_native_sid
    and d.expires_at>now())
 $$;
create function dwya_identity.revoke_deletion_session(p_owner uuid,p_sid uuid,p_native_sid uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 delete from dwya_identity.deletion_sessions where owner_id=p_owner and sid=p_sid and provider_sid=p_native_sid;
 return found;
 end$$;
-- A lease coordinates the initial deletion and all retries across processes.
-- Renewal must occur before each bounded provider operation; expired claims
-- cannot be revived. The account never leaves deletion_pending on failure.
create function dwya_identity.begin_deletion(p_owner uuid,p_normal_sid uuid,p_attempt uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 if p_attempt is null or not dwya_identity.lock_ready(p_owner) or not dwya_identity.session_valid(p_owner,p_normal_sid,false) then return false;end if;
 if not dwya_identity.mark_deletion(p_owner) then return false;end if;
 insert into dwya_identity.deletion_attempts(owner_id,attempt_id,expires_at) values(p_owner,p_attempt,clock_timestamp()+interval '2 minutes');
 return true;
 end$$;
create function dwya_identity.claim_deletion_retry(p_owner uuid,p_sid uuid,p_native_sid uuid,p_attempt uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 if p_attempt is null then return false;end if;
 perform 1 from dwya_identity.accounts where owner_id=p_owner for update;
 if not found or not dwya_identity.deletion_session_valid(p_owner,p_sid,p_native_sid) then return false;end if;
 insert into dwya_identity.deletion_attempts(owner_id,attempt_id,expires_at)
 values(p_owner,p_attempt,clock_timestamp()+interval '2 minutes')
 on conflict(owner_id) do update set attempt_id=excluded.attempt_id,expires_at=excluded.expires_at
 where dwya_identity.deletion_attempts.expires_at<=clock_timestamp() and dwya_identity.deletion_attempts.attempt_id<>excluded.attempt_id;
 if not found then return false;end if;
 if not dwya_identity.revoke_deletion_session(p_owner,p_sid,p_native_sid) then raise exception 'Deletion claim changed' using errcode='40001';end if;
 return true;
 end$$;
create function dwya_identity.renew_deletion_attempt(p_owner uuid,p_attempt uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 update dwya_identity.deletion_attempts d set expires_at=clock_timestamp()+interval '2 minutes'
 where d.owner_id=p_owner and d.attempt_id=p_attempt and d.expires_at>clock_timestamp() and
 exists(select 1 from dwya_identity.accounts a where a.owner_id=p_owner and a.deletion_pending);
 return found;
 end$$;
create function dwya_identity.finish_deletion_attempt(p_owner uuid,p_attempt uuid) returns boolean
 language plpgsql security definer set search_path='' as $$begin
 delete from dwya_identity.deletion_attempts where owner_id=p_owner and attempt_id=p_attempt;
 return found;
 end$$;
revoke all on function dwya_identity.pending_native_session_valid(uuid,uuid) from public,anon,authenticated,service_role;
create function public.dwya_create_deletion_session(p_owner uuid,p_sid uuid,p_native_sid uuid,p_exp timestamptz) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.create_deletion_session(p_owner,p_sid,p_native_sid,p_exp)$$;
revoke all on function public.dwya_create_deletion_session(uuid,uuid,uuid,timestamptz),dwya_identity.create_deletion_session(uuid,uuid,uuid,timestamptz) from public,anon,authenticated;
grant execute on function public.dwya_create_deletion_session(uuid,uuid,uuid,timestamptz),dwya_identity.create_deletion_session(uuid,uuid,uuid,timestamptz) to service_role;
create function public.dwya_deletion_session_valid(p_owner uuid,p_sid uuid,p_native_sid uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.deletion_session_valid(p_owner,p_sid,p_native_sid)$$;
revoke all on function public.dwya_deletion_session_valid(uuid,uuid,uuid),dwya_identity.deletion_session_valid(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_deletion_session_valid(uuid,uuid,uuid),dwya_identity.deletion_session_valid(uuid,uuid,uuid) to service_role;
create function public.dwya_revoke_deletion_session(p_owner uuid,p_sid uuid,p_native_sid uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.revoke_deletion_session(p_owner,p_sid,p_native_sid)$$;
revoke all on function public.dwya_revoke_deletion_session(uuid,uuid,uuid),dwya_identity.revoke_deletion_session(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_revoke_deletion_session(uuid,uuid,uuid),dwya_identity.revoke_deletion_session(uuid,uuid,uuid) to service_role;
create function public.dwya_begin_deletion(p_owner uuid,p_normal_sid uuid,p_attempt uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.begin_deletion(p_owner,p_normal_sid,p_attempt)$$;
revoke all on function public.dwya_begin_deletion(uuid,uuid,uuid),dwya_identity.begin_deletion(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_begin_deletion(uuid,uuid,uuid),dwya_identity.begin_deletion(uuid,uuid,uuid) to service_role;
create function public.dwya_claim_deletion_retry(p_owner uuid,p_sid uuid,p_native_sid uuid,p_attempt uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.claim_deletion_retry(p_owner,p_sid,p_native_sid,p_attempt)$$;
revoke all on function public.dwya_claim_deletion_retry(uuid,uuid,uuid,uuid),dwya_identity.claim_deletion_retry(uuid,uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_claim_deletion_retry(uuid,uuid,uuid,uuid),dwya_identity.claim_deletion_retry(uuid,uuid,uuid,uuid) to service_role;
create function public.dwya_renew_deletion_attempt(p_owner uuid,p_attempt uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.renew_deletion_attempt(p_owner,p_attempt)$$;
revoke all on function public.dwya_renew_deletion_attempt(uuid,uuid),dwya_identity.renew_deletion_attempt(uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_renew_deletion_attempt(uuid,uuid),dwya_identity.renew_deletion_attempt(uuid,uuid) to service_role;
create function public.dwya_finish_deletion_attempt(p_owner uuid,p_attempt uuid) returns boolean language sql security invoker set search_path='' as $$select dwya_identity.finish_deletion_attempt(p_owner,p_attempt)$$;
revoke all on function public.dwya_finish_deletion_attempt(uuid,uuid),dwya_identity.finish_deletion_attempt(uuid,uuid) from public,anon,authenticated;
grant execute on function public.dwya_finish_deletion_attempt(uuid,uuid),dwya_identity.finish_deletion_attempt(uuid,uuid) to service_role;
commit;
