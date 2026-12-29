import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
const { PGlite: DefaultPGlite } = await import(process.env.DWYA_PGLITE_MODULE || '@electric-sql/pglite');

const here = new URL('../supabase/migrations/', import.meta.url);
const ids = {
 a:'11111111-1111-4111-8111-111111111111',
 b:'22222222-2222-4222-8222-222222222222',
 c:'33333333-3333-4333-8333-333333333333'
};
const proofA='a'.repeat(64), proofB='b'.repeat(64), proofC='c'.repeat(64);
const draft = username => ({
 name:'Test profile', username,bio:'',role:'',location:'',available:false,availability:'',avatar:'',links:[],
 appearance:{defaultTheme:'dark',background:'#000000',lightBackground:'#ffffff',accent:'#ffffff',banner:'',
  bannerDesktop:48,bannerMobile:48,gradient:85,liquidGlass:true,glass:36,blur:18,effect:'none',intensity:18,speed:20,size:32,opacity:12},
 seo:{title:'Test profile',description:'',image:''}
});
test('Supabase hardening: isolated synthetic role, namespace, media, quota and session regressions',async(t)=>{
 const db=new DefaultPGlite(); t.after(()=>db.close());
 await db.exec(`
 create role anon; create role authenticated; create role service_role bypassrls; create role supabase_auth_admin;
 create schema auth; create schema storage;
 grant usage on schema public, auth, storage to anon,authenticated,service_role;
 alter default privileges in schema public grant all on tables to anon,authenticated,service_role;
 alter default privileges in schema public grant execute on functions to anon,authenticated,service_role;
 create table auth.users(id uuid primary key,email text,email_confirmed_at timestamptz,raw_user_meta_data jsonb,
  is_anonymous boolean default false,deleted_at timestamptz,banned_until timestamptz);

 create type auth.aal_level as enum ('aal1','aal2','aal3');
 create type auth.factor_type as enum ('totp','phone','webauthn');
 create type auth.factor_status as enum ('unverified','verified');
 create table auth.mfa_factors(id uuid primary key,user_id uuid not null references auth.users(id) on delete cascade,
  factor_type auth.factor_type not null,status auth.factor_status not null);
 create table auth.sessions(id uuid primary key,user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default clock_timestamp(),factor_id uuid,aal auth.aal_level,not_after timestamptz);
 create function auth.uid() returns uuid language sql stable as $$
  select nullif(current_setting('request.jwt.claim.sub',true),'')::uuid $$;
 create table storage.buckets(id text primary key,name text,public bool,file_size_limit bigint,allowed_mime_types text[]);
 create table storage.objects(id bigint generated always as identity primary key,bucket_id text,name text,metadata jsonb,unique(bucket_id,name));
 alter table storage.objects enable row level security;
 grant select,insert,update,delete on storage.objects to anon,authenticated,service_role;
 create function storage.foldername(name text) returns text[] language sql stable as $$
  select (string_to_array(name,'/'))[1:cardinality(string_to_array(name,'/'))-1] $$;
 `);
 for(const f of readdirSync(here).filter(x=>x.endsWith('.sql')&&x<'20261226221357_security_hardening_v1.sql').sort()) {
  await db.exec(readFileSync(new URL(f,here),'utf8'));
 }
 async function query(sql,params=[]){return (await db.query(sql,params)).rows;}
 async function value(sql,params=[]){return Object.values((await query(sql,params))[0])[0];}
 async function as(role='postgres',owner=''){
  await db.exec('reset role'); if(role!=='postgres')await db.exec('set role '+role);
  await query("select set_config('request.jwt.claim.sub',$1,false)",[owner]);
 }
 async function denied(sql,params=[]){await assert.rejects(db.query(sql,params),{code:'42501'});}
 async function seed(id,email,proof){
  await as(); await query("insert into auth.users(id,email,email_confirmed_at,raw_user_meta_data) values($1,$2,now(),jsonb_build_object('dwya_signup_proof',$3::text))",[id,email,proof]);
 }
 // Verify a real preexisting profile is retained by the migration.
 await seed(ids.a,'a@example.invalid',proofA);
 await as('service_role'); assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[ids.a,'alice','a@example.invalid',proofA,JSON.stringify(draft('alice'))]),true);
 await as('authenticated',ids.a); await value('select public.publish_profile()');
 const legacySafety='a9a9a9a9-a9a9-49a9-89a9-a9a9a9a9a9a9',legacyProof='e'.repeat(64);
 await seed(legacySafety,'legacy@example.invalid',legacyProof);await as('service_role');
 assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[legacySafety,'legacyreview','legacy@example.invalid',legacyProof,JSON.stringify(draft('legacyreview'))]),true);
 await as('authenticated',legacySafety);await value('select public.publish_profile()');
 const migration=readdirSync(here).find(x=>x.endsWith('security_hardening_v1.sql')); assert(migration);
 await as(); await db.exec(readFileSync(new URL(migration,here),'utf8'));
 for(const f of readdirSync(here).filter(x=>x.endsWith('.sql')&&x>migration).sort())await db.exec(readFileSync(new URL(f,here),'utf8'));
 await t.test('age policy default closed, one-time explicit declaration, private teen and unknown state; legacy snapshot retained',async()=>{
  await as('service_role');
  assert.equal(await value('select public.dwya_age_admission_enabled()'),false);
  assert.deepEqual(await value('select public.dwya_get_age_status($1)',[ids.a]),{ageBand:'unknown',declarationVersion:null,reviewNeeded:true,safetyReviewRequired:false,publicationAllowed:false});
  assert.equal((await value("select public.dwya_get_public_profile('alice')")).published.username,'alice');
  assert.equal(await value("select public.dwya_create_signup_intent('teen@example.invalid','teenager',$1,'age16','dwya-16plus-v1')",['d'.repeat(64)]),false);
  assert.equal(await value("select public.dwya_classify_age($1,'adult','dwya-16plus-v1')",[ids.a]),false);
  assert.equal(await value("select public.dwya_flag_safety_review($1,'wrong')",[legacySafety]),false);
  assert.equal(await value("select public.dwya_flag_safety_review($1,'dwya-16plus-v1')",[legacySafety]),true);
  assert.equal(await value("select public.dwya_flag_safety_review($1,'dwya-16plus-v1')",[legacySafety]),true);
  assert.deepEqual(await value('select public.dwya_get_age_status($1)',[legacySafety]),{ageBand:'unknown',declarationVersion:null,reviewNeeded:true,safetyReviewRequired:true,publicationAllowed:false});
  assert.ok(await value("select public.dwya_get_public_profile('legacyreview')"));
  assert.ok(await value('select public.dwya_get_draft($1)',[legacySafety]));
  await denied('update dwya_identity.age_policy set release_enabled=true');
  await as();await db.exec('update dwya_identity.age_policy set release_enabled=true where singleton');
  assert.equal(await value('select adult_self_declaration_accepted from dwya_identity.age_policy where singleton'),false);
  await assert.rejects(db.query('update dwya_identity.age_policy set adult_self_declaration_accepted=true where singleton'),{code:'23514'});
  await as('service_role');assert.equal(await value('select public.dwya_age_admission_enabled()'),true);
  assert.equal(await value("select public.dwya_classify_age($1,'adult','dwya-16plus-v1')",[legacySafety]),false);
  const legacyRev=(await value('select public.dwya_get_draft($1)',[legacySafety])).draft_revision;
  assert.equal(await value('select public.dwya_publish_profile($1,$2)',[legacySafety,legacyRev]),null);
  assert.equal(await value("select public.dwya_classify_age($1,'adult','dwya-16plus-v1')",[ids.a]),true);
  assert.equal(await value("select public.dwya_classify_age($1,'age16','dwya-16plus-v1')",[ids.a]),false);
  assert.deepEqual(await value('select public.dwya_get_age_status($1)',[ids.a]),{ageBand:'adult',declarationVersion:'dwya-16plus-v1',reviewNeeded:true,safetyReviewRequired:false,publicationAllowed:false});
  const before=(await value('select public.dwya_get_draft($1)',[ids.a])).draft_revision;
  assert.equal(await value('select public.dwya_publish_profile($1,$2)',[ids.a,before]),null);
  assert.equal(await value('select public.dwya_media_to_publish($1,$2)',[ids.a,before]),null);
  const teen='44444444-4444-4444-8444-444444444444',proof='d'.repeat(64);
  assert.equal(await value("select public.dwya_create_signup_intent('teen@example.invalid','teenager',$1,'under16','dwya-16plus-v1')",[proof]),false);
  assert.equal(await value("select public.dwya_create_signup_intent('teen@example.invalid','teenager',$1,'age16','wrong')",[proof]),false);
  assert.equal(await value("select public.dwya_create_signup_intent('teen@example.invalid','teenager',$1,'age16','dwya-16plus-v1')",[proof]),true);
  await as('supabase_auth_admin');assert.deepEqual(await value('select dwya_identity.before_user_created($1::jsonb)',[JSON.stringify({user:{id:teen,email:'teen@example.invalid',user_metadata:{dwya_signup_proof:proof,age_band:'adult'}}})]),{});
  await seed(teen,'teen@example.invalid',proof);await as('service_role');
  assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[teen,'teenager','teen@example.invalid',proof,JSON.stringify({...draft('teenager'),location:'private new location'})]),false);
  assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[teen,'teenager','teen@example.invalid',proof,JSON.stringify(draft('teenager'))]),true);
  assert.deepEqual(await value('select public.dwya_get_age_status($1)',[teen]),{ageBand:'age16',declarationVersion:'dwya-16plus-v1',reviewNeeded:true,safetyReviewRequired:false,publicationAllowed:false});
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[teen,JSON.stringify({...draft('teenager'),location:'city'})]),null);
  const rev=await value('select public.dwya_save_draft($1,$2::jsonb)',[teen,JSON.stringify({...draft('teenager'),bio:'Private edit'})]);
  assert.match(rev,/^[0-9a-f-]{36}$/);
  assert.equal(await value('select public.dwya_publish_profile($1,$2)',[teen,rev]),null);
  assert.equal(await value('select public.dwya_media_to_publish($1,$2)',[teen,rev]),null);
  assert.equal(await value("select public.dwya_get_public_profile('teenager')"),null);
  await as('anon');await denied('select public.dwya_get_age_status($1)',[teen]);await denied('select public.dwya_age_admission_enabled()');
  await as('authenticated',ids.a);await denied('select public.dwya_classify_age($1,$2,$3)',[teen,'adult','dwya-16plus-v1']);
  await as();assert.equal(await value("select to_regprocedure('public.dwya_create_signup_intent(text,text,text)')"),null);
  // Subsequent preexisting security regressions simulate an explicit approved adult legacy review.
  await query('update dwya_identity.accounts set age_review_needed=false where owner_id=$1',[ids.a]);
  // The explicit criteria marker is only configured in this synthetic regression.
  await db.exec("update dwya_identity.age_policy set adult_self_declaration_accepted=true,adult_policy_basis='low_risk_self_declaration_accepted',adult_criteria_reviewed_at=clock_timestamp() where singleton");
  await as('service_role');assert.equal((await value('select public.dwya_get_age_status($1)',[ids.a])).publicationAllowed,true);
 });
 await t.test('default ACL denies new anonymous/authenticated table access; app tables and RPCs server-only',async()=>{
  await as(); await db.exec('create table public.hardening_test_fixture(id integer)');
  for(const role of ['anon','authenticated','service_role']){
   await as(role,ids.a); await denied('select * from public.profiles'); await denied('select * from public.profile_drafts');
   if(role!=='service_role'){
    await denied('select * from public.hardening_test_fixture'); await denied("select public.dwya_get_public_profile('alice')");
    await denied('select public.dwya_get_draft($1)',[ids.a]); await denied('select public.dwya_publish_profile($1,$2)',[ids.a,ids.a]);
    await denied("insert into storage.objects(bucket_id,name,metadata) values('profile-images','x','{}')");
   }
  }
  await as('service_role'); const p=await value("select public.dwya_get_public_profile('alice')");
  assert.equal(p.published.username,'alice'); assert.equal(p.owner_id,undefined);
  assert.equal((await value('select public.dwya_get_draft($1)',[ids.a])).draft.username,'alice');
 });
 await t.test('signup intent single-use, hook denial/acceptance and reserved names',async()=>{
  await as('service_role');
  assert.equal(await value("select public.dwya_username_available('privacidade')"),false);
  assert.equal(await value("select public.dwya_username_available('termos')"),false);
  assert.equal(await value("select public.dwya_username_available('recuperar-senha')"),false);
  assert.equal(await value("select public.dwya_create_signup_intent('b@example.invalid','bob',$1,'adult','dwya-16plus-v1')",[proofB]),true);
  assert.equal(await value("select public.dwya_username_available('bob')"),false);
  assert.equal(await value("select public.dwya_create_signup_intent('c@example.invalid','bob',$1,'adult','dwya-16plus-v1')",[proofC]),false);
  await as('supabase_auth_admin');
  const invalid=await value("select dwya_identity.before_user_created($1::jsonb)",[JSON.stringify({user:{id:ids.c,email:'c@example.invalid'}})]);
  assert.equal(invalid.error.http_code,403);
  const evt={user:{id:ids.b,email:'b@example.invalid',user_metadata:{dwya_signup_proof:proofB}}};
  assert.deepEqual(await value('select dwya_identity.before_user_created($1::jsonb)',[JSON.stringify(evt)]),{});
  assert.equal((await value('select dwya_identity.before_user_created($1::jsonb)',[JSON.stringify(evt)])).error.http_code,403);
  await seed(ids.b,'b@example.invalid',proofB); await seed(ids.c,'c@example.invalid',proofC);
  await as('service_role');
  assert.equal((await value('select public.dwya_pending_signup($1)',[ids.b])).username,'bob');
  assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[ids.b,'bob','b@example.invalid',proofB,JSON.stringify(draft('bob'))]),true);
  assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[ids.b,'bob','b@example.invalid',proofB,JSON.stringify(draft('bob'))]),false);
  assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[ids.c,'charlie','c@example.invalid',proofC,JSON.stringify(draft('charlie'))]),false);
  assert.equal(await value('select public.dwya_get_draft($1)',[ids.c]),null);
 });
 await t.test('signup candidate trail survives provider/provisioning failure and releases only explicit missing-auth reservations',async()=>{
  const missing='88888888-8888-4888-8888-888888888888',confirmed='99999999-9999-4999-8999-999999999999';
  const unconfirmed='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',mismatch='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',notAttempted='cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  const fixtures=[{owner:missing,email:'missing@example.invalid',name:'missingauth',proof:'d'.repeat(64)},
   {owner:confirmed,email:'confirmed@example.invalid',name:'confirmed',proof:'e'.repeat(64)},
   {owner:unconfirmed,email:'unconfirmed@example.invalid',name:'unconfirmed',proof:'f'.repeat(64)},
   {owner:mismatch,email:'mismatch@example.invalid',name:'mismatch',proof:'1'.repeat(64)}];
  for(const f of fixtures){
   await as('service_role');assert.equal(await value('select public.dwya_create_signup_intent($1,$2,$3,$4,$5)',[f.email,f.name,f.proof,'adult','dwya-16plus-v1']),true);
   await as('supabase_auth_admin');assert.deepEqual(await value('select dwya_identity.before_user_created($1::jsonb)',[JSON.stringify({user:{id:f.owner,email:f.email,user_metadata:{dwya_signup_proof:f.proof}}})]),{});
  }
  // Hook succeeded but provider insert failed for missing; confirmed account insert succeeded but BFF provisioning failed.
  await seed(confirmed,fixtures[1].email,fixtures[1].proof);await seed(unconfirmed,fixtures[2].email,fixtures[2].proof);await seed(mismatch,fixtures[3].email,'2'.repeat(64));
  await as();await query('update auth.users set email_confirmed_at=null where id=$1',[unconfirmed]);
  await as('service_role');assert.equal(await value('select public.dwya_release_missing_signup($1)',[missing]),false);
  assert.equal(await value('select public.dwya_create_signup_intent($1,$2,$3,$4,$5)',['new@example.invalid','newtrial','3'.repeat(64),'adult','dwya-16plus-v1']),true);
  await seed(notAttempted,'new@example.invalid','3'.repeat(64));await as('service_role');
  assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[notAttempted,'newtrial','new@example.invalid','3'.repeat(64),JSON.stringify(draft('newtrial'))]),false);
  await as();await query("update dwya_identity.signup_intents set expires_at=clock_timestamp()-interval '1 minute' where username in ('missingauth','confirmed','unconfirmed','mismatch','newtrial')");
  await as('service_role');assert.equal((await value('select public.dwya_prune_security_state()')).intents,1);
  const review=await value('select public.dwya_review_signup_candidates(20)');const classify=owner=>review.find(x=>x.owner_id===owner);
  assert.deepEqual(classify(missing),{owner_id:missing,state:'missing-auth',expired:true});
  assert.equal(classify(confirmed).state,'confirmed-reconcile');assert.equal(classify(unconfirmed).state,'unconfirmed-hold');assert.equal(classify(mismatch).state,'mismatch-hold');
  assert.equal(await value("select public.dwya_username_available('confirmed')"),false);
  assert.equal(await value('select public.dwya_create_signup_intent($1,$2,$3,$4,$5)',['other@example.invalid','confirmed','4'.repeat(64),'adult','dwya-16plus-v1']),false);
  const pending=await value('select public.dwya_pending_signup($1)',[confirmed]);assert.equal(pending.username,'confirmed');
  assert.equal(await value("select public.dwya_login_email('confirmed')"),'confirmed@example.invalid');
  assert.equal(await value("select public.dwya_login_email('unconfirmed')"),null);
  assert.equal(await value('select public.dwya_release_missing_signup($1)',[confirmed]),false);
  assert.equal(await value('select public.dwya_release_missing_signup($1)',[unconfirmed]),false);
  assert.equal(await value('select public.dwya_release_missing_signup($1)',[mismatch]),false);
  assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[confirmed,pending.username,pending.email,pending.proof,JSON.stringify(draft(pending.username))]),true);
  assert.equal(await value('select public.dwya_release_missing_signup($1)',[confirmed]),false);
  assert.equal(await value('select public.dwya_release_missing_signup($1)',[missing]),true);
  assert.equal(await value('select public.dwya_release_missing_signup($1)',[missing]),false);
  assert.equal(await value("select public.dwya_username_available('missingauth')"),true);
  await as();assert.equal(await value('select count(*)::int from auth.users where id in ($1,$2,$3)',[confirmed,unconfirmed,mismatch]),3);
  await as('authenticated',ids.a);await denied('select public.dwya_review_signup_candidates(20)');await denied('select public.dwya_release_missing_signup($1)',[missing]);
 });
 await t.test('invalid JSON, reserved username and foreign media fail closed',async()=>{
  await as('service_role');
  const malformed={...draft('alice'),extra:'not permitted'};
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify(malformed)]),null);
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify(draft('recuperar-senha'))]),null);
  await assert.rejects(db.query('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify(draft('bob'))]),{code:'23505'});
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar:'/media/'+ids.b+'/44444444-4444-4444-8444-444444444444.webp'})]),null);
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.c,JSON.stringify(draft('charlie'))]),null);
  for(const avatar of ['/images/avatar.webp','/images/mountains.webp','/images/dwya-social.png']) {
   assert.match(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar})]),/^[0-9a-f-]{36}$/i);
  }
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar:'/images/not-an-asset.svg'})]),null);
 });
 await t.test('sessions: owner binding, non-reuse, expiry, revocation; quota atomic and bounded',async()=>{
  const sid='44444444-4444-4444-8444-444444444444', providerA='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', providerB='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const freshProvider='cccccccc-cccc-4ccc-8ccc-cccccccccccc', freshSid='77777777-7777-4777-8777-777777777777';
  await as(); await query('insert into auth.sessions(id,user_id) values($1,$2),($3,$4)',[providerA,ids.a,providerB,ids.b]);
  await as('service_role');
  assert.equal(await value("select public.dwya_create_session($1,$2,now()+interval '61 minutes',$3)",[ids.a,sid,providerA]),false);
  assert.equal(await value("select public.dwya_create_session($1,$2,now()-interval '1 second',$3)",[ids.a,sid,providerA]),false);
  assert.equal(await value("select public.dwya_create_session($1,$2,now()+interval '1 hour',$3)",[ids.a,sid,providerA]),true);
  assert.equal(await value('select public.dwya_session_valid($1,$2,true)',[ids.a,sid]),true);
  assert.equal(await value('select public.dwya_session_valid($1,$2,true)',[ids.b,sid]),false);
  assert.equal(await value('select public.dwya_revoke_session($1,$2)',[ids.b,sid]),false);
  assert.equal(await value('select public.dwya_revoke_session($1,$2)',[ids.a,sid]),true);
  assert.equal(await value('select public.dwya_session_valid($1,$2,true)',[ids.a,sid]),false);
  assert.equal(await value("select public.dwya_create_session($1,$2,now()+interval '1 hour',$3)",[ids.a,sid,providerA]),false);
  assert.equal(await value("select public.dwya_create_session($1,$2,now()+interval '1 hour',$3)",[ids.a,freshSid,providerB]),false);
  assert.equal(await value('select public.dwya_revoke_all_sessions($1)',[ids.a]),true);
  assert.equal(await value("select public.dwya_create_session($1,$2,now()+interval '1 hour',$3)",[ids.a,freshSid,providerA]),false);
  await as(); await query("insert into auth.sessions(id,user_id,created_at) values($1,$2,clock_timestamp()+interval '1 second')",[freshProvider,ids.a]);
  await as('service_role'); assert.equal(await value("select public.dwya_create_session($1,$2,now()+interval '1 hour',$3)",[ids.a,freshSid,freshProvider]),true);
  await as(); await query("update dwya_identity.app_sessions set last_seen_at=clock_timestamp()-interval '6 minutes' where sid=$1",[freshSid]);
  await as('service_role'); assert.equal(await value('select public.dwya_session_valid($1,$2,false)',[ids.a,freshSid]),true);
  await as(); assert.equal(await value("select last_seen_at<clock_timestamp()-interval '5 minutes' from dwya_identity.app_sessions where sid=$1",[freshSid]),true);
  await as('service_role'); assert.equal(await value('select public.dwya_session_valid($1,$2,true)',[ids.a,freshSid]),true);
  await as(); assert.equal(await value("select last_seen_at>clock_timestamp()-interval '1 minute' from dwya_identity.app_sessions where sid=$1",[freshSid]),true);
  await query("update dwya_identity.app_sessions set last_seen_at=clock_timestamp()-interval '31 minutes' where sid=$1",[freshSid]);
  await as('service_role'); assert.equal(await value('select public.dwya_session_valid($1,$2,true)',[ids.a,freshSid]),false);
  await as(); await query("update dwya_identity.app_sessions set last_seen_at=clock_timestamp() where sid=$1",[freshSid]);
  await query('delete from auth.sessions where id=$1',[freshProvider]);
  await as('service_role'); assert.equal(await value('select public.dwya_session_valid($1,$2,true)',[ids.a,freshSid]),false);
  const outcomes=await Promise.all(Array.from({length:10},()=>value("select public.dwya_consume_quota('login:global',$1,3,3600)",[proofA])));
  assert.equal(outcomes.filter(Boolean).length,3);
  assert.equal(await value("select public.dwya_consume_quota('invalid space',$1,3,3600)",[proofA]),false);
  assert.equal(await value("select public.dwya_consume_quota('login:global',$1,0,3600)",[proofA]),false);
 });
await t.test('admin MFA validates native session, verified owned TOTP and cutoff through service-only RPC',async()=>{
  const native='01010101-0101-4101-8101-010101010101', otherNative='02020202-0202-4202-8202-020202020202';
  const primary='03030303-0303-4303-8303-030303030303', backup='04040404-0404-4404-8404-040404040404', foreign='05050505-0505-4505-8505-050505050505';
  const newNative='06060606-0606-4606-8606-060606060606';
  const sql='select public.dwya_admin_factor_valid($1,$2,$3)';
  await as();
  await query("insert into auth.mfa_factors values($1,$2,'totp','verified'),($3,$2,'totp','verified'),($4,$5,'totp','verified')",[primary,ids.b,backup,foreign,ids.a]);
  await query("insert into auth.sessions(id,user_id,factor_id,aal) values($1,$2,$3,'aal2'),($4,$5,$6,'aal2')",[native,ids.b,primary,otherNative,ids.a,foreign]);
  for(const role of ['anon','authenticated','supabase_auth_admin']){
   await as(role,ids.b);
   await denied(sql,[ids.b,native,primary]);
   await denied('select dwya_identity.admin_factor_valid($1,$2,$3)',[ids.b,native,primary]);
  }
  await as('service_role');
  assert.equal(await value(sql,[ids.b,native,primary]),true);
  for(const params of [[ids.a,native,primary],[ids.b,otherNative,primary],[ids.b,native,foreign],[ids.b,native,backup],[ids.b,native,null],[ids.b,null,primary],[null,native,primary]]) assert.equal(await value(sql,params),false);
  await as();await query("update auth.mfa_factors set status='unverified' where id=$1",[primary]);
  await as('service_role');assert.equal(await value(sql,[ids.b,native,primary]),false);
  await as();await query("update auth.mfa_factors set status='verified',factor_type='phone' where id=$1",[primary]);
  await as('service_role');assert.equal(await value(sql,[ids.b,native,primary]),false);
  await as();await query("update auth.mfa_factors set factor_type='totp' where id=$1",[primary]);await query("update auth.sessions set aal='aal1' where id=$1",[native]);
  await as('service_role');assert.equal(await value(sql,[ids.b,native,primary]),false);
  await as();await query("update auth.sessions set aal='aal2',not_after=now()-interval '1 second' where id=$1",[native]);
  await as('service_role');assert.equal(await value(sql,[ids.b,native,primary]),false);
  await as();await query("update auth.sessions set not_after=now()+interval '1 hour',factor_id=$1 where id=$2",[backup,native]);
  await as('service_role');assert.equal(await value(sql,[ids.b,native,primary]),false);assert.equal(await value(sql,[ids.b,native,backup]),true);
  await as();await query('delete from auth.mfa_factors where id=$1',[backup]);
  await as('service_role');assert.equal(await value(sql,[ids.b,native,backup]),false);
  await as();await query('update auth.sessions set factor_id=$1 where id=$2',[primary,native]);
  await as('service_role');assert.equal(await value(sql,[ids.b,native,primary]),true);
  assert.equal(await value('select public.dwya_revoke_all_sessions($1)',[ids.b]),true);
  assert.equal(await value(sql,[ids.b,native,primary]),false);
  await as();await query("insert into auth.sessions(id,user_id,created_at,factor_id,aal) values($1,$2,clock_timestamp()+interval '1 second',$3,'aal2')",[newNative,ids.b,primary]);
  await as('service_role');assert.equal(await value(sql,[ids.b,newNative,primary]),true);
  await as();await query("update auth.users set banned_until=now()+interval '1 hour' where id=$1",[ids.b]);
  await as('service_role');assert.equal(await value(sql,[ids.b,newNative,primary]),false);
  await as();await query('update auth.users set banned_until=null where id=$1',[ids.b]);await query('delete from auth.sessions where id=$1',[newNative]);
  await as('service_role');assert.equal(await value(sql,[ids.b,newNative,primary]),false);
 });

 await t.test('media is private until referenced publication; GC claims only orphan and prevents ref race',async()=>{
  const n=ids.a+'/55555555-5555-4555-8555-555555555555.webp', privatePath='/api/profile-settings/media/'+n;
  await as(); assert.equal(await value("select public from storage.buckets where id='profile-images'"),false);
  assert.equal(await value("select public from storage.buckets where id='profile-images-staging'"),false);
  await as('service_role');
  assert.equal(await value('select public.dwya_reserve_media($1,$2,1024)',[ids.b,n]),false);
  assert.equal(await value('select public.dwya_reserve_media($1,$2,1024)',[ids.a,n]),true);
  assert.equal(await value('select public.dwya_finalize_media($1,$2)',[ids.a,n]),false);
  await as(); await query("insert into storage.objects(bucket_id,name,metadata) values('profile-images-staging',$1,'{\"size\":1024}')",[n]);
  await as('service_role');
  assert.equal(await value('select public.dwya_finalize_media($1,$2)',[ids.a,n]),true);
  const staleRevision=(await value('select public.dwya_get_draft($1)',[ids.a])).draft_revision;
  const revision=await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar:privatePath})]);
  assert.match(revision,/^[0-9a-f-]{36}$/i);assert.notEqual(revision,staleRevision);
  await assert.rejects(db.query('select public.dwya_media_to_publish($1,$2)',[ids.a,staleRevision]),{code:'40001'});
  await assert.rejects(db.query('select public.dwya_publish_profile($1,$2)',[ids.a,staleRevision]),{code:'40001'});
  assert.deepEqual(await value('select public.dwya_media_to_publish($1,$2)',[ids.a,revision]),[n]);
  assert.equal(await value('select public.dwya_media_is_public($1,$2)',[ids.a,n]),false);
  await assert.rejects(db.query('select public.dwya_publish_profile($1,$2)',[ids.a,revision]),{code:'23514'});
  await as(); await query("insert into storage.objects(bucket_id,name,metadata) values('profile-images',$1,'{\"size\":1024}')",[n]);
  await as('service_role');
  await assert.rejects(db.query('select public.dwya_promote_media($1,$2,$3)',[ids.a,n,staleRevision]),{code:'40001'});
  assert.equal(await value('select public.dwya_promote_media($1,$2,$3)',[ids.a,n,revision]),true);
  assert.equal(await value('select public.dwya_media_is_public($1,$2)',[ids.a,n]),false);
  assert.ok(await value('select public.dwya_publish_profile($1,$2)',[ids.a,revision]));
  const p=await value("select public.dwya_get_public_profile('alice')");
  assert.equal(p.published.avatar,'/media/'+n);
  const own=await value('select public.dwya_get_draft($1)',[ids.a]);
  assert.equal(own.published.avatar,'/media/'+n);
  const other=await value('select public.dwya_get_draft($1)',[ids.b]);
  assert.equal(other.draft.username,'bob');assert.equal(other.published,null);
  assert.equal(await value('select public.dwya_media_is_public($1,$2)',[ids.a,n]),true);
  await as(); await query("update dwya_identity.media_ledger set changed_at=now()-interval '2 days' where name=$1",[n]);
  await as('service_role'); assert.deepEqual(await value('select public.dwya_claim_media_gc(10)'),[]);
  const newRevision=await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify(draft('alice'))]);
  assert.match(newRevision,/^[0-9a-f-]{36}$/i);assert.notEqual(newRevision,revision);
  await assert.rejects(db.query('select public.dwya_publish_profile($1,$2)',[ids.a,revision]),{code:'40001'});
  assert.equal((await value("select public.dwya_get_public_profile('alice')")).published.avatar,'/media/'+n);
  assert.ok(await value('select public.dwya_publish_profile($1,$2)',[ids.a,newRevision]));
  assert.equal(await value('select public.dwya_media_is_public($1,$2)',[ids.a,n]),false);
  assert.equal((await value('select public.dwya_claim_media_gc(10)'))[0].name,n);
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar:privatePath})]),null);
  assert.equal(await value('select public.dwya_release_media($1,$2)',[ids.a,n]),false);
  await as(); await query('delete from storage.objects where name=$1',[n]);
  await as('service_role'); assert.equal(await value('select public.dwya_release_media($1,$2)',[ids.a,n]),true);
 });
 await t.test('responsive groups reserve/finalize/publish atomically and derivatives inherit parent rights',async()=>{
  const root=ids.a+'/77777777-7777-4777-8777-777777777777.webp';
  const child=ids.a+'/88888888-8888-4888-8888-888888888888.webp';
  const foreign=ids.b+'/99999999-9999-4999-8999-999999999999.webp';
  const entries=[{name:root,bytes:1024,width:384},{name:child,bytes:500,width:192}];
  const path='/api/profile-settings/media/'+root;
  const cp='/api/profile-settings/media/'+child;
  await as('anon');
  await denied('select public.dwya_reserve_media_set($1,$2::jsonb)',[ids.a,JSON.stringify(entries)]);
  await denied('select public.dwya_resolve_public_media($1,$2,192)',[ids.a,root]);
  await as('authenticated',ids.a);
  await denied('select public.dwya_finalize_media_set($1,$2)',[ids.a,root]);
  await as('service_role');
  assert.equal(await value('select public.dwya_reserve_media_set($1,$2::jsonb)',[ids.a,JSON.stringify([entries[0],{name:foreign,bytes:500,width:192}])]),false);
  // Failed group must not leave its first reservation behind.
  assert.equal(await value('select public.dwya_reserve_media_set($1,$2::jsonb)',[ids.a,JSON.stringify(entries)]),true);
  assert.equal(await value('select public.dwya_finalize_media_set($1,$2)',[ids.a,root]),false);
  await as();await query("insert into storage.objects(bucket_id,name,metadata) values('profile-images-staging',$1,'{\"size\":1024}')",[root]);
  await as('service_role');
  assert.equal(await value('select public.dwya_finalize_media($1,$2)',[ids.a,root]),false);
  assert.equal(await value('select public.dwya_finalize_media_set($1,$2)',[ids.a,root]),false);
  await as();await query("insert into storage.objects(bucket_id,name,metadata) values('profile-images-staging',$1,'{\"size\":500}')",[child]);
  await as('service_role');
  assert.equal(await value('select public.dwya_finalize_media_set($1,$2)',[ids.a,root]),true);
  assert.equal(await value('select public.dwya_private_media_ready($1,$2)',[ids.a,root]),true);
  assert.equal(await value('select public.dwya_private_media_ready($1,$2)',[ids.a,child]),false);
  assert.equal(await value('select public.dwya_private_media_ready($1,$2)',[ids.b,root]),false);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,192)',[ids.a,root]),null);
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar:cp})]),null);
  const revision=await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar:path})]);
  assert.ok(revision);
  assert.deepEqual((await value('select public.dwya_media_to_publish($1,$2)',[ids.a,revision])).sort(),[root,child].sort());
  await as(); await query("insert into storage.objects(bucket_id,name,metadata) values('profile-images',$1,'{\"size\":1024}'),('profile-images',$2,'{\"size\":500}')",[root,child]);
  await as('service_role');
  assert.equal(await value('select public.dwya_promote_media($1,$2,$3)',[ids.a,root,revision]),true);
  await assert.rejects(db.query('select public.dwya_publish_profile($1,$2)',[ids.a,revision]),{code:'23514'});
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar:'/media/'+root})]),null);
  assert.equal(await value('select public.dwya_promote_media($1,$2,$3)',[ids.a,child,revision]),true);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,192)',[ids.a,root]),null);
  assert.ok(await value('select public.dwya_publish_profile($1,$2)',[ids.a,revision]));
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,192)',[ids.a,root]),child);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,256)',[ids.a,root]),root);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,123)',[ids.a,root]),null);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,192)',[ids.b,root]),null);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,null)',[ids.a,child]),null);
  const p=await value("select public.dwya_get_public_profile('alice')");
  assert.deepEqual(p.media_variants['/media/'+root],[{url:'/media/'+root+'?w=192',width:192},{url:'/media/'+root,width:384}]);
  assert.ok(!JSON.stringify(p).includes(child));
  await as();await query("update dwya_identity.media_ledger set changed_at=now()-interval '2 days' where name in ($1,$2)",[root,child]);
  await as('service_role');assert.deepEqual(await value('select public.dwya_claim_media_gc(10)'),[]);
  const rev2=await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify(draft('alice'))]);assert.ok(rev2);
  assert.ok(await value('select public.dwya_publish_profile($1,$2)',[ids.a,rev2]));
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,192)',[ids.a,root]),null);
  const claimed=await value('select public.dwya_claim_media_gc(10)');assert.deepEqual(claimed.map(x=>x.name),[child]);
  // A concurrently attempted reference is denied while the child is claimed.
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify({...draft('alice'),avatar:path})]),null);
  assert.equal(await value('select public.dwya_release_media($1,$2)',[ids.a,root]),false);
  await as(); await query('delete from storage.objects where name=$1',[child]);
  await as('service_role');assert.equal(await value('select public.dwya_release_media($1,$2)',[ids.a,child]),true);
  assert.deepEqual((await value('select public.dwya_claim_media_gc(10)')).map(x=>x.name),[root]);
  await as(); await query('delete from storage.objects where name=$1',[root]);
  await as('service_role');assert.equal(await value('select public.dwya_release_media($1,$2)',[ids.a,root]),true);
 });

 await t.test('private moderation queue, AAL2 actor binding, independent reversible restrictions and age gate',async()=>{
  const native='07070707-0707-4707-8707-070707070707',factor='03030303-0303-4303-8303-030303030303';
  const media=ids.a+'/88888888-8888-4888-8888-888888888888.webp';
  await as();await query("insert into auth.sessions(id,user_id,created_at,factor_id,aal) values($1,$2,clock_timestamp()+interval '1 second',$3,'aal2')",[native,ids.b,factor]);
  await query("insert into storage.objects(bucket_id,name,metadata) values('profile-images',$1,$2::jsonb)",[media,JSON.stringify({size:512})]);
  await query("update public.profiles set published=jsonb_set(published,'{avatar}',to_jsonb($1::text)) where owner_id=$2",['/media/'+media,ids.a]);
  const actor=[ids.b,native,factor];
  await as('service_role');
  const reviewAction='select public.dwya_admin_resolve_age_review($1,$2,$3,$4,$5,$6,$7)';
  const approve=[...actor,ids.a,'dwya-16plus-v1','approve','low_risk_self_declaration_accepted'];
  const deny=[...actor,ids.a,'dwya-16plus-v1','deny','insufficient_assurance'];
  await denied('select * from dwya_identity.age_review_decisions');
  await denied("update dwya_identity.age_policy set adult_self_declaration_accepted=false where singleton");
  assert.equal(await value(reviewAction,[ids.a,native,factor,ids.a,'dwya-16plus-v1','deny','safety_concern']),false);
  assert.equal(await value(reviewAction,deny),true);
  assert.equal(await value(reviewAction,deny),false);
  assert.ok(await value("select public.dwya_get_public_profile('alice')"));
  assert.equal((await value('select public.dwya_get_age_status($1)',[ids.a])).publicationAllowed,false);
  await as();await db.exec("update dwya_identity.age_policy set adult_self_declaration_accepted=false,adult_policy_basis=null,adult_criteria_reviewed_at=null where singleton");
  await as('service_role');assert.equal(await value(reviewAction,approve),false);
  assert.equal((await value('select public.dwya_get_age_status($1)',[ids.b])).publicationAllowed,false);
  const closedReview=await value('select public.dwya_admin_age_reviews($1,$2,$3,$4,$5)',[...actor,50,null]);
  assert.equal(closedReview.approvalEnabled,false);
  const closedAdult=closedReview.reviews.find(x=>x.ownerId===ids.a);
  assert.equal(closedAdult.canApprove,false);assert.equal(closedAdult.canDeny,true);
  await as();await db.exec("update dwya_identity.age_policy set adult_self_declaration_accepted=true,adult_policy_basis='low_risk_self_declaration_accepted',adult_criteria_reviewed_at=clock_timestamp() where singleton");
  await as('service_role');
  assert.equal(await value(reviewAction,[...actor,legacySafety,'dwya-16plus-v1','approve','low_risk_self_declaration_accepted']),false);
  assert.equal(await value(reviewAction,[...actor,'44444444-4444-4444-8444-444444444444','dwya-16plus-v1','approve','low_risk_self_declaration_accepted']),false);
  assert.equal(await value(reviewAction,[...actor,ids.a,'wrong','approve','low_risk_self_declaration_accepted']),false);
  assert.equal(await value(reviewAction,[...actor,ids.a,'dwya-16plus-v1','approve','arbitrary DOB']),false);
  const eligibleReview=await value('select public.dwya_admin_age_reviews($1,$2,$3,$4,$5)',[...actor,50,null]);
  assert.equal(eligibleReview.approvalEnabled,true);
  assert.equal(eligibleReview.reviews.find(x=>x.ownerId===ids.a).canApprove,true);
  assert.equal(await value(reviewAction,approve),true);
  assert.equal(await value(reviewAction,approve),false);
  assert.equal((await value('select public.dwya_get_age_status($1)',[ids.a])).publicationAllowed,true);
  assert.ok(await value("select public.dwya_get_public_profile('alice')"));
  await as();assert.equal(await value('select count(*)::int from dwya_identity.age_review_decisions'),2);
  await as('authenticated',ids.a);await denied(reviewAction,deny);
  await as('service_role');
  await as('service_role');
  const reviewSql='select public.dwya_admin_age_reviews($1,$2,$3,$4,$5)';
  assert.equal(await value(reviewSql,[ids.a,native,factor,50,null]),null);
  const review=await value(reviewSql,[...actor,50,null]);
  const flagged=review.reviews.find(x=>x.ownerId===legacySafety);
  assert.deepEqual(flagged,{ownerId:legacySafety,username:'legacyreview',reviewNeeded:true,safetyReviewRequired:true,hasPublished:true,canApprove:false,canDeny:true});
  assert.equal(review.approvalEnabled,true);
  assert.equal(review.reviews.find(x=>x.ownerId==='44444444-4444-4444-8444-444444444444').canApprove,false);
  assert.ok(!JSON.stringify(review).includes('age16'));
  await as('authenticated',ids.a);await denied(reviewSql,[...actor,50,null]);
  await as('anon');await denied("select public.dwya_report_profile('alice','signal','child_safety',null,null,null)");
  await as('authenticated',ids.a);await denied('select public.dwya_owner_moderation($1)',[ids.a]);
  await as('service_role');await denied('select * from dwya_identity.moderation_reports');
  assert.equal(await value("select public.dwya_report_profile('missing','signal','other',null,null,null)"),false);
  assert.equal(await value("select public.dwya_report_profile('alice','formal','privacy','x',null,null)"),false);
  assert.equal(await value("select public.dwya_report_profile('alice','signal','privacy','x','Name','email@example.invalid')"),false);
  assert.equal(await value("select public.dwya_report_profile('alice','formal','privacy','Synthetic formal description','Synthetic reporter','reporter@example.invalid')"),true);
  assert.equal(await value("select public.dwya_report_profile('alice','signal','child_safety',null,null,null)"),true);
  const pageSql='select public.dwya_admin_reports($1,$2,$3,$4,$5)';
  assert.equal(await value(pageSql,[ids.a,native,factor,10,null]),null);
  const page=await value(pageSql,[...actor,1,null]);assert.equal(page.reports.length,1);assert.ok(page.nextCursor);
  const next=await value(pageSql,[...actor,1,page.nextCursor]);assert.equal(next.reports.length,1);assert.equal(next.nextCursor,null);
  const reports=[...page.reports,...next.reports];
  assert.ok(!JSON.stringify(reports).includes('reporter@example.invalid'));
  const formal=reports.find(x=>x.kind==='formal').id,signal=reports.find(x=>x.kind==='signal').id;
  const resolve='select public.dwya_admin_resolve_report($1,$2,$3,$4,$5,$6)';
  const detail='select public.dwya_admin_report_detail($1,$2,$3,$4)';
  assert.equal(await value(detail,[ids.a,native,factor,formal]),null);
  assert.equal((await value(detail,[...actor,formal])).reporterEmail,'reporter@example.invalid');
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,null)',[ids.a,media]),media);
  assert.equal(await value(resolve,[...actor,formal,'restrict','Private owner-safe reason']),true);
  assert.equal(await value(reviewAction,deny),true);
  assert.equal(await value(reviewAction,approve),false);
  const suspendedReview=await value(reviewSql,[...actor,50,null]);
  const suspendedAdult=suspendedReview.reviews.find(x=>x.ownerId===ids.a);
  assert.equal(suspendedAdult.canApprove,false);assert.equal(suspendedAdult.canDeny,true);
  assert.equal(await value(resolve,[...actor,signal,'restrict','Second reason']),true);
  assert.equal(await value("select public.dwya_get_public_profile('alice')"),null);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,null)',[ids.a,media]),null);
  const rev=(await value('select public.dwya_get_draft($1)',[ids.a])).draft_revision;
  assert.equal(await value('select public.dwya_publish_profile($1,$2)',[ids.a,rev]),null);
  assert.equal(await value('select public.dwya_media_to_publish($1,$2)',[ids.a,rev]),null);
  const notices=(await value('select public.dwya_owner_moderation($1)',[ids.a])).notices;assert.equal(notices.length,2);
  assert.ok(!JSON.stringify(notices).includes('reporter@example.invalid'));
  assert.deepEqual((await value('select public.dwya_owner_moderation($1)',[ids.b])).notices,[]);
  assert.equal(await value('select public.dwya_submit_appeal($1,$2,$3)',[ids.b,formal,'Foreign appeal']),false);
  assert.equal(await value('select public.dwya_submit_appeal($1,$2,$3)',[ids.a,formal,'Synthetic appeal']),true);
  assert.equal(await value('select public.dwya_submit_appeal($1,$2,$3)',[ids.a,formal,'Replay']),false);
  assert.equal(await value('select public.dwya_admin_resolve_appeal($1,$2,$3,$4,$5,$6)',[...actor,formal,'restore','Appeal accepted']),true);
  assert.equal(await value("select public.dwya_get_public_profile('alice')"),null);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,null)',[ids.a,media]),null);
  await as();await query('update dwya_identity.age_policy set release_enabled=false where singleton');
  await as('service_role');assert.equal(await value(resolve,[...actor,signal,'restore','Independent restriction lifted']),true);
  assert.equal(await value(reviewAction,approve),false);
  assert.ok(await value("select public.dwya_get_public_profile('alice')"));
  assert.equal(await value('select public.dwya_publish_profile($1,$2)',[ids.a,rev]),null);
  assert.equal((await value('select public.dwya_get_age_status($1)',[ids.a])).publicationAllowed,false);
  await as();await query('update dwya_identity.age_policy set release_enabled=true where singleton');
  await as('service_role');assert.equal(await value(reviewAction,approve),true);
  assert.equal((await value('select public.dwya_get_age_status($1)',[ids.a])).publicationAllowed,true);
  await as();assert.equal(await value("select count(*)::int from dwya_identity.age_review_decisions where target_owner=$1",[ids.a]),4);
  // Cap failure rolls back eligibility update atomically, and reviewed accounts remain listed.
  await db.exec("insert into dwya_identity.age_review_decisions(policy_version,action,reason_code) select 'dwya-16plus-v1','deny','legal_review_required' from generate_series(1,9996)");
  await as('service_role');await assert.rejects(db.query(reviewAction,deny),{code:'54000'});
  assert.equal((await value('select public.dwya_get_age_status($1)',[ids.a])).publicationAllowed,true);
  const reviewed=(await value(reviewSql,[...actor,50,null])).reviews.find(x=>x.ownerId===ids.a);
  assert.equal(reviewed.reviewNeeded,false);
  await as();
  assert.equal(await value("select count(*)::int from dwya_identity.moderation_audit where event='detail'"),1);
  assert.equal(await value("select count(*)::int from dwya_identity.moderation_audit where event in ('restrict','restore','appeal_submitted','appeal_restored')"),5);
  assert.equal(await value("select count(*)::int from dwya_identity.moderation_audit where event='restrict' and decision_reason='Private owner-safe reason'"),1);
  await query("insert into dwya_identity.moderation_reports(target_owner,username_snapshot,kind,category) select $1,'alice','signal','other' from generate_series(1,40)",[ids.a]);
  await as('service_role');await assert.rejects(db.query("select public.dwya_report_profile('alice','signal','other',null,null,null)"),{code:'54000'});
  assert.equal(await value("select public.dwya_report_profile('alice','formal','child_safety','Formal reserved capacity','Synthetic reporter','reporter@example.invalid')"),true);
  // Scoped fixture rows remain until isolated DB disposal; no production cleanup strategy implied.
 });
 await t.test('pending deletion revokes all sessions, hides profile, and cannot reactivate',async()=>{
  const sid='66666666-6666-4666-8666-666666666666',providerA='dddddddd-dddd-4ddd-8ddd-dddddddddddd';
  await as(); await query("insert into auth.sessions(id,user_id,created_at) values($1,$2,clock_timestamp()+interval '1 second')",[providerA,ids.a]);
  await as('service_role');
  assert.equal(await value("select public.dwya_create_session($1,$2,now()+interval '1 hour',$3)",[ids.a,sid,providerA]),true);
  assert.equal(await value('select public.dwya_mark_deletion($1)',[ids.a]),true);
  assert.equal(await value('select public.dwya_deletion_pending($1)',[ids.a]),true);
  assert.equal(await value('select public.dwya_session_valid($1,$2,true)',[ids.a,sid]),false);
  assert.equal(await value("select public.dwya_get_public_profile('alice')"),null);
  assert.equal(await value('select public.dwya_save_draft($1,$2::jsonb)',[ids.a,JSON.stringify(draft('alice'))]),null);
  assert.equal(await value('select public.dwya_cancel_deletion($1)',[ids.a]),false);
  assert.equal(await value("select public.dwya_audit_event($1,'account:delete','ok')",[ids.a]),true);
  await as(); await query('delete from auth.users where id=$1',[ids.a]);
  assert.equal(await value('select count(*)::int from dwya_identity.deletion_tombstones'),1);
  assert.equal(await value('select count(*)::int from public.profile_drafts where owner_id=$1',[ids.a]),0);
 });
});
