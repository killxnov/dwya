import {test} from 'node:test';
import assert from 'node:assert/strict';
import {historicalNames,stageNames,readStagedSql,atomicSql,atomicSha256} from './migration-fixtures.js';
const {PGlite}=await import(process.env.DWYA_PGLITE_MODULE||'@electric-sql/pglite');
const owner='11111111-1111-4111-8111-111111111111',other='22222222-2222-4222-8222-222222222222';
const draft=(username,name='Synthetic User')=>({name,username,bio:'',role:'',location:'',available:false,availability:'',avatar:'',links:[],appearance:{defaultTheme:'dark',background:'#000000',lightBackground:'#ffffff',accent:'#ffffff',banner:'',bannerDesktop:48,bannerMobile:48,gradient:85,liquidGlass:true,glass:36,blur:18,effect:'none',intensity:18,speed:20,size:32,opacity:12},seo:{title:'Synthetic fixture',description:'',image:''}});
const q=async(d,s,p=[]) =>(await d.query(s,p)).rows;
const val=async(d,s,p=[])=>Object.values((await q(d,s,p))[0])[0];
async function role(d,r='postgres',id=''){await d.exec('reset role');if(r!=='postgres')await d.exec('set role '+r);await d.query("select set_config('request.jwt.claim.sub',$1,false)",[id]);}
async function catalogue(d){
 const queries=[
 "select n.nspname,c.relname,c.relkind,c.relrowsecurity,c.relforcerowsecurity,c.relacl::text,pg_get_userbyid(c.relowner) owner from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('public','dwya_identity','storage','auth') and c.relkind in ('r','S','v') order by 1,2",
 "select table_schema,table_name,column_name,ordinal_position,column_default,is_nullable,data_type,udt_name from information_schema.columns where table_schema in ('public','dwya_identity','storage','auth') order by 1,2,4",
 "select n.nspname,c.relname,k.conname,pg_get_constraintdef(k.oid) def,k.condeferrable,k.condeferred from pg_constraint k join pg_class c on c.oid=k.conrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('public','dwya_identity','storage','auth') order by 1,2,3",
 "select schemaname,tablename,indexname,indexdef from pg_indexes where schemaname in ('public','dwya_identity','storage','auth') order by 1,2,3",
 "select n.nspname,p.proname,pg_get_function_identity_arguments(p.oid) args,pg_get_functiondef(p.oid) def,p.proacl::text,p.prosecdef,p.proconfig from pg_proc p join pg_namespace n on n.oid=p.pronamespace where n.nspname in ('public','dwya_identity','storage','auth') and p.prokind='f' order by 1,2,3",
 "select n.nspname,c.relname,t.tgname,pg_get_triggerdef(t.oid) def from pg_trigger t join pg_class c on c.oid=t.tgrelid join pg_namespace n on n.oid=c.relnamespace where n.nspname in ('public','dwya_identity','storage','auth') and not t.tgisinternal order by 1,2,3",
 "select schemaname,tablename,policyname,permissive,roles,cmd,qual,with_check from pg_policies where schemaname in ('public','dwya_identity','storage','auth') order by 1,2,3",
 "select n.nspname,pg_get_userbyid(a.defaclrole) role,a.defaclobjtype,a.defaclacl::text from pg_default_acl a left join pg_namespace n on n.oid=a.defaclnamespace order by 1 nulls first,2,3"
 ];return Promise.all(queries.map(s=>q(d,s)));
}
async function criticalData(d){
 return Promise.all([
 q(d,'select owner_id,username,deletion_pending,sessions_valid_after::text,terms_version,terms_source_hash,terms_accepted_at from dwya_identity.accounts order by owner_id'),
 q(d,'select owner_id,username,published,updated_at from public.profiles order by owner_id'),
 q(d,'select owner_id,draft,updated_at from public.profile_drafts order by owner_id'),
 q(d,'select username,owner_id from dwya_identity.name_claims order by username'),
 q(d,'select id,name,public,file_size_limit,allowed_mime_types from storage.buckets order by id'),
 q(d,'select bucket_id,name,metadata from storage.objects order by bucket_id,name'),
 q(d,'select singleton,release_enabled,terms_version from dwya_identity.signup_terms_policy')
 ]);
}
async function verifyFinal(d){
 assert.equal(await val(d,'select username from dwya_identity.accounts where owner_id=$1',[owner]),'alice.new');
 assert.equal(await val(d,'select count(*)::int from dwya_identity.name_claims where owner_id=$1',[owner]),2);
 assert.equal(await val(d,'select public from storage.buckets where id=$1',['profile-images']),false);
 assert.equal(await val(d,'select release_enabled from dwya_identity.signup_terms_policy where singleton'),false);
 assert.equal(await val(d,'select count(*)::int from auth.users'),2);
 assert.equal(await val(d,'select count(*)::int from storage.objects'),1);
 assert.equal(await val(d,"select has_table_privilege('authenticated','public.profiles','SELECT')"),false);
 assert.equal(await val(d,"select has_function_privilege('authenticated','public.publish_profile()','EXECUTE')"),false);
 await role(d,'service_role');assert.equal((await val(d,"select public.dwya_get_public_profile('alice.new')")).published.username,'alice.new');assert.equal(await val(d,'select public.dwya_signup_terms()'),null);
 await role(d);
}
test('Atomic product migration equivalent to staged fixtures and fail-closed rollback, synthetic PGlite only',async t=>{
 const base=new PGlite();let fixture;
 try{
  await base.exec([
  "create role anon;create role authenticated;create role service_role bypassrls;create role supabase_auth_admin;",
  "create schema auth;create schema storage;create schema fixture_history;",
  "create table fixture_history.entries(version text primary key,checksum text not null);",
  "grant usage on schema public,auth,storage to anon,authenticated,service_role;",
  "alter default privileges in schema public grant all on tables to anon,authenticated,service_role;",
  "alter default privileges in schema public grant execute on functions to anon,authenticated,service_role;",
  "create table auth.users(id uuid primary key,email text,email_confirmed_at timestamptz,raw_user_meta_data jsonb,is_anonymous boolean default false,deleted_at timestamptz,banned_until timestamptz);",
  "create table auth.mfa_factors(id uuid primary key,user_id uuid not null references auth.users(id) on delete cascade,factor_type text not null,status text not null);",
  "create table auth.sessions(id uuid primary key,user_id uuid not null references auth.users(id) on delete cascade,created_at timestamptz not null default clock_timestamp(),factor_id uuid,aal text,not_after timestamptz);",
  "create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub',true),'')::uuid $$;",
  "create table storage.buckets(id text primary key,name text,public bool,file_size_limit bigint,allowed_mime_types text[]);",
  "create table storage.objects(id bigint generated always as identity primary key,bucket_id text,name text,metadata jsonb,unique(bucket_id,name));",
  "alter table storage.objects enable row level security;",
  "grant select,insert,update,delete on storage.objects to anon,authenticated,service_role;",
  "create function storage.foldername(name text) returns text[] language sql stable as $$ select (string_to_array(name,'/'))[1:cardinality(string_to_array(name,'/'))-1] $$;"
  ].join('\n'));
  for(const f of historicalNames)await base.exec(readStagedSql(f));
  for(const [id,name,proof] of [[owner,'alice','a'.repeat(64)],[other,'bob','b'.repeat(64)]]){
   await role(base);await base.query("insert into auth.users(id,email,email_confirmed_at,raw_user_meta_data) values($1,$2,now(),jsonb_build_object('dwya_signup_proof',$3::text))",[id,name+'@example.invalid',proof]);await role(base,'service_role');assert.equal(await val(base,'select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[id,name,name+'@example.invalid',proof,JSON.stringify(draft(name))]),true);
  }
  await role(base,'authenticated',owner);
  await base.query('update public.profile_drafts set draft=$2::jsonb where owner_id=$1',[owner,JSON.stringify(draft('alice.new'))]);await val(base,'select public.publish_profile()');
  await role(base,'authenticated',other);await val(base,'select public.publish_profile()');
  await role(base);
  await base.query("insert into storage.objects(bucket_id,name,metadata) values('profile-images',$1,$2::jsonb)",[owner+'/66666666-6666-4666-8666-666666666666.webp',JSON.stringify({size:512})]);
  assert.equal(await val(base,'select username from dwya_identity.accounts where owner_id=$1',[owner]),'alice');
  assert.equal(await val(base,'select username from public.profiles where owner_id=$1',[owner]),'alice.new');
  fixture=await base.dumpDataDir('gzip');
 }finally{await base.close();}
 async function clone(fn){const d=new PGlite({loadDataDir:fixture});await d.waitReady;try{return await fn(d);}finally{await d.close();}}
 let staged;
 await t.test('8 exact stage fixtures apply on baseline; critical ACL and data',()=>clone(async d=>{
  for(const f of stageNames){await d.exec(readStagedSql(f));await d.query('insert into fixture_history.entries values($1,$2)',[f,'stage-fixture']);}
  await verifyFinal(d);staged={catalogue:await catalogue(d),data:await criticalData(d)};
 }));
 await t.test('actual combined file, single transaction/xid and same fixture ledger; same catalogue and data',()=>clone(async d=>{
  assert.ok(staged);await d.exec('begin;');const xid=await val(d,'select txid_current()::text');
  await d.exec(atomicSql);assert.equal(await val(d,'select txid_current()::text'),xid);
  // This is deliberately a fixture ledger, NOT Supabase history or CLI wire behavior.
  await d.query('insert into fixture_history.entries values($1,$2)',['combined_fixture',atomicSha256]);await d.exec('commit;');await verifyFinal(d);
  assert.deepEqual(await catalogue(d),staged.catalogue);assert.deepEqual(await criticalData(d),staged.data);
 }));
 await t.test('staged late guard failure leaves 7 commits and old app blocked (negative)',()=>clone(async d=>{
  await d.query('update auth.users set email_confirmed_at=null where id=$1',[owner]);
  for(const f of stageNames.slice(0,-1)){await d.exec(readStagedSql(f));await d.query('insert into fixture_history.entries values($1,$2)',[f,'stage-fixture']);}
  await assert.rejects(d.exec(readStagedSql(stageNames.at(-1))),/Canonical username reconciliation blocked/);await d.exec('rollback;');
  assert.notEqual(await val(d,"select to_regclass('dwya_identity.name_claims')"),null);
  assert.equal(await val(d,"select public from storage.buckets where id='profile-images'"),false);
  assert.equal(await val(d,"select has_table_privilege('authenticated','public.profiles','SELECT')"),false);
  assert.equal(await val(d,'select count(*)::int from fixture_history.entries'),7);
 }));
 async function assertOld(d,historyCount){assert.equal(await val(d,'select username from dwya_identity.accounts where owner_id=$1',[owner]),'alice');
  assert.equal(await val(d,"select to_regclass('dwya_identity.name_claims')"),null);
  assert.equal(await val(d,"select public from storage.buckets where id='profile-images'"),true);
  assert.equal(await val(d,"select has_table_privilege('authenticated','public.profiles','SELECT')"),true);
  assert.equal(await val(d,'select count(*)::int from fixture_history.entries'),historyCount);
 }
 await t.test('same actual last-stage guard rejects combined file; all SQL rolled back',()=>clone(async d=>{
  await d.query('update auth.users set email_confirmed_at=null where id=$1',[owner]);await d.exec('begin;');
  await assert.rejects(d.exec(atomicSql),/Canonical username reconciliation blocked/);await d.exec('rollback;');await assertOld(d,0);
 }));
 await t.test('same transaction simulated ledger failure rolls back combined SQL and preserves preceding history',()=>clone(async d=>{
  await d.query('insert into fixture_history.entries values($1,$2)',['combined_fixture','existing-fixture-history']);
  await d.exec('begin;');await d.exec(atomicSql);
  await assert.rejects(d.query('insert into fixture_history.entries values($1,$2)',['combined_fixture',atomicSha256]),{code:'23505'});await d.exec('rollback;');await assertOld(d,1);
 }));
});
