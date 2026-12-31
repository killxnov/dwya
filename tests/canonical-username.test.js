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
test('DWYA canonical published username reconciliation (synthetic SQL)',async(t)=>{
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

 // Legacy owner renamed public profile after registering under a different handle.
 // Legacy auth owner and published snapshot remain consistent by immutable UUID.
 async function registerLegacy(id,email,proof,login,published){
  await seed(id,email,proof); await as('service_role');
  assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[id,login,email,proof,JSON.stringify(draft(login))]),true);
  await as('authenticated',id);
  await query('update public.profile_drafts set draft=$1::jsonb where owner_id=$2',[JSON.stringify(draft(published)),id]);
  await value('select public.publish_profile()');
 }
 await registerLegacy(ids.a,'first@example.invalid',proofA,'legacylogin','published');
 await registerLegacy(ids.b,'second@example.invalid',proofB,'bob','bob');
 await seed(ids.c,'third@example.invalid',proofC);
 await as('service_role');
 assert.equal(await value('select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[ids.c,'unpublished','third@example.invalid',proofC,JSON.stringify(draft('unpublished'))]),true);

 const newMigration='20261230200000_sync_published_username.sql';
 await as();
 for(const f of readdirSync(here).filter(x=>x.endsWith('.sql')&&x>='20261226221357_security_hardening_v1.sql'&&x<newMigration).sort()) {
  await db.exec(readFileSync(new URL(f,here),'utf8'));
 }
 const migrationSql=readFileSync(new URL(newMigration,here),'utf8');
 const login=name=>value('select public.dwya_login_email($1)',[name]);
 const account=id=>value('select username from dwya_identity.accounts where owner_id=$1',[id]);
 const claims=id=>value('select array_agg(username order by username) from dwya_identity.name_claims where owner_id=$1',[id]);
 const publicSnapshot=id=>value('select row_to_json(p) from public.profiles p where owner_id=$1',[id]);
 const privateDraft=id=>value('select row_to_json(d) from public.profile_drafts d where owner_id=$1',[id]);
 const publish=id=>value('select public.dwya_publish_profile($1,$2)',[id,rev]);
 async function save(id,name){
  await as('service_role');
  return value('select public.dwya_save_draft($1,$2::jsonb)',[id,JSON.stringify(draft(name))]);
 }
 let rev;
 await t.test('reproduce original login mismatch and capture unchanged snapshots',async()=>{
  await as('service_role'); assert.equal(await login('published'),null);
  assert.equal(await login('legacylogin'),'first@example.invalid');
  await as();
  assert.deepEqual(await claims(ids.a),['legacylogin','published']);
  assert.equal(await account(ids.a),'legacylogin');
 });
 const originalPublic=await publicSnapshot(ids.a), originalDraft=await privateDraft(ids.a);
 const originalAccount=await value("select to_jsonb(a)-'username' from dwya_identity.accounts a where owner_id=$1",[ids.a]);
 await t.test('foreign claim prevents any reconciliation; no partial change',async()=>{
  await as();
  await query('delete from dwya_identity.name_claims where username=$1',['published']);
  await query('insert into dwya_identity.name_claims(username,owner_id) values($1,$2)',['published',ids.b]);
  await assert.rejects(db.exec(migrationSql),/reconciliation blocked: 1/);
  await db.exec('rollback');
  assert.equal(await account(ids.a),'legacylogin');
  assert.deepEqual(await publicSnapshot(ids.a),originalPublic);
  await query('delete from dwya_identity.name_claims where username=$1',['published']);
  await query('insert into dwya_identity.name_claims(username,owner_id) values($1,$2)',['published',ids.a]);
 });
 await t.test('ineligible or unavailable owner prevents silently choosing login',async()=>{
  await query('update auth.users set email_confirmed_at=null where id=$1',[ids.a]);
  await assert.rejects(db.exec(migrationSql),/reconciliation blocked: 1/); await db.exec('rollback');
  assert.equal(await account(ids.a),'legacylogin');
  await query('update auth.users set email_confirmed_at=now() where id=$1',[ids.a]);
 });
 await t.test('valid legacy reconciled; all old claims, snapshot/draft/other state unchanged; idempotent',async()=>{
  await db.exec(migrationSql);
  assert.equal(await account(ids.a),'published');
  assert.deepEqual(await claims(ids.a),['legacylogin','published']);
  assert.deepEqual(await publicSnapshot(ids.a),originalPublic);
  assert.deepEqual(await privateDraft(ids.a),originalDraft);
  assert.deepEqual(await value("select to_jsonb(a)-'username' from dwya_identity.accounts a where owner_id=$1",[ids.a]),originalAccount);
  assert.equal(await account(ids.c),'unpublished');
  await db.exec(migrationSql);
  assert.equal(await account(ids.a),'published');
  assert.deepEqual(await claims(ids.a),['legacylogin','published']);
  await as('service_role');
  assert.equal(await login('published'),'first@example.invalid');
  assert.equal(await login('legacylogin'),null);
  assert.equal(await value('select public.dwya_username_available($1)',['legacylogin']),false);
 });
 await t.test('save draft does not change login; foreign claim denied even if owner never published it',async()=>{
  await assert.rejects(save(ids.b,'legacylogin'),{code:'23505'});
  rev=await save(ids.a,'renamed'); assert.ok(rev);
  assert.equal(await login('published'),'first@example.invalid');
  assert.equal(await login('renamed'),null);
  await as(); assert.equal(await account(ids.a),'published');
  assert.equal((await publicSnapshot(ids.a)).username,'published');
  assert.equal((await privateDraft(ids.a)).draft.username,'renamed');
 });
 await t.test('stale revision and competing claim cause publish rollback',async()=>{
  await as('service_role');
  await assert.rejects(value('select public.dwya_publish_profile($1,$2)',[ids.a,ids.c]),{code:'40001'});
  await as();
  await query('insert into dwya_identity.name_claims(username,owner_id) values($1,$2)',['renamed',ids.b]);
  await as('service_role');
  await assert.rejects(publish(ids.a),{code:'23505'});
  await as(); assert.equal(await account(ids.a),'published');
  assert.deepEqual(await publicSnapshot(ids.a),originalPublic);
  await query('delete from dwya_identity.name_claims where username=$1',['renamed']);
 });
 await t.test('explicit transaction rollback restores claim, canonical username and publication version',async()=>{
  await as('service_role'); await db.exec('begin');
  assert.ok(await publish(ids.a));
  assert.equal(await login('renamed'),'first@example.invalid');
  await db.exec('rollback');
  await as();
  assert.equal(await account(ids.a),'published');
  assert.deepEqual(await claims(ids.a),['legacylogin','published']);
  assert.deepEqual(await publicSnapshot(ids.a),originalPublic);
 });
 await t.test('success atomically updates canonical username+public snapshot; ancient claim retained',async()=>{
  await as('service_role'); assert.ok(await publish(ids.a));
  assert.equal(await login('renamed'),'first@example.invalid');
  assert.equal(await login('published'),null);
  assert.equal(await login('legacylogin'),null);
  assert.equal(await value('select public.dwya_username_available($1)',['published']),true);
  assert.equal(await value('select public.dwya_username_available($1)',['legacylogin']),false);
  await as(); assert.equal(await account(ids.a),'renamed');
  assert.deepEqual(await claims(ids.a),['legacylogin','renamed']);
  assert.equal((await publicSnapshot(ids.a)).username,'renamed');
  assert.equal((await publicSnapshot(ids.a)).published.username,'renamed');
  assert.notEqual((await publicSnapshot(ids.a)).publication_revision,originalPublic.publication_revision);
  assert.equal((await privateDraft(ids.a)).draft.username,'renamed');
  assert.deepEqual(await value("select to_jsonb(a)-'username' from dwya_identity.accounts a where owner_id=$1",[ids.a]),originalAccount);
 });
 await t.test('first publication renames canonical account without releasing never-public original',async()=>{
  rev=await save(ids.c,'firstpublic');
  assert.equal(await login('unpublished'),'third@example.invalid');
  assert.ok(await publish(ids.c));
  assert.equal(await login('firstpublic'),'third@example.invalid');
  assert.equal(await login('unpublished'),null);
  await as(); assert.deepEqual(await claims(ids.c),['firstpublic','unpublished']);
 });
 await t.test('anonymous and authenticated native API cannot bypass',async()=>{
  for(const role of ['anon','authenticated']){
   await as(role,ids.a);
   await denied('select public.dwya_login_email($1)',['renamed']);
   await denied('select public.dwya_publish_profile($1,$2)',[ids.a,rev]);
   await denied('update dwya_identity.accounts set username=$1 where owner_id=$2',['bad',ids.a]);
  }
  await as();
 });
});
