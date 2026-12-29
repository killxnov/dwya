import {PGlite} from '@electric-sql/pglite';
import assert from 'node:assert/strict';import {spawnSync} from 'node:child_process';import {readFileSync,readdirSync,realpathSync} from 'node:fs';import {createHash} from 'node:crypto';
// Explicitly scoped to the DWYA security upgrade, never a live database.
import { fileURLToPath } from 'node:url';
const root=realpathSync(fileURLToPath(new URL('../',import.meta.url)));
if(process.argv.length!==3||process.argv[2]!=='--run-synthetic-rehearsal'||realpathSync(process.cwd())!==root)throw Error('Run from the DWYA checkout root with --run-synthetic-rehearsal.');
const oldHead='579c0064e9ed270c12ec3b551a0e9527fb8a0d73';
const priorTree=spawnSync('git',['ls-tree','-r','--name-only',oldHead,'supabase/migrations'],{cwd:root,encoding:'utf8'});
assert.equal(priorTree.status,0,'Immutable baseline revision is unavailable');
const oldList=priorTree.stdout.trim().split(/\r?\n/);
assert.equal(oldList.length,6,'Unexpected baseline migration set');
// The provider recorded the first migration under a different timestamp. Only this
// proven byte-identical alias is accepted; never rerun it as a candidate migration.
const recordedAlias={'supabase/migrations/20261218023931_profile_pages.sql':'supabase/migrations/20261218024136_profile_pages.sql'};
const historicalCandidatePaths=oldList.map(path=>recordedAlias[path]??path);
const diskList=readdirSync('supabase/migrations').filter(x=>x.endsWith('.sql')).map(x=>'supabase/migrations/'+x);
assert.ok(!diskList.includes('supabase/migrations/20261218023931_profile_pages.sql'),'Duplicate historical migration; fail closed');
const oldFiles=oldList.map((path,i)=>{
 const r=spawnSync('git',['show',oldHead+':'+path],{encoding:'utf8'});assert.equal(r.status,0);
 const candidate=readFileSync(historicalCandidatePaths[i],'utf8');
 assert.equal(candidate.replace(/\r\n/g,'\n'),r.stdout.replace(/\r\n/g,'\n'),'Existing migration modified; fail closed');
 if(Object.hasOwn(recordedAlias,path))assert.equal(createHash('sha256').update(candidate).digest('hex'),'1819c6d8fb559d5d5206206c509d1f57edc2801b146e24299ac5837807ff034f','Provider history alias content mismatch');
 return r.stdout;
});
const newFiles=diskList.filter(path=>!historicalCandidatePaths.includes(path)).sort().map(path=>({name:path.split('/').at(-1),sql:readFileSync(path,'utf8')}));
assert.ok(newFiles.length);
const digest=b=>createHash('sha256').update(b).digest('hex');
console.log('Rollback rehearsal immutable base '+oldHead.slice(0,7)+', old migrations '+oldFiles.length+', candidate migrations '+newFiles.length);
for(const m of newFiles)console.log('Candidate migration '+m.name+' sha256 '+digest(m.sql));
const owner='11111111-1111-4111-8111-111111111111', other='22222222-2222-4222-8222-222222222222', proof='a'.repeat(64), proofB='b'.repeat(64);
const draft=(username,name='Before upgrade')=>({name,username,bio:'',role:'',location:'',available:false,availability:'',avatar:'',links:[],appearance:{defaultTheme:'dark',background:'#000000',lightBackground:'#ffffff',accent:'#ffffff',banner:'',bannerDesktop:48,bannerMobile:48,gradient:85,liquidGlass:true,glass:36,blur:18,effect:'none',intensity:18,speed:20,size:32,opacity:12},seo:{title:'Rollback fixture',description:'',image:''}});
const bootstrap=`
 create role anon; create role authenticated; create role service_role bypassrls; create role supabase_auth_admin;
 create schema auth; create schema storage;
 grant usage on schema public, auth, storage to anon,authenticated,service_role;
 alter default privileges in schema public grant all on tables to anon,authenticated,service_role;
 alter default privileges in schema public grant execute on functions to anon,authenticated,service_role;
 create table auth.users(id uuid primary key,email text,email_confirmed_at timestamptz,raw_user_meta_data jsonb,is_anonymous boolean default false,deleted_at timestamptz,banned_until timestamptz);
 create table auth.mfa_factors(id uuid primary key,user_id uuid not null references auth.users(id) on delete cascade,factor_type text not null,status text not null);
 create table auth.sessions(id uuid primary key,user_id uuid not null references auth.users(id) on delete cascade,created_at timestamptz not null default clock_timestamp(),factor_id uuid,aal text,not_after timestamptz);
 create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub',true),'')::uuid $$;
 create table storage.buckets(id text primary key,name text,public bool,file_size_limit bigint,allowed_mime_types text[]);
 create table storage.objects(id bigint generated always as identity primary key,bucket_id text,name text,metadata jsonb,unique(bucket_id,name));
 alter table storage.objects enable row level security;
 grant select,insert,update,delete on storage.objects to anon,authenticated,service_role;
 create function storage.foldername(name text) returns text[] language sql stable as $$ select (string_to_array(name,'/'))[1:cardinality(string_to_array(name,'/'))-1] $$;
`;
const val=async(db,sql,args=[])=>Object.values((await db.query(sql,args)).rows[0])[0];
async function assumeRole(db, role='postgres', uid='') {
 const commands={anon:'set role anon',authenticated:'set role authenticated',service_role:'set role service_role'};
 if(role!=='postgres'&&!Object.hasOwn(commands,role))throw Error('Unexpected fixture role');
 await db.exec('reset role');
 if(role!=='postgres')await db.exec(commands[role]);
 await db.query("select set_config('request.jwt.claim.sub',$1,false)",[uid]);
}
const checks=[];function pass(name){checks.push(name);console.log('PASS '+name)}
let active,rollback,forward;
try{
 active=new PGlite();await active.exec(bootstrap);for(const sql of oldFiles)await active.exec(sql);
 for(const [id,username,token] of [[owner,'alice',proof],[other,'bob',proofB]]){await assumeRole(active);await active.query("insert into auth.users(id,email,email_confirmed_at,raw_user_meta_data) values($1,$2,now(),jsonb_build_object('dwya_signup_proof',$3::text))",[id,username+'@example.invalid',token]);await assumeRole(active,'service_role');assert.equal(await val(active,'select public.dwya_initialize_account($1,$2,$3,$4,$5::jsonb)',[id,username,username+'@example.invalid',token,JSON.stringify(draft(username))]),true)}
 await assumeRole(active,'authenticated',owner);await val(active,'select public.publish_profile()');assert.equal(await val(active,'select count(*)::int from public.profile_drafts'),1);await assumeRole(active,'anon');assert.equal((await val(active,"select published from public.profiles where username='alice'")).name,'Before upgrade');pass('old source app table/RPC contract and owner isolation verified before migration');
 await assumeRole(active);const oldBackup=await active.dumpDataDir('gzip');const oldHash=digest(Buffer.from(await oldBackup.arrayBuffer()));pass('pre-migration physical PGlite fixture snapshot and SHA256 created');
 for(const m of newFiles)await active.exec(m.sql);
 await assumeRole(active,'anon');await assert.rejects(active.query("select published from public.profiles where username='alice'"),{code:'42501'});await assumeRole(active,'authenticated',owner);await assert.rejects(active.query('select * from public.profile_drafts'),{code:'42501'});await assert.rejects(active.query('select public.publish_profile()'),{code:'42501'});pass('legacy app direct reads/publish fail closed against hardened schema; binary-only old-app rollback incompatible');
 await assumeRole(active,'service_role');assert.equal((await val(active,"select public.dwya_get_public_profile('alice')")).published.name,'Before upgrade');
 if(newFiles.some(m=>m.name.endsWith('age_policy_v1.sql'))){
  assert.equal(await val(active,'select public.dwya_age_admission_enabled()'),false);
  assert.equal((await val(active,'select public.dwya_get_age_status($1)',[owner])).ageBand,'unknown');
  const oldRevision=(await val(active,'select public.dwya_get_draft($1)',[owner])).draft_revision;
  assert.equal(await val(active,'select public.dwya_publish_profile($1,$2)',[owner,oldRevision]),null);
  await assumeRole(active);await active.exec('update dwya_identity.age_policy set release_enabled=true where singleton');
  if(newFiles.some(m=>m.name.endsWith('age_review_decisions_v1.sql')))
   await active.exec("update dwya_identity.age_policy set adult_self_declaration_accepted=true,adult_policy_basis='low_risk_self_declaration_accepted',adult_criteria_reviewed_at=clock_timestamp() where singleton");
  await assumeRole(active,'service_role');assert.equal(await val(active,"select public.dwya_classify_age($1,'adult','dwya-16plus-v1')",[owner]),true);
  assert.equal((await val(active,'select public.dwya_get_age_status($1)',[owner])).publicationAllowed,false);
  // Explicit synthetic fixture review only. The production gate remains closed.
  await assumeRole(active);await active.query('update dwya_identity.accounts set age_review_needed=false where owner_id=$1',[owner]);await assumeRole(active,'service_role');
  assert.equal((await val(active,'select public.dwya_get_age_status($1)',[owner])).publicationAllowed,true);
  pass('age migration preserves legacy snapshot, blocks new publish until explicit synthetic release/review');
 }
 const rev=await val(active,'select public.dwya_save_draft($1,$2::jsonb)',[owner,JSON.stringify(draft('alice','After upgrade'))]);assert.match(rev,/^[0-9a-f-]{36}$/);assert.ok(await val(active,'select public.dwya_publish_profile($1,$2)',[owner,rev]));assert.equal((await val(active,"select public.dwya_get_public_profile('alice')")).published.name,'After upgrade');pass('new service-only app schema retained original profile and published post-upgrade fixture');
 await assumeRole(active);const newBackup=await active.dumpDataDir('gzip');const newHash=digest(Buffer.from(await newBackup.arrayBuffer()));assert.notEqual(newHash,oldHash);
 rollback=new PGlite({loadDataDir:oldBackup});await rollback.waitReady;await assumeRole(rollback,'authenticated',owner);assert.equal(await val(rollback,'select count(*)::int from public.profile_drafts'),1);await assumeRole(rollback,'anon');assert.equal((await val(rollback,"select published from public.profiles where username='alice'")).name,'Before upgrade');assert.equal(digest(Buffer.from(await oldBackup.arrayBuffer())),oldHash);pass('restore pre-migration snapshot to separate PGlite; original app contract works, post-upgrade write excluded (RPO loss proven)');
 await assumeRole(rollback);for(const m of newFiles)await rollback.exec(m.sql);await assumeRole(rollback,'service_role');assert.equal((await val(rollback,"select public.dwya_get_public_profile('alice')")).published.name,'Before upgrade');await assumeRole(rollback,'anon');await assert.rejects(rollback.query('select * from public.profiles'),{code:'42501'});pass('restored copy can migrate forward, preserves baseline profile and hardened restrictions');
 forward=new PGlite({loadDataDir:newBackup});await forward.waitReady;await assumeRole(forward,'service_role');assert.equal((await val(forward,"select public.dwya_get_public_profile('alice')")).published.name,'After upgrade');await assumeRole(forward,'anon');await assert.rejects(forward.query('select * from public.profiles'),{code:'42501'});assert.equal(digest(Buffer.from(await newBackup.arrayBuffer())),newHash);pass('same-version hardened snapshot restore retains post-upgrade write and restricted grants');
 await assumeRole(active,'service_role');assert.equal((await val(active,"select public.dwya_get_public_profile('alice')")).published.name,'After upgrade');pass('rollback/forward rehearsals isolated from active synthetic DB');
 console.log(JSON.stringify({checkCount:checks.length,source:'PGlite synthetic fixture',oldHead:oldHead.slice(0,7),oldBackupBytes:oldBackup.size,newBackupBytes:newBackup.size,oldBackupVerified:true,newBackupVerified:true,realSupabaseRestore:false,oldAppWithNewSchemaCompatible:false}));
}finally{for(const db of [forward,rollback,active])if(db&&!db.closed)await db.close()}
