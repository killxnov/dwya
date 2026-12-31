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
test('DWYA generic moderation and publication reference: pre-age isolated synthetic validation',async(t)=>{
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



 const target=legacySafety, username='legacyreview';
 const link='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
 const hidden='cccccccc-cccc-4ccc-8ccc-cccccccccccc';
 const duplicate='dddddddd-dddd-4ddd-8ddd-dddddddddddd';
 const noIcon='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';
 const item=(id,visible,icon='/images/avatar.webp')=>({id,title:'Synthetic',subtitle:'',url:'https://example.invalid',icon:'link',customIcon:icon,visible,featured:false});
 const media=target+'/66666666-6666-4666-8666-666666666666.webp';
 await as();await query("insert into storage.objects(bucket_id,name,metadata) values('profile-images',$1,$2::jsonb)",[media,JSON.stringify({size:512})]);
 const snapshot={...draft(username),bio:'Synthetic public biography',available:false,availability:'NOT_SHOWN',avatar:'/media/'+media,
  links:[item(link,true),item(hidden,false),item(duplicate,true),item(duplicate.toUpperCase(),true),item(noIcon,true,'')]};
 await query("update public.profiles set published=$1::jsonb where owner_id=$2",[JSON.stringify(snapshot),target]);
 const publicRow=()=>value('select public.dwya_get_public_profile($1)',[username]);
 const native='07070707-0707-4707-8707-070707070707',factor='03030303-0303-4303-8303-030303030303';
 await query("insert into auth.mfa_factors(id,user_id,factor_type,status) values($1,$2,'totp','verified')",[factor,ids.a]);
 await query("insert into auth.sessions(id,user_id,created_at,factor_id,aal) values($1,$2,clock_timestamp()+interval '1 second',$3,'aal2')",[native,ids.a,factor]);
 const actor=[ids.a,native,factor];
 const intake='select public.dwya_report_profile_referenced($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)';
 const version=await value('select publication_revision::text from public.profiles where owner_id=$1',[target]);
 const createArgs=({observed=version,ref='whole_profile',field=null,linkId=null,projectionMatch=true,kind='signal',role=null,name=username}={})=>[name,kind,'child_safety','Synthetic report',kind==='formal'?'Synthetic reporter':null,kind==='formal'?'reporter@example.invalid':null,observed,ref,field,linkId,projectionMatch,role];
 async function addAndCheck(args,status){
  await as('service_role');assert.equal(await value(intake,args),true);
  await as();const rows=await query("select id,reference_status,reference_kind,reference_field,reference_link_id,observed_publication_revision,reporter_role_declared from dwya_identity.moderation_reports order by created_at desc,id desc limit 1");
  assert.equal(rows[0].reference_status,status);
  assert.equal(rows[0].observed_publication_revision,args[6]);
  assert.equal(rows[0].reference_kind,args[7]);
  assert.equal(rows[0].reference_field,args[8]);
  assert.equal(rows[0].reference_link_id,args[9]);
  assert.equal(rows[0].reporter_role_declared,args[11]);
  return rows[0].id;
 }
 await t.test('pre-age schema: no age policy/columns/RPC; public publication check is service-only',async()=>{
  await as();
  assert.equal(await value("select to_regclass('dwya_identity.age_policy')"),null);
  assert.equal(await value("select count(*)::int from information_schema.columns where table_schema='dwya_identity' and table_name='accounts' and column_name in ('age_band','age_public_hold','age_assurance_hold','safety_review_required')"),0);
  await as('service_role');assert.equal(await value('select public.dwya_publication_allowed($1)',[target]),true);
  assert.equal(await value('select public.dwya_publication_allowed($1)',[ids.c]),false);
  assert.equal(await value('select public.dwya_publication_allowed($1)',[null]),false);
 });
 await t.test('public UUID opaque, version rotates only actual publication; no additional private fields',async()=>{
  assert.match(version,/^[0-9a-f-]{36}$/);
  await as('service_role');const pub=await publicRow();
  assert.equal(pub.report_revision,version);assert.equal(pub.owner_id,undefined);assert.ok(!JSON.stringify(pub).includes(hidden));assert.ok(!JSON.stringify(pub).includes('reporter@example.invalid'));
  await as();await query("update public.profile_drafts set draft=jsonb_set(draft,'{bio}',to_jsonb('private draft changed'::text)) where owner_id=$1",[target]);
  assert.equal(await value('select publication_revision::text from public.profiles where owner_id=$1',[target]),version);
  await query("update public.profiles set updated_at=clock_timestamp(),publication_revision=gen_random_uuid() where owner_id=$1",[target]);
  assert.equal(await value('select publication_revision::text from public.profiles where owner_id=$1',[target]),version);
  await query("update public.profiles set published=published where owner_id=$1",[target]);
  assert.equal(await value('select publication_revision::text from public.profiles where owner_id=$1',[target]),version);
 });
 let formalReport;
 await t.test('exact version and public selectors; ambiguous/hidden/empty/stale are not evidence',async()=>{
  await addAndCheck(createArgs(),'matched');
  await addAndCheck(createArgs({ref:'profile_text',field:'bio'}),'matched');
  await addAndCheck(createArgs({ref:'profile_text',field:'availability'}),'unavailable');
  await addAndCheck(createArgs({ref:'profile_text',field:'location'}),'unavailable');
  await addAndCheck(createArgs({ref:'profile_media',field:'avatar'}),'matched');
  await addAndCheck(createArgs({ref:'profile_media',field:'seo_image'}),'unavailable');
  await addAndCheck(createArgs({ref:'link',linkId:link}),'matched');
  await addAndCheck(createArgs({ref:'link_icon',linkId:link}),'matched');
  await addAndCheck(createArgs({ref:'link',linkId:hidden}),'unavailable');
  await addAndCheck(createArgs({ref:'link',linkId:duplicate}),'ambiguous');
  await addAndCheck(createArgs({ref:'link_icon',linkId:noIcon}),'unavailable');
  await addAndCheck(createArgs({ref:'link',linkId:link,projectionMatch:false}),'unavailable');
  await addAndCheck(createArgs({observed:null}),'version_unconfirmed');
  await addAndCheck(createArgs({observed:ids.c}),'version_unconfirmed');
  formalReport=await addAndCheck(createArgs({kind:'formal',role:'representative',ref:'link',linkId:link}),'matched');
 });
 await t.test('shape, role, ACL and neutral no-target behavior; old v1 report remains valid',async()=>{
  await as('service_role');
  for(const args of [createArgs({ref:'profile_text',field:'email'}),createArgs({ref:'whole_profile',field:'bio'}),
    createArgs({ref:'link'}),createArgs({ref:'bad'}),createArgs({role:'police'}),createArgs({kind:'formal',role:'verified'})])
   assert.equal(await value(intake,args),false);
  assert.equal(await value(intake,createArgs({name:'missing'})),false);
  assert.equal(await value("select public.dwya_report_profile($1,'signal','privacy',null,null,null)",[username]),true);
  await as();const row=(await query('select reference_kind,reference_status,observed_publication_revision from dwya_identity.moderation_reports order by created_at desc,id desc limit 1'))[0];
  assert.deepEqual(row,{reference_kind:'whole_profile',reference_status:'version_unconfirmed',observed_publication_revision:null});
  for(const role of ['anon','authenticated','supabase_auth_admin']){
   await as(role,target);await denied(intake,createArgs());
   await denied('select public.dwya_get_public_profile($1)',[username]);
   await denied('select public.dwya_publication_allowed($1)',[target]);
  }
  await as('service_role');await denied('select * from dwya_identity.moderation_reports');await denied('update public.profiles set publication_revision=gen_random_uuid()');
 });
 await t.test('admin list remains metadata only; audited AAL2 detail returns selector/status not content',async()=>{
  await as('service_role');
  const page=await value('select public.dwya_admin_reports($1,$2,$3,50,null)',actor);
  assert.ok(page.reports.some(r=>r.id===formalReport));
  assert.ok(!JSON.stringify(page).includes('reporter@example.invalid')&&!JSON.stringify(page).includes('observedVersion'));
  assert.equal(await value('select public.dwya_admin_report_detail($1,$2,$3,$4)',[target,native,factor,formalReport]),null);
  const detail=await value('select public.dwya_admin_report_detail($1,$2,$3,$4)',[...actor,formalReport]);
  // Exact projection verifies that no profile content or unapproved fields are returned.
  await as();
  const createdAt=await value('select to_jsonb(created_at) from dwya_identity.moderation_reports where id=$1',[formalReport]);
  assert.deepEqual(detail,{
   id:formalReport,username,kind:'formal',category:'child_safety',state:'open',
   createdAt,decisionAt:null,appealState:'none',description:'Synthetic report',
   reporterName:'Synthetic reporter',reporterEmail:'reporter@example.invalid',reason:null,
   appealReason:null,appealDecisionReason:null,
   reference:{kind:'link',field:null,linkId:link,observedVersion:version,status:'matched'},
   reporterRoleDeclared:'representative'
  });
  assert.equal(await value("select count(*)::int from dwya_identity.moderation_audit where report_id=$1 and event='detail'",[formalReport]),1);
 });
 await t.test('child-safety triage before newer generic report, cursor across whole queue',async()=>{
  await as('service_role');
  const seen=[];let cursor=null,cycles=0;
  do{
   const page=await value('select public.dwya_admin_reports($1,$2,$3,3,$4)',[...actor,cursor]);
   assert.ok(++cycles<30);seen.push(...page.reports);
   cursor=page.nextCursor;
  }while(cursor!==null);
  assert.equal(new Set(seen.map(r=>r.id)).size,seen.length);
  assert.equal(seen.at(-1).category,'privacy');
  assert.ok(seen.slice(0,-1).every(r=>r.category==='child_safety'));
 });
 await t.test('stale BFF observation cannot match after publish; restricted target never matches',async()=>{
  await as();await query("update public.profiles set published=jsonb_set(published,'{bio}',to_jsonb('new public version'::text)) where owner_id=$1",[target]);
  const nextVersion=await value('select publication_revision::text from public.profiles where owner_id=$1',[target]);
  assert.notEqual(nextVersion,version);
  await addAndCheck(createArgs({observed:version,projectionMatch:true}),'version_unconfirmed');
  await addAndCheck(createArgs({observed:nextVersion,projectionMatch:true}),'matched');
  await as('service_role');
  assert.equal(await value('select public.dwya_publication_allowed($1)',[target]),true);
  // Actual moderator decision, not automatic action from reporter category.
  assert.equal(await value('select public.dwya_admin_resolve_report($1,$2,$3,$4,$5,$6)',[...actor,formalReport,'restrict','Synthetic moderator decision']),true);
  assert.equal(await publicRow(),null);
  await addAndCheck(createArgs({observed:nextVersion,projectionMatch:true}),'unavailable');
  await as('service_role');
  assert.equal(await value('select public.dwya_publication_allowed($1)',[target]),false);
  assert.equal(await value('select public.dwya_media_is_public($1,$2)',[target,media]),false);
  assert.equal(await value('select public.dwya_resolve_public_media($1,$2,256)',[target,media]),null);
  const privateDraft=await value('select public.dwya_get_draft($1)',[target]);assert.ok(privateDraft);
  const draftRevision=await value('select public.dwya_save_draft($1,$2::jsonb)',[target,JSON.stringify({...draft(username),bio:'Owner private edit while suspended'})]);
  assert.match(draftRevision,/^[0-9a-f-]{36}$/);
  assert.equal(await value('select public.dwya_media_to_publish($1,$2)',[target,draftRevision]),null);
  assert.equal(await value('select public.dwya_promote_media($1,$2,$3)',[target,media,draftRevision]),false);
  assert.equal(await value('select public.dwya_publish_profile($1,$2)',[target,draftRevision]),null);
  const notices=await value('select public.dwya_owner_moderation($1)',[target]);assert.ok(notices.notices.some(r=>r.id===formalReport));
  assert.ok(!JSON.stringify(notices).includes('reporter@example.invalid'));
  // Two independent restrictions: restoring one cannot restore visibility.
  const secondReport=await addAndCheck(createArgs({observed:nextVersion,projectionMatch:true}),'unavailable');
  await as('service_role');
  assert.equal(await value('select public.dwya_admin_resolve_report($1,$2,$3,$4,$5,$6)',[...actor,secondReport,'restrict','Second synthetic decision']),true);
  assert.equal(await value('select public.dwya_submit_appeal($1,$2,$3)',[ids.a,formalReport,'Foreign appeal']),false);
  assert.equal(await value('select public.dwya_submit_appeal($1,$2,$3)',[target,formalReport,'Synthetic appeal']),true);
  assert.equal(await value('select public.dwya_admin_resolve_appeal($1,$2,$3,$4,$5,$6)',[...actor,formalReport,'restore','Synthetic appeal accepted']),true);
  assert.equal(await value('select public.dwya_publication_allowed($1)',[target]),false);
  assert.equal(await publicRow(),null);
  // Even after hypothetical audit pruning, live restriction record cannot be
  // deleted while the target account survives. Synthetic transaction only.
  await as();await db.exec('begin');
  try {
   await query('delete from dwya_identity.moderation_audit where report_id=$1',[secondReport]);
   await assert.rejects(db.query('delete from dwya_identity.moderation_reports where id=$1',[secondReport]),{code:'23514'});
  } finally {await db.exec('rollback');}
  await as('service_role');
  assert.equal(await value('select public.dwya_admin_resolve_report($1,$2,$3,$4,$5,$6)',[...actor,secondReport,'restore','Independent restriction resolved']),true);
  assert.equal(await value('select public.dwya_publication_allowed($1)',[target]),true);
  assert.ok(await publicRow());assert.equal(await value('select public.dwya_media_is_public($1,$2)',[target,media]),true);
  assert.ok(await value('select public.dwya_publish_profile($1,$2)',[target,draftRevision]));
  assert.ok(await publicRow());

  // Verify the required lock and reprojection path remains in server SQL. The
  // actual multi-connection PostgreSQL waiting/serialization test is separate.
  await as();const fn=await value("select pg_get_functiondef('dwya_identity.report_profile_referenced(text,text,text,text,text,text,uuid,text,text,uuid,boolean,text)'::regprocedure)");
  assert.match(fn,/lock_ready\(owner\)/);
  assert.match(fn,/for share/i);
  assert.match(fn,/get_public_profile\(p_username\)/);
 });
 await t.test('account deletion remains available while moderation restriction active',async()=>{
  const v=(await (async()=>{await as('service_role');return publicRow();})()).report_revision;
  const report=await addAndCheck(createArgs({observed:v,projectionMatch:true}),'matched');
  await as('service_role');
  assert.equal(await value('select public.dwya_admin_resolve_report($1,$2,$3,$4,$5,$6)',[...actor,report,'restrict','Synthetic restriction before deletion']),true);
  assert.equal(await value('select public.dwya_publication_allowed($1)',[target]),false);
  assert.equal(await value('select public.dwya_mark_deletion($1)',[target]),true);
  assert.equal(await publicRow(),null);
  await as();await query('delete from auth.users where id=$1',[target]);
  assert.equal(await value('select target_owner from dwya_identity.moderation_reports where id=$1',[report]),null);
 });
});
