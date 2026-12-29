// Opt-in smoke test for a disposable DWYA Supabase stack. Never read .env or send external mail.
import assert from 'node:assert/strict';
import { randomBytes, randomUUID, createHmac } from 'node:crypto';
import { once } from 'node:events';
const guard=process.env.DWYA_DISPOSABLE_STACK==='true';
const testUrl=(name,port)=>{
 const u=new URL(process.env[name]||'');
 if(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||Number(u.port)!==port||u.pathname!=='/'||u.username||u.password||u.search||u.hash)
  throw new Error('Only the dedicated loopback test stack is permitted: '+name);
 return u.origin;
};
assert.equal(guard,true,'Explicit DWYA_DISPOSABLE_STACK=true required');
const dbOrigin=testUrl('DWYA_TEST_SUPABASE_URL',55561);
const mailOrigin=testUrl('DWYA_TEST_MAIL_URL',55564);
const appOrigin='http://127.0.0.1:55569';
const pk=process.env.DWYA_TEST_PUBLISHABLE_KEY, sk=process.env.DWYA_TEST_SECRET_KEY;
assert.ok(pk&&sk&&pk!==sk,'Synthetic disposable stack keys required');
for(const key of ['VERCEL','VERCEL_ENV','SUPABASE_URL','SUPABASE_SECRET_KEY','SUPABASE_PUBLISHABLE_KEY','SESSION_COOKIE_KEY','SITE_ADMIN_IDS','SITE_ADMIN_TOTP_FACTORS','SITE_ADMIN_MFA_BOOTSTRAP','APP_ORIGIN','ENABLE_PUBLIC_SIGNUP','ENABLE_AGE_ADMISSION','ENABLE_PWNED_PASSWORDS_CHECK','RESEND_API_KEY','DATABASE_URL']) delete process.env[key];
Object.assign(process.env,{NODE_ENV:'test',APP_ORIGIN:appOrigin,SUPABASE_URL:dbOrigin,SUPABASE_PUBLISHABLE_KEY:pk,SUPABASE_SECRET_KEY:sk,SESSION_COOKIE_KEY:randomBytes(32).toString('base64url'),ENABLE_PUBLIC_SIGNUP:'true',ENABLE_AGE_ADMISSION:'true',SITE_ADMIN_IDS:''});
const realFetch=globalThis.fetch;
globalThis.fetch=(input,init)=>{
 const target=new URL(typeof input==='string'||input instanceof URL?input:input.url);
 assert.ok([dbOrigin,mailOrigin,appOrigin].includes(target.origin),'Network blocked outside disposable test origins');
 return realFetch(input,{...init,redirect:'error'});
};
const {createClient}=await import('@supabase/supabase-js');
const client=()=>createClient(dbOrigin,pk,{auth:{autoRefreshToken:false,persistSession:false,detectSessionInUrl:false}});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let server;
const jars=new Map();
const checks=[];
function pass(name){checks.push(name);console.log('PASS '+name)}
async function openServer(version) {
 const {default:app,loadPublicProfile}=await import('../server/cloud.js?localSmoke='+version);
 const {createSitemapHandler}=await import('../server/sitemap.js');const sitemap=createSitemapHandler(loadPublicProfile,{username:process.env.DEFAULT_PROFILE_USERNAME||'fixture'});
 const {createServer}=await import('node:http');
 const {default:adapter}=await import('../api/index.js');
 server=createServer((req,res)=>req.url.startsWith('/adapter?')?adapter(req,res):req.url==='/sitemap.xml'?sitemap(req,res):app(req,res)).listen(55569,'127.0.0.1');await once(server,'listening');
}
async function closeServer(){
 if(server?.listening){const done=once(server,'close');server.close();server.closeAllConnections?.();await done}
}
function jar(name){if(!jars.has(name))jars.set(name,new Map());return jars.get(name)}
function cookieText(j){return [...j].map(([k,v])=>k+'='+v).join('; ')}
async function req(name,path,{method='GET',body,csrf,headers={}}={}) {
 const j=jar(name);const h={Origin:appOrigin,Connection:'close',...headers};
 if(j.size&&!h.Cookie)h.Cookie=cookieText(j);
 if(csrf)h['x-csrf-token']=csrf;
 let payload;if(body!==undefined){if(body instanceof FormData)payload=body;else{h['Content-Type']='application/json';payload=JSON.stringify(body)}}
 const res=await fetch(appOrigin+path,{method,headers:h,body:payload});
 for(const set of res.headers.getSetCookie()){const m=/^([^=]+)=([^;]*)/.exec(set);if(!m)continue;if(!m[2]||/Max-Age=0/i.test(set))j.delete(m[1]);else j.set(m[1],m[2])}
 const data=await res.json().catch(()=>null);
 return {status:res.status,data,headers:res.headers};
}
async function ok(name,path,options,status=200) {
 const r=await req(name,path,options);assert.equal(r.status,status,path+' expected '+status+' got '+r.status);
 return r.data;
}
async function otp(email,after=new Set()) {
 for(let attempt=0;attempt<40;attempt++){
  const list=await fetch(mailOrigin+'/api/v1/messages');assert.equal(list.status,200,'Mailpit list');
  const {messages=[]}=await list.json();
  for(const m of messages){const id=m.ID||m.id;if(!id||after.has(id))continue;const to=m.To??m.to??[];if(!JSON.stringify(to).toLowerCase().includes(email.toLowerCase()))continue;
   const item=await fetch(mailOrigin+'/api/v1/message/'+encodeURIComponent(id));assert.equal(item.status,200);
   const msg=await item.json();const text=(msg.Text||msg.text||'')+' '+(msg.HTML||msg.Html||'').replace(/<[^>]+>/g,' ');
   const match=text.match(/(?:^|\D)(\d{6,8})(?=\D|$)/);if(match)return {code:match[1],id};
  }
  await sleep(200);
 }
 throw new Error('Mailpit did not contain a synthetic OTP for the test account');
}
const fixture=()=>{
 const rand=randomBytes(4).toString('hex');
 return {username:'qa'+rand,email:'qa'+rand+'@example.test',password:'Synthetic-'+randomBytes(15).toString('hex'),ageBand:'adult'};
};
async function register(name,account){
 await ok(name,'/api/auth/register',{method:'POST',body:account},202);
 const message=await otp(account.email);
 await ok(name,'/api/auth/verify',{method:'POST',body:{email:account.email,code:message.code}});
 await ok(name,'/api/login',{method:'POST',body:{identifier:account.username,password:account.password}});
 return message;
}
async function getCsrf(name){const m=await ok(name,'/api/me');assert.match(m.csrf,/^[0-9a-f]{64}$/);return m.csrf}
function totp(secret){
 let bits=0,value=0;const bytes=[];for(const c of secret.replace(/=+$/,'').toUpperCase()){
  const idx='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c);if(idx<0)throw Error('Invalid synthetic TOTP secret');
  value=(value<<5)|idx;bits+=5;if(bits>=8){bytes.push(value>>>(bits-=8)&255)}
 }
 const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
 const h=createHmac('sha1',Buffer.from(bytes)).update(counter).digest();return String((h.readUInt32BE(h[h.length-1]&15)&0x7fffffff)%1e6).padStart(6,'0');
}
let ageGateOpened=false,teen17Owner=null;
const {execFileSync:fixtureExec}=await import('node:child_process');
function fixtureAgeSql(sql){
 assert.equal(process.env.DWYA_TEST_DOCKER_SESSION_CHECK,'true','Age policy tests require the exact disposable Docker stack');
 return fixtureExec('docker',['exec','supabase_db_dwya-security-local','psql','-U','postgres','-v','ON_ERROR_STOP=1','-tAc',sql],{encoding:'utf8',windowsHide:true}).trim();
}
try{
 await openServer('base');
 const rejectedFixture=fixture();
 assert.equal((await ok('agegate','/api/auth/options')).registration,false,'DB age gate defaults closed');
 const beforeAge=fixtureAgeSql('select count(*) from auth.users');
 for(const payload of [{...rejectedFixture,ageBand:'under16'},{username:rejectedFixture.username,email:rejectedFixture.email,password:rejectedFixture.password}]){
  const refusal=await req('agegate','/api/auth/register',{method:'POST',body:payload});assert.ok([400,403].includes(refusal.status));
 }
 assert.equal(fixtureAgeSql('select count(*) from auth.users'),beforeAge);
 assert.equal((await req('agegate','/api/auth/register',{method:'POST',body:rejectedFixture})).status,503);
 assert.equal(fixtureAgeSql('select count(*) from auth.users'),beforeAge);
 pass('age admission default closed; missing/under16 never creates Auth user');
 assert.equal(fixtureAgeSql("select release_enabled,adult_self_declaration_accepted from dwya_identity.age_policy where singleton"),'f|f');
 fixtureAgeSql("update dwya_identity.age_policy set release_enabled=true,adult_self_declaration_accepted=true,adult_criteria_reviewed_at=clock_timestamp(),adult_policy_basis='low_risk_self_declaration_accepted' where singleton");ageGateOpened=true;
 assert.equal((await ok('agegate','/api/auth/options')).registration,true);
 const a=fixture(),b={...fixture(),ageBand:'age16'},unauthorized=fixture();
 a.password='Qa'+randomBytes(30).toString('hex')+'éΩ';b.password='Qa'+randomBytes(31).toString('hex');
 assert.equal(a.password.length,64);assert.equal(b.password.length,64);
 const deniedSignup=await client().auth.signUp({email:unauthorized.email,password:unauthorized.password});
 assert.ok(deniedSignup.error,'Before User Created hook must reject native signup without intent');
 pass('native direct signup blocked by active hook');
 const aOtp=await register('a',a);const bOtp=await register('b',b);pass('signup, Mailpit OTP, verification and login for two synthetic accounts');
 const teenStatus=await ok('b','/api/auth/age');assert.equal(teenStatus.ageBand,'age16');assert.equal(teenStatus.publicationAllowed,false);assert.equal(teenStatus.reviewNeeded,true);
 const teenCsrf=await getCsrf('b');
 const teenDenied=await req('b','/api/profile-settings/publish',{method:'POST',csrf:teenCsrf,body:{revision:randomUUID()}});assert.equal(teenDenied.status,403);assert.equal(teenDenied.data.code,'AGE_PUBLICATION_RESTRICTED');
 const teenUpgrade=await req('b','/api/auth/age',{method:'POST',csrf:teenCsrf,body:{ageBand:'adult'}});assert.equal(teenUpgrade.status,409);
 assert.equal((await ok('b','/api/profile-settings')).profile.username,b.username);
 pass('synthetic teen stays private and cannot self-promote by a second declaration');
 const wrongA=await client().auth.signInWithPassword({email:a.email,password:a.password.slice(0,-1)+'β'});
 const wrongB=await client().auth.signInWithPassword({email:b.email,password:b.password.slice(0,-1)+(b.password.endsWith('0')?'1':'0')});
 assert.ok(wrongA.error&&wrongB.error,'Changing final codepoint of either 64-character password must fail');
 pass('provider accepts 64-character ASCII and mixed Unicode passwords and verifies final codepoint');
 if(process.env.DWYA_TEST_DOCKER_SESSION_CHECK==='true'){
  const {execFileSync}=await import('node:child_process');assert.match(a.email,/^qa[0-9a-f]{8}@example\.test$/);
  const proof=execFileSync('docker',['exec','supabase_db_dwya-security-local','psql','-U','postgres','-tAc',`select raw_user_meta_data->>'dwya_signup_proof' from auth.users where email='${a.email}'`],{encoding:'utf8',windowsHide:true}).trim();
  assert.match(proof,/^[0-9a-f]{64}$/);const other=fixture();
  const reuseProof=await client().auth.signUp({email:other.email,password:other.password,options:{data:{dwya_signup_proof:proof}}});
  assert.ok(reuseProof.error);pass('consumed signup intent proof cannot authorize native account');
 }
 const reuseSignup=await req('outside','/api/auth/verify',{method:'POST',body:{email:a.email,code:aOtp.code}});
 assert.equal(reuseSignup.status,400);pass('real registration OTP cannot be reused');
 const contenderA=fixture(),contenderB={...fixture(),username:contenderA.username};
 const concurrent=await Promise.all([req('concurrent-a','/api/auth/register',{method:'POST',body:contenderA}),req('concurrent-b','/api/auth/register',{method:'POST',body:contenderB})]);
 assert.deepEqual(concurrent.map(r=>r.status).sort(),[202,409]);pass('concurrent signup same username selects one winner');
 if(process.env.DWYA_TEST_DOCKER_SESSION_CHECK==='true'){
  const winner=concurrent[0].status===202?contenderA:contenderB;const confirmation=await otp(winner.email);
  assert.match(winner.email,/^qa[0-9a-f]{8}@example\.test$/);
  const {execFileSync}=await import('node:child_process');
  const aged=execFileSync('docker',['exec','supabase_db_dwya-security-local','psql','-U','postgres','-v','ON_ERROR_STOP=1','-tAc',`update auth.users set confirmation_sent_at=clock_timestamp()-interval '2 days' where email='${winner.email}' and email_confirmed_at is null`],{encoding:'utf8',windowsHide:true});
  assert.match(aged,/UPDATE 1/);
  const expiredOtp=await req('expired','/api/auth/verify',{method:'POST',body:{email:winner.email,code:confirmation.code}});
  assert.equal(expiredOtp.status,400);pass('real registration OTP expires after synthetic clock aging');
 }
 const csrfA=await getCsrf('a'),csrfB=await getCsrf('b');
 const da=await ok('a','/api/profile-settings'),db=await ok('b','/api/profile-settings');
 assert.equal(da.profile.username,a.username);assert.equal(db.profile.username,b.username);pass('private draft ownership through BFF');
 const patch={...da.profile,name:'QA synthetic profile'};
 const unrelated=await req('a','/api/profile-settings',{method:'PUT',body:patch,csrf:csrfB});assert.equal(unrelated.status,403);pass('request with mismatched CSRF denied');
 const saved=await ok('a','/api/profile-settings',{method:'PUT',body:patch,csrf:csrfA});assert.match(saved.revision,/^[0-9a-f-]{36}$/i);
 await ok('a','/api/profile-settings/publish',{method:'POST',csrf:csrfA,body:{revision:saved.revision}});
 const pub=await ok('anonymous','/api/profiles/'+a.username);assert.equal(pub.profile.name,patch.name);assert.equal((await ok('b','/api/profile-settings')).profile.username,b.username);pass('publish and independent second account');
 const sharp=(await import('sharp')).default;
 const jpeg=await sharp({create:{width:384,height:384,channels:3,background:'#89abcd'}}).withExif({IFD0:{Artist:'DWYA synthetic marker'}}).jpeg().toBuffer();
 assert.ok((await sharp(jpeg).metadata()).exif,'Synthetic fixture contains EXIF');
 const form=new FormData();form.append('image',new Blob([jpeg],{type:'image/jpeg'}),'synthetic.jpg');
 const upload=await ok('a','/api/profile-settings/upload?kind=avatar',{method:'POST',body:form,csrf:csrfA});
 assert.match(upload.url,/^\/api\/profile-settings\/media\//);
 assert.ok([401,404].includes((await req('anonymous',upload.url)).status));
 assert.equal((await req('b',upload.url)).status,404);
 assert.equal((await req('a',upload.url)).status,200);
 const stagedResponse=await fetch(appOrigin+upload.url,{headers:{Origin:appOrigin,Connection:'close',Cookie:cookieText(jar('a'))}});
 assert.equal(stagedResponse.status,200);assert.match(stagedResponse.headers.get('content-type'),/^image\/webp/);
 const stagedMeta=await sharp(Buffer.from(await stagedResponse.arrayBuffer())).metadata();
 assert.equal(stagedMeta.format,'webp');assert.equal(stagedMeta.exif,undefined);assert.equal(stagedMeta.xmp,undefined);
 pass('staged JPEG re-encoded as WebP with synthetic EXIF stripped');
 const staleSave=await ok('a','/api/profile-settings',{method:'PUT',body:{...patch,name:'stale fixture',avatar:upload.url},csrf:csrfA});
 const newSave=await ok('a','/api/profile-settings',{method:'PUT',body:{...patch,avatar:upload.url},csrf:csrfA});assert.notEqual(staleSave.revision,newSave.revision);
 const stalePublish=await req('a','/api/profile-settings/publish',{method:'POST',csrf:csrfA,body:{revision:staleSave.revision}});assert.equal(stalePublish.status,409);
 assert.equal((await ok('anonymous','/api/profiles/'+a.username)).profile.name,patch.name);pass('stale draft revision fails publication while old snapshot remains');
 await ok('a','/api/profile-settings/publish',{method:'POST',csrf:csrfA,body:{revision:newSave.revision}});
 const withImage=await ok('anonymous','/api/profiles/'+a.username);
 assert.match(withImage.profile.avatar,/^\/media\//);
 assert.equal((await req('anonymous','/api'+withImage.profile.avatar)).status,200);
 pass('private staged image denies anonymous/other user and public promotion works');
 const avatar=withImage.profile.avatar,variants=withImage.mediaVariants[avatar];
 assert.deepEqual(variants.map(v=>v.width),[192,256,384]);
 for(const variant of variants){
  const response=await fetch(appOrigin+'/api'+variant.url,{headers:{Origin:appOrigin,Connection:'close'}});
  assert.equal(response.status,200);assert.match(response.headers.get('cache-control'),/no-store/);
  assert.equal((await sharp(Buffer.from(await response.arrayBuffer())).metadata()).width,variant.width);
 }
 const adapterResponse=await fetch(appOrigin+'/adapter?route='+encodeURIComponent(avatar.slice(1))+'&w=192',{headers:{Origin:appOrigin,Connection:'close'}});
 assert.equal(adapterResponse.status,200);
 assert.equal((await sharp(Buffer.from(await adapterResponse.arrayBuffer())).metadata()).width,192);
 assert.equal((await req('anonymous','/api'+avatar+'?w=123')).status,404);
 assert.equal((await req('anonymous','/api'+avatar+'?w=192&w=256')).status,404);
 pass('actual Storage WebP responsive widths, adapter rewrite, cache safety and invalid query rejection');
 const unset=await ok('a','/api/profile-settings',{method:'PUT',body:patch,csrf:csrfA});
 await ok('a','/api/profile-settings/publish',{method:'POST',csrf:csrfA,body:{revision:unset.revision}});
 assert.equal((await req('anonymous','/api'+avatar+'?w=192')).status,404);
 pass('responsive derivative revoked immediately following unpublication');
 const ownExport=await req('a','/api/profile-settings/export',{method:'POST',body:{password:a.password},csrf:csrfA});
 assert.equal(ownExport.status,200);assert.equal(ownExport.data.account.email,a.email);assert.equal(ownExport.data.profile.username,a.username);
 assert.equal(ownExport.data.publishedProfile.username,a.username);assert.equal(ownExport.data.mediaIncluded,false);
 assert.ok(!JSON.stringify(ownExport.data).includes(b.email)&&!JSON.stringify(ownExport.data).includes(b.username));
 assert.match(ownExport.headers.get('cache-control'),/no-store/);assert.match(ownExport.headers.get('content-disposition'),/attachment/);
 pass('own-account export is private and omits second-account data');
 const native=client();const n=await native.auth.signInWithPassword({email:a.email,password:a.password});assert.ok(!n.error&&n.data.user,'native synthetic login');
 const weakUpdate=await native.auth.updateUser({password:'Tiny123!'});assert.ok(weakUpdate.error,'Provider native short password update must fail');
 pass('native short password update explicitly denied');
 const blocked=await native.from('profile_drafts').update({draft:patch}).eq('owner_id',n.data.user.id);assert.ok(blocked.error,'Native mutation must be denied');
 const blockedRpc=await native.rpc('publish_profile');assert.ok(blockedRpc.error,'Legacy native publication must be denied');pass('native direct mutation and legacy RPC denied');
 const normalAdmin=await req('a','/api/admin/overview');assert.equal(normalAdmin.status,403);pass('regular account is not admin');
 const oldCookie=cookieText(jar('b'));await ok('b','/api/logout',{method:'POST',csrf:csrfB});
 const replay=await req('replay','/api/me',{headers:{Cookie:oldCookie}});assert.ok([401,403].includes(replay.status));pass('logout prevents session replay');
 await ok('b','/api/login',{method:'POST',body:{identifier:b.username,password:b.password}});
 const preResetCookie=cookieText(jar('b'));
 const bNative=client();const bNativeLogin=await bNative.auth.signInWithPassword({email:b.email,password:b.password});
 assert.ok(!bNativeLogin.error&&bNativeLogin.data.session,'Native pre-reset test session');
 const oldRefresh=bNativeLogin.data.session.refresh_token;
 let sessionRowCount;
 if(process.env.DWYA_TEST_DOCKER_SESSION_CHECK==='true'){
  const {decodeJwt}=await import('jose');const {execFileSync}=await import('node:child_process');
  const nativeSid=decodeJwt(bNativeLogin.data.session.access_token).session_id;
  assert.match(nativeSid,/^[0-9a-f-]{36}$/i);
  sessionRowCount=()=>Number(execFileSync('docker',['exec','supabase_db_dwya-security-local','psql','-U','postgres','-tAc',`select count(*) from auth.sessions where id='${nativeSid}'::uuid`],{encoding:'utf8',windowsHide:true}).trim());
  assert.equal(sessionRowCount(),1,'Native session row present before reset');
 }
 const freshPassword='QaReset-'+randomBytes(15).toString('hex');
 await ok('b','/api/auth/recovery/request',{method:'POST',body:{email:b.email}},202);
 const recovery=await otp(b.email,new Set([bOtp.id]));
 await ok('b','/api/auth/recovery/reset',{method:'POST',body:{email:b.email,code:recovery.code,password:freshPassword}});
 const reuse=await req('outside','/api/auth/recovery/reset',{method:'POST',body:{email:b.email,code:recovery.code,password:freshPassword}});
 assert.equal(reuse.status,400);pass('real recovery OTP cannot be reused');
 const resetReplay=await req('reset-replay','/api/me',{headers:{Cookie:preResetCookie}});
 assert.ok([401,403].includes(resetReplay.status));
 const refreshed=await bNative.auth.refreshSession({refresh_token:oldRefresh});assert.ok(refreshed.error,'Native pre-reset refresh must be revoked');
 pass('password reset blocks BFF replay and native pre-reset refresh');
 if(sessionRowCount){const rows=sessionRowCount();assert.equal(rows,0);console.log('Native pre-reset auth.sessions row after global signout: '+rows);}
 await ok('b','/api/login',{method:'POST',body:{identifier:b.username,password:freshPassword}});
 pass('real provider Mailpit recovery OTP and password replacement');
 if(process.env.DWYA_TEST_DOCKER_SESSION_CHECK==='true'){
  const {execFileSync}=await import('node:child_process');const owner=bNativeLogin.data.user.id;assert.match(owner,/^[0-9a-f-]{36}$/i);
  const runSql=sql=>{try{return execFileSync('docker',['exec','supabase_db_dwya-security-local','psql','-U','postgres','-v','ON_ERROR_STOP=1','-tAc',sql],{encoding:'utf8',windowsHide:true,stdio:['ignore','pipe','pipe']});}catch{throw new Error('Disposable SQL fixture failed');}};
  const touched=runSql(`update dwya_identity.app_sessions set last_seen_at=clock_timestamp()-interval '6 minutes' where owner_id='${owner}'::uuid and revoked_at is null;`);
  assert.match(touched,/UPDATE 1/);await getCsrf('b');
  assert.equal(runSql(`select count(*) from dwya_identity.app_sessions where owner_id='${owner}'::uuid and revoked_at is null and last_seen_at<clock_timestamp()-interval '5 minutes'`).trim(),'1');
  pass('passive /api/me polling does not renew idle session');
  await ok('b','/api/profile-settings');
  assert.equal(runSql(`select count(*) from dwya_identity.app_sessions where owner_id='${owner}'::uuid and revoked_at is null and last_seen_at>clock_timestamp()-interval '1 minute'`).trim(),'1');
  runSql(`update dwya_identity.app_sessions set last_seen_at=clock_timestamp()-interval '31 minutes' where owner_id='${owner}'::uuid and revoked_at is null;`);
  assert.ok([401,403].includes((await req('b','/api/me')).status));pass('real BFF idle session touch and 31-minute expiry');
 }
 if(process.env.DWYA_TEST_DOCKER_SESSION_CHECK==='true'){
  const {execFileSync}=await import('node:child_process');
  const runSql=sql=>{try{return execFileSync('docker',['exec','supabase_db_dwya-security-local','psql','-U','postgres','-v','ON_ERROR_STOP=1','-tAc',sql],{encoding:'utf8',windowsHide:true,stdio:['ignore','pipe','pipe']});}catch{throw new Error('Disposable SQL fixture failed');}};
  const svc=createClient(dbOrigin,sk,{auth:{autoRefreshToken:false,persistSession:false,detectSessionInUrl:false}});
  const ensureRpc=async(name,args)=>{const result=await svc.rpc(name,args);assert.equal(result.error,null);return result.data;};
  const reserve=async f=>{const proof=randomBytes(32).toString('hex');assert.equal(await ensureRpc('dwya_create_signup_intent',{p_email:f.email,p_username:f.username,p_proof:proof,p_age_band:f.ageBand,p_policy_version:'dwya-16plus-v1'}),true);return proof;};
  const orphan={...fixture(),ageBand:'age17'},orphanProof=await reserve(orphan),orphanAuth=client();
  const signup=await orphanAuth.auth.signUp({email:orphan.email,password:orphan.password,options:{data:{dwya_signup_proof:orphanProof}}});
  assert.ok(!signup.error&&signup.data.user&&!signup.data.session);const orphanId=signup.data.user.id;assert.match(orphanId,/^[0-9a-f-]{36}$/i);
  const orphanOtp=await otp(orphan.email);const verified=await orphanAuth.auth.verifyOtp({email:orphan.email,token:orphanOtp.code,type:'email'});assert.equal(verified.error,null);
  await orphanAuth.auth.signOut({scope:'local'});
  const awaiting=fixture(),awaitingProof=await reserve(awaiting),awaitingAuth=client();
  const signupAwaiting=await awaitingAuth.auth.signUp({email:awaiting.email,password:awaiting.password,options:{data:{dwya_signup_proof:awaitingProof}}});
  assert.ok(!signupAwaiting.error&&signupAwaiting.data.user&&!signupAwaiting.data.session);const awaitingId=signupAwaiting.data.user.id;assert.match(awaitingId,/^[0-9a-f-]{36}$/i);
  const missing=fixture(),missingProof=await reserve(missing),missingId=randomUUID();
  // Simulate failure after the trusted hook accepted a synthetic attempt but before Auth inserts its row.
  const event=JSON.stringify({user:{id:missingId,email:missing.email,user_metadata:{dwya_signup_proof:missingProof}}});
  assert.match(runSql(`select dwya_identity.before_user_created($$${event}$$::jsonb)`),/\{\}/);
  assert.equal(await ensureRpc('dwya_release_missing_signup',{p_owner:missingId}),false);
  assert.match(runSql(`update dwya_identity.signup_intents set expires_at=clock_timestamp()-interval '1 minute' where attempted_owner in ('${orphanId}'::uuid,'${awaitingId}'::uuid,'${missingId}'::uuid)`),/UPDATE 3/);
  await ensureRpc('dwya_prune_security_state');
  const review=await ensureRpc('dwya_review_signup_candidates',{p_limit:100});
  const state=id=>review.find(r=>r.owner_id===id)?.state;
  assert.equal(state(orphanId),'confirmed-reconcile');assert.equal(state(awaitingId),'unconfirmed-hold');assert.equal(state(missingId),'missing-auth');
  assert.equal(await ensureRpc('dwya_username_available',{p_username:orphan.username}),false);
  assert.equal(await ensureRpc('dwya_release_missing_signup',{p_owner:orphanId}),false);assert.equal(await ensureRpc('dwya_release_missing_signup',{p_owner:awaitingId}),false);
  assert.equal(await ensureRpc('dwya_release_missing_signup',{p_owner:missingId}),true);assert.equal(await ensureRpc('dwya_username_available',{p_username:missing.username}),true);
  await ok('orphan','/api/login',{method:'POST',body:{identifier:orphan.username,password:orphan.password}});
  assert.equal((await ok('orphan','/api/profile-settings')).profile.username,orphan.username);
  const orphanAge=await ok('orphan','/api/auth/age');assert.equal(orphanAge.ageBand,'age17');assert.equal(orphanAge.publicationAllowed,false);teen17Owner=orphanId;pass('age17 reconciled from trusted intent stays private');
  assert.equal(await ensureRpc('dwya_release_missing_signup',{p_owner:orphanId}),false);
  assert.equal(runSql(`select count(*) from auth.users where id in ('${orphanId}'::uuid,'${awaitingId}'::uuid)`).trim(),'2');
  pass('failed provisioning reconciles confirmed signup after expiry; release only missing-Auth intent; unconfirmed/provisioned untouched');
 }
 const legacyOwner=bNativeLogin.data.user.id;assert.match(legacyOwner,/^[0-9a-f-]{36}$/i);
 fixtureAgeSql("update dwya_identity.age_policy set release_enabled=false,adult_self_declaration_accepted=false,adult_criteria_reviewed_at=NULL,adult_policy_basis=NULL where singleton");
 fixtureAgeSql("update dwya_identity.accounts set age_band='unknown',age_method=null,age_policy_version=null,age_declared_at=null,age_review_needed=true where owner_id='"+legacyOwner+"'::uuid");
 await ok('b','/api/login',{method:'POST',body:{identifier:b.username,password:freshPassword}});
 const legacyCsrf=await getCsrf('b');
 const flagged=await req('b','/api/auth/age',{method:'POST',csrf:legacyCsrf,body:{ageBand:'under16'}});
 assert.equal(flagged.status,403);assert.equal(flagged.data.code,'AGE_SAFETY_REVIEW_REQUIRED');
 const legacyStatus=await ok('b','/api/auth/age');assert.equal(legacyStatus.ageBand,'unknown');assert.equal(legacyStatus.safetyReviewRequired,true);assert.equal(legacyStatus.publicationAllowed,false);
 const blockedAdult=await req('b','/api/auth/age',{method:'POST',csrf:legacyCsrf,body:{ageBand:'adult'}});assert.equal(blockedAdult.status,409);
 await ok('b','/api/profile-settings');await ok('b','/api/profile-settings/export',{method:'POST',csrf:legacyCsrf,body:{password:freshPassword}});
 fixtureAgeSql("update dwya_identity.age_policy set release_enabled=true,adult_self_declaration_accepted=true,adult_criteria_reviewed_at=clock_timestamp(),adult_policy_basis='low_risk_self_declaration_accepted' where singleton");
 pass('legacy safety review records no age and preserves private access/export while declaration gate closed');
 process.env.DEFAULT_PROFILE_USERNAME=a.username;
 const adminOwner=n.data.user.id,mfaBase='/api/admin/mfa';
 await closeServer();process.env.SITE_ADMIN_IDS=adminOwner;await openServer('admin-locked');
 const denied=await req('a','/api/admin/overview');assert.equal(denied.status,403);pass('AAL1 admin protected');
 const profileCsrf=await getCsrf('a');
 for(const [path,method,body] of [
  ['/api/profile-settings','GET'],['/api/profile-settings','PUT',{}],
  ['/api/profile-settings/publish','POST',{revision:randomUUID()}],
  ['/api/profile-settings/upload?kind=avatar','POST',{}],
  ['/api/profile-settings/export','POST',{password:a.password}],
  ['/api/profile-settings/media/'+adminOwner+'/'+randomUUID()+'.webp','GET']
 ]){
  const response=await req('a',path,{method,body,csrf:profileCsrf});assert.equal(response.status,403,path);assert.equal(response.data.code,'MFA_REQUIRED');assert.equal(response.headers.get('cache-control'),'no-store');
 }
 pass('real AAL1 admin denied on all six private personal profile endpoints');
 const lockedStatus=await ok('a',mfaBase+'/status');assert.equal(lockedStatus.configurationRequired,true);assert.equal(lockedStatus.canEnroll,false);
 const lockedEnroll=await req('a',mfaBase+'/enroll',{method:'POST',csrf:await getCsrf('a'),body:{password:a.password}});
 assert.equal(lockedEnroll.status,403);assert.equal(lockedEnroll.data.code,'MFA_ENROLLMENT_MANAGED');pass('no preapproved factors: admin cannot self-enroll');
 await closeServer();process.env.SITE_ADMIN_MFA_BOOTSTRAP='true';await openServer('admin-bootstrap-disposable');
 const bootstrapStatus=await ok('a',mfaBase+'/status');assert.equal(bootstrapStatus.canEnroll,true);
 async function stepUp(factor){
  const usedSlot=factor.slot;if(usedSlot===Math.floor(Date.now()/30000))await sleep((usedSlot+1)*30000-Date.now()+1000);
  const challenge=await ok('a',mfaBase+'/challenge',{method:'POST',csrf:await getCsrf('a'),body:{factorId:factor.id}});
  factor.slot=Math.floor(Date.now()/30000);
  return ok('a',mfaBase+'/verify',{method:'POST',csrf:await getCsrf('a'),body:{factorId:factor.id,challengeId:challenge.challengeId,code:totp(factor.secret)}});
 }
 async function enrollSynthetic(){
  const factor=await ok('a',mfaBase+'/enroll',{method:'POST',csrf:await getCsrf('a'),body:{password:a.password}});
  assert.ok(factor.id&&factor.secret,'Synthetic factor enrolled');await stepUp(factor);return factor;
 }
 const aal1Cookie=cookieText(jar('a'));
 const approvedA=await enrollSynthetic();
 const staleAal1=await req('aal1-replay','/api/me',{headers:{Cookie:aal1Cookie}});assert.ok([401,403].includes(staleAal1.status));pass('MFA step-up retires previous BFF session');
 const approvedB=await enrollSynthetic(),unapproved=await enrollSynthetic();
 await ok('a','/api/admin/overview');pass('explicit disposable bootstrap enrolls and verifies three synthetic TOTP factors');
 await closeServer();delete process.env.SITE_ADMIN_MFA_BOOTSTRAP;
 process.env.SITE_ADMIN_TOTP_FACTORS=JSON.stringify({[adminOwner]:[approvedA.id,approvedB.id]});await openServer('admin-pinned');
 // The third factor is provider-verified AAL2 but is NOT in the pinned administrative allowlist.
 const invalidated=await req('a','/api/admin/overview');assert.equal(invalidated.status,401);pass('verified but unapproved TOTP loses administrative access');
 await ok('a','/api/login',{method:'POST',body:{identifier:a.username,password:a.password}});
 const pinnedStatus=await ok('a',mfaBase+'/status');assert.equal(pinnedStatus.configurationRequired,false);assert.equal(pinnedStatus.canEnroll,false);
 assert.equal(pinnedStatus.factors.length,2);assert.ok(pinnedStatus.factors.every(f=>[approvedA.id,approvedB.id].includes(f.id)&&f.status==='verified'));
 const rejectFactor=await req('a',mfaBase+'/challenge',{method:'POST',csrf:await getCsrf('a'),body:{factorId:unapproved.id}});assert.equal(rejectFactor.status,400);
 const rejectManagedEnroll=await req('a',mfaBase+'/enroll',{method:'POST',csrf:await getCsrf('a'),body:{password:a.password}});assert.equal(rejectManagedEnroll.status,403);
 pass('pinned policy exposes only approved verified factors and denies unknown challenge and enrollment');
 await stepUp(approvedA);await ok('a','/api/admin/overview');pass('TOTP real provider and pinned factor elevate only verified admin');
 assert.equal((await ok('a','/api/profile-settings')).profile.username,a.username);pass('real approved primary TOTP grants private profile access');
 const queue=await ok('a','/api/admin/age-reviews?limit=20');
 assert.equal(queue.approvalEnabled,true);assert.ok(queue.reviews.some(row=>row.ownerId===legacyOwner&&row.safetyReviewRequired===true&&row.canApprove===false));
 assert.ok(queue.reviews.every(row=>Object.keys(row).every(k=>['ownerId','username','reviewNeeded','safetyReviewRequired','hasPublished','canApprove','canDeny'].includes(k))));
 assert.equal((await req('b','/api/admin/age-reviews')).status,403);
 pass('AAL2 age review queue returns private minimal metadata only');
 const moderationCsrf=await getCsrf('a');
 const modUpload=await ok('a','/api/profile-settings/upload?kind=avatar',{method:'POST',body:form,csrf:moderationCsrf});
 const modDraft=await ok('a','/api/profile-settings');const modSaved=await ok('a','/api/profile-settings',{method:'PUT',body:{...modDraft.profile,avatar:modUpload.url},csrf:moderationCsrf});
 await ok('a','/api/profile-settings/publish',{method:'POST',body:{revision:modSaved.revision},csrf:moderationCsrf});
 const publicAsset=modUpload.url.replace('/api/profile-settings/media/','/api/media/');
 const mediaStatus=async()=>{const response=await fetch(appOrigin+publicAsset);await response.arrayBuffer();return response.status;};
 // Synthetic HTTP only: DWYA_DISPOSABLE_STACK and exact allowed origins guard literal 127.0.0.1 fixture requests, never production.
 const sitemapHas=async()=>{const response=await fetch(appOrigin+'/sitemap.xml');assert.equal(response.status,200);return (await response.text()).includes('/'+a.username+'</loc>');}; // nosemgrep: typescript.react.security.react-insecure-request.react-insecure-request
 assert.equal(await mediaStatus(),200);assert.equal(await sitemapHas(),true);
 const ageDecision=async(target,action,reasonCode)=>req('a','/api/admin/age-reviews/'+target+'/decision',{method:'POST',csrf:moderationCsrf,body:{action,reasonCode,password:a.password}});
 const approvedReason='low_risk_self_declaration_accepted',deniedReason='legal_review_required';
 assert.equal((await ageDecision(legacyOwner,'approve',approvedReason)).status,409);
 assert.ok(teen17Owner);assert.equal((await ageDecision(teen17Owner,'approve',approvedReason)).status,409);
 assert.equal((await ageDecision(adminOwner,'deny',deniedReason)).status,200);
 assert.equal((await ageDecision(adminOwner,'deny',deniedReason)).status,409);
 assert.ok((await ok('a','/api/admin/age-reviews')).reviews.some(row=>row.ownerId===adminOwner&&row.canApprove===true));
 assert.equal((await req('a','/api/profile-settings/publish',{method:'POST',csrf:moderationCsrf,body:{revision:modSaved.revision}})).status,403);
 assert.equal(await mediaStatus(),200);assert.equal(await sitemapHas(),true);
 pass('operator cannot approve teen or safety queue; adult denial blocks new publish without deleting snapshot and duplicate denied');
 const report=await ok('notice','/api/reports',{method:'POST',body:{username:a.username,kind:'signal',category:'privacy',description:'Synthetic notice'}},202);assert.deepEqual(report,{ok:true});
 const formal=await ok('notice','/api/reports',{method:'POST',body:{username:a.username,kind:'formal',category:'child_safety',description:'Synthetic notice',reporterName:'Fixture Reporter',reporterEmail:'reporter@example.test'}},202);assert.deepEqual(formal,{ok:true});
 const reportList=await ok('a','/api/admin/reports?limit=20');assert.ok(reportList.reports.every(row=>!('reporterEmail'in row)&&!('description'in row)));
 const formalRow=reportList.reports.find(row=>row.kind==='formal'&&row.category==='child_safety');assert.ok(formalRow?.id);
 const reportUrl='/api/admin/reports/'+formalRow.id;
 const detail=await ok('a',reportUrl+'/detail',{method:'POST',csrf:moderationCsrf,body:{password:a.password}});assert.equal(detail.reporterEmail,'reporter@example.test');
 await ok('a',reportUrl+'/decision',{method:'POST',csrf:moderationCsrf,body:{action:'restrict',reason:'Fixture policy decision',password:a.password}});
 assert.equal((await req('anonymous','/api/profiles/'+a.username)).status,404);assert.equal(await mediaStatus(),404);assert.equal(await sitemapHas(),false);
 assert.equal((await ageDecision(adminOwner,'approve',approvedReason)).status,409,'age review cannot override moderation restriction');
 assert.ok((await ok('a','/api/admin/age-reviews')).reviews.some(row=>row.ownerId===adminOwner&&row.canApprove===false));
 const notices=await ok('a','/api/profile-settings/moderation');assert.ok(notices.notices.some(row=>row.id===formalRow.id));assert.ok(notices.notices.every(row=>!('reporterEmail'in row)));
 await ok('a','/api/profile-settings/moderation/'+formalRow.id+'/appeal',{method:'POST',csrf:moderationCsrf,body:{reason:'Fixture appeal'}});
 await ok('a',reportUrl+'/appeal-decision',{method:'POST',csrf:moderationCsrf,body:{action:'restore',reason:'Fixture appeal result',password:a.password}});
 await ok('anonymous','/api/profiles/'+a.username);assert.equal(await mediaStatus(),200);assert.equal(await sitemapHas(),true);
 assert.equal((await ageDecision(adminOwner,'approve',approvedReason)).status,200);
 assert.equal((await ok('a','/api/auth/age')).publicationAllowed,true);
 assert.equal(fixtureAgeSql('select count(*) from dwya_identity.age_review_decisions'),'2');
 pass('adult approval after cleared moderation is explicit, audit records only successful decisions');
 pass('real moderation report, reauth, restrict, appeal, restore and public profile/media/sitemap privacy');
 const {createSessionCodec}=await import('../server/session-envelope.js');const {decodeJwt}=await import('jose');
 const adminSealed=await createSessionCodec(process.env.SESSION_COOKIE_KEY).open(['access','refresh'].map(k=>jar('a').get('dwya-v3-'+k)));
 assert.ok(adminSealed&&adminSealed.assurance==='aal2'&&adminSealed.factor===approvedA.id);
 const nativeAdminSid=decodeJwt(adminSealed.access).session_id;assert.match(nativeAdminSid,/^[0-9a-f-]{36}$/i);
 const adminSvc=createClient(dbOrigin,sk,{auth:{autoRefreshToken:false,persistSession:false,detectSessionInUrl:false}});
 const factorValid=async(owner,sid,id)=>{const r=await adminSvc.rpc('dwya_admin_factor_valid',{p_owner:owner,p_native_sid:sid,p_factor_id:id});assert.equal(r.error,null);return r.data;};
 assert.equal(await factorValid(adminOwner,nativeAdminSid,approvedA.id),true);
 assert.equal(await factorValid(adminOwner,nativeAdminSid,approvedB.id),false);assert.equal(await factorValid(adminOwner,nativeAdminSid,unapproved.id),false);
 assert.equal(await factorValid(adminOwner,randomUUID(),approvedA.id),false);assert.equal(await factorValid(randomUUID(),nativeAdminSid,approvedA.id),false);
 assert.ok((await native.rpc('dwya_admin_factor_valid',{p_owner:adminOwner,p_native_sid:nativeAdminSid,p_factor_id:approvedA.id})).error);
 pass('service-only MFA RPC binds exact verified factor to Auth session and owner');
 const cookiesBefore=cookieText(jar('a'));assert.ok(cookiesBefore); // values deliberately not logged
 const revokedAdmin=await adminSvc.rpc('dwya_revoke_all_sessions',{p_owner:adminOwner});assert.equal(revokedAdmin.error,null);assert.equal(revokedAdmin.data,true);
 assert.equal(await factorValid(adminOwner,nativeAdminSid,approvedA.id),false);
 assert.equal((await req('admin-revoked','/api/admin/overview',{headers:{Cookie:cookiesBefore}})).status,401);pass('global cutoff invalidates administrative factor assurance and elevated cookie');
 await ok('a','/api/login',{method:'POST',body:{identifier:a.username,password:a.password}});
 assert.equal((await req('a','/api/profile-settings')).status,403);
 await stepUp(approvedB);await ok('a','/api/admin/overview');
 assert.equal((await ok('a','/api/profile-settings')).profile.username,a.username);
 pass('independent approved backup TOTP works after fresh login and revocation');
 console.log('Local disposable smoke completed: '+checks.length+' checks (synthetic accounts only).');
}finally{try{if(ageGateOpened)fixtureAgeSql('update dwya_identity.age_policy set release_enabled=false,adult_self_declaration_accepted=false,adult_criteria_reviewed_at=NULL,adult_policy_basis=NULL where singleton');}finally{await closeServer()}}
