import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mountModerationRoutes } from '../server/moderation.js';
import { SecurityError } from '../server/security-controls.js';

const adminId='11111111-1111-4111-8111-111111111111',ownerId='22222222-2222-4222-8222-222222222222',sid='33333333-3333-4333-8333-333333333333',factor='44444444-4444-4444-8444-444444444444',report='55555555-5555-4555-8555-555555555555';
const revision="66666666-6666-4666-8666-666666666666", publicLink="77777777-7777-4777-8777-777777777777", hiddenLink="88888888-8888-4888-8888-888888888888";
const own={id:report,state:'restricted',appealState:'none',decisionAt:'2026-12-28T00:00:00Z',reason:'Policy',reporterEmail:'PRIVATE-SENTINEL',reporterName:'PRIVATE-SENTINEL'};
const meta={...own,kind:'formal',category:'privacy',createdAt:'2026-12-28T00:00:00Z'};
const detail={...meta,username:'example',reporterName:'Fixture Reporter',reporterEmail:'fixture@example.test',description:'Synthetic notice',internalSecret:'PRIVATE-SENTINEL'};
async function fixture(run){
 const app=express(),calls=[],quotas=[],provider=[],reads=[];
 let projection={reportVersion:revision,published:{username:'example',links:[{id:publicLink,visible:true,url:'https://fixture.invalid',customIcon:'/images/avatar.webp'}],name:'Synthetic',availability:'private-ish',available:false,avatar:'/images/avatar.webp',appearance:{banner:''},seo:{image:''}}};
 let denyQuota=false,found=true,denyDecision=false,badOutput=false,capacityFull=false,mismatchedDetail=false;
 app.use(express.json({limit:'120kb',strict:true,inflate:false}));
 app.use((_req,res,next)=>{res.set('Cache-Control','no-store');next();});
 const origin=(req,res,next)=>req.get('origin')==='https://example.test'?next():res.sendStatus(403);
 const json=(req,res,next)=>req.is('application/json')?next():res.sendStatus(415);
 const auth=(req,res,next)=>{
  const mode=req.get('x-fixture-session');
  if(!mode)return res.sendStatus(401);
  req.user={id:mode.startsWith('admin')?adminId:ownerId,email:'user@example.test',email_confirmed_at:'2026-12-28T00:00:00Z'};
  req.aal=mode==='admin2'?'aal2':'aal1';
  req.dwyaSession={access:'fixture-token',factor:mode==='admin2'?factor:null};
  next();
 };
 const csrf=(req,res,next)=>req.get('x-csrf-token')==='fixture-csrf'?next():res.sendStatus(403);
 const requireSiteAdmin=(req,res,next)=>req.user.id===adminId?next():res.sendStatus(403);
 const requireAdminMfa=(req,res,next)=>req.aal==='aal2'?next():res.sendStatus(403);
 const requireAdminProfileMfa=(req,res,next)=>req.user.id===adminId?requireAdminMfa(req,res,next):next();
 const rpc=async(name,args)=>{
  calls.push({name,args});
  if(name==='dwya_report_profile'||name==='dwya_report_profile_referenced'){if(capacityFull)throw new SecurityError(503,'PRIVATE-DB-CONSTRAINT');return found;}
  if(name==='dwya_admin_reports')return badOutput?{reports:[],nextCursor:'garbage'}:{reports:[meta],nextCursor:null};
  if(name==='dwya_admin_report_detail')return mismatchedDetail?{...detail,id:ownerId}:detail;
  if(name==='dwya_owner_moderation')return {notices:[own]};
  return !denyDecision;
 };
 const client=()=>({auth:{
  signInWithPassword:async({email,password})=>{provider.push({email,password});return password==='fixture-password'?{data:{user:{id:adminId,email_confirmed_at:true},session:{}}}:{error:{status:400}};},
  signOut:async()=>({error:null})
 }});
 mountModerationRoutes(app,{origin,json,auth,csrf,requireSiteAdmin,requireAdminMfa,requireAdminProfileMfa,
  quota:async(_req,scope,identity,limits)=>{quotas.push({scope,identity,limits});if(denyQuota===true||denyQuota===scope)throw new SecurityError(429,'Rate limited.');},
  rpc,client,loadPublicProfile:async target=>{reads.push(target);return projection;},nativeSessionId:()=>sid,serviceError:(res,status)=>res.sendStatus(status)
 });
 app.use((err,_req,res,_next)=>res.status(err instanceof SecurityError?err.status:500).json({error:err instanceof SecurityError?err.message:'Rejected',code:err.code}));
 const server=app.listen(0,'127.0.0.1');
 await new Promise(resolve=>server.once('listening',resolve));
 const url='http://127.0.0.1:'+server.address().port;
 const request=(path,{body,session,csrfToken='fixture-csrf',allowedOrigin=true,type='application/json'}={})=>fetch(url+path,{method:body===undefined?'GET':'POST',headers:{...(body!==undefined?{'content-type':type,origin:allowedOrigin?'https://example.test':'https://evil.test','x-csrf-token':csrfToken}:{}),...(session?{'x-fixture-session':session}:{})},...(body!==undefined?{body:JSON.stringify(body)}:{})});
 try{await run({request,calls,quotas,provider,reads,setProjection:v=>projection=v,setQuota:v=>denyQuota=v,setFound:v=>found=v,setDecision:v=>denyDecision=v,setBadOutput:v=>badOutput=v,setCapacity:v=>capacityFull=v,setMismatchedDetail:v=>mismatchedDetail=v});}
 finally{await new Promise(resolve=>server.close(resolve));}
}
const signal={username:'example',kind:'signal',category:'privacy'};
const formal={...signal,kind:'formal',reporterName:'Fixture Reporter',reporterEmail:'fixture@example.test'};
const adminBody={action:'restrict',reason:'Policy',password:'fixture-password'};
test('report signals and formal notices have strict separate shapes and identical non-enumerating results',()=>fixture(async({request,calls,quotas,setFound})=>{
 for(const body of [{...signal,reporterEmail:'fixture@example.test'},{...formal,reporterName:''},{...formal,description:'a'.repeat(801)},{...signal,category:'unknown'},{...signal,username:'https://example.test'},{...signal,attachment:'x'}]){
  assert.equal((await request('/api/reports',{body})).status,400);
 }
 assert.equal((await request('/api/reports',{body:signal,allowedOrigin:false})).status,403);
 assert.equal((await request('/api/reports',{body:signal,type:'text/plain'})).status,415);
 assert.equal(calls.length,0);
 const sent=await request('/api/reports',{body:signal});assert.equal(sent.status,202);assert.deepEqual(await sent.json(),{ok:true});
 setFound(false);
 const absent=await request('/api/reports',{body:formal});assert.equal(absent.status,202);assert.deepEqual(await absent.json(),{ok:true});
 assert.deepEqual(calls[0],{name:'dwya_report_profile',args:{p_username:'example',p_kind:'signal',p_category:'privacy',p_description:'',p_reporter_name:null,p_reporter_email:null}});
 assert.equal(quotas[0].identity,null);assert.equal(quotas[2].identity,formal.reporterEmail);
 assert.notEqual(quotas[0].scope,quotas[2].scope);
 assert.equal(quotas[1].identity,'example');assert.equal(quotas[3].identity,'example');
 assert.notEqual(quotas[1].scope,quotas[3].scope);
 assert.equal(quotas[1].limits.window,300);assert.equal(quotas[3].limits.window,300);
}));
test('quotas reject before persistence or provider password calls',()=>fixture(async({request,calls,provider,setQuota})=>{
 setQuota(true);
 assert.equal((await request('/api/reports',{body:signal})).status,429);
 assert.equal((await request('/api/admin/reports/'+report+'/decision',{session:'admin2',body:adminBody})).status,429);
 assert.equal(calls.length,0);assert.equal(provider.length,0);
}));
test('admin queue requires AAL2 and bound native factor, strips contact/content, rejects bad pagination and response shape',()=>fixture(async({request,calls,setBadOutput})=>{
 for(const session of [undefined,'owner','admin1'])assert.ok([401,403].includes((await request('/api/admin/reports',{session})).status));
 for(const suffix of ['?limit=51','?cursor=bad','?extra=x','?limit=1&limit=2'])assert.equal((await request('/api/admin/reports'+suffix,{session:'admin2'})).status,400);
 assert.equal(calls.length,0);
 const r=await request('/api/admin/reports?limit=10',{session:'admin2'});assert.equal(r.status,200);
 const body=await r.json();assert.equal(body.reports[0].id,report);assert.ok(!JSON.stringify(body).includes('PRIVATE-SENTINEL'));
 assert.deepEqual(calls[0].args,{p_actor:adminId,p_native_sid:sid,p_factor_id:factor,p_limit:10,p_cursor:null});
 setBadOutput(true);assert.equal((await request('/api/admin/reports',{session:'admin2'})).status,503);
}));
test('admin sensitive detail and decisions require CSRF and fresh password reauth; password never reaches RPC',()=>fixture(async({request,calls,provider,setDecision})=>{
 const prefix='/api/admin/reports/'+report;
 for(const session of ['owner','admin1'])assert.equal((await request(prefix+'/decision',{session,body:adminBody})).status,403);
 assert.equal((await request(prefix+'/decision',{session:'admin2',csrfToken:'bad',body:adminBody})).status,403);
 assert.equal((await request(prefix+'/decision',{session:'admin2',body:{...adminBody,password:'bad'}})).status,401);
 assert.equal(calls.length,0);
 const detailResponse=await request(prefix+'/detail',{session:'admin2',body:{password:'fixture-password'}});
 assert.equal(detailResponse.status,200);const d=await detailResponse.json();assert.equal(d.reporterEmail,'fixture@example.test');assert.ok(!JSON.stringify(d).includes('PRIVATE-SENTINEL'));
 assert.equal((await request(prefix+'/decision',{session:'admin2',body:adminBody})).status,200);
 assert.equal((await request(prefix+'/appeal-decision',{session:'admin2',body:{...adminBody,action:'restore'}})).status,200);
 assert.deepEqual(calls[1].args,{p_actor:adminId,p_native_sid:sid,p_factor_id:factor,p_report:report,p_action:'restrict',p_reason:'Policy'});
 assert.ok(!JSON.stringify(calls).includes('fixture-password'));assert.equal(provider.length,4);
 assert.equal((await request(prefix+'/decision',{session:'admin2',body:{...adminBody,action:'restore'}})).status,200);
 assert.equal(calls.at(-1).args.p_action,'restore');
 setDecision(true);assert.equal((await request(prefix+'/decision',{session:'admin2',body:{...adminBody,action:'restore'}})).status,409);
}));
test('owner notices/appeal are scoped to authenticated owner, never expose reporter and deny admin AAL1',()=>fixture(async({request,calls,setDecision})=>{
 const path='/api/profile-settings/moderation';
 assert.equal((await request(path)).status,401);
 assert.equal((await request(path,{session:'admin1'})).status,403);
 const r=await request(path,{session:'owner'});assert.equal(r.status,200);assert.ok(!JSON.stringify(await r.json()).includes('PRIVATE-SENTINEL'));
 assert.equal((await request(path+'/'+report+'/appeal',{session:'owner',body:{reason:'Explain',owner:adminId}})).status,400);
 assert.equal((await request(path+'/'+report+'/appeal',{session:'owner',body:{reason:'Explain'},csrfToken:'bad'})).status,403);
 assert.equal((await request(path+'/'+report+'/appeal',{session:'owner',body:{reason:'Explain'}})).status,200);
 assert.deepEqual(calls.at(-1).args,{p_owner:ownerId,p_report:report,p_reason:'Explain'});
 setDecision(true);assert.equal((await request(path+'/'+report+'/appeal',{session:'owner',body:{reason:'Explain'}})).status,409);
}));

test('normalized target budget runs before lookup, remains separate for formal notices, and saturation never claims acceptance',()=>fixture(async({request,calls,quotas,setQuota,setFound,setCapacity})=>{
 setQuota('moderation-target-signal');
 const denied=await request('/api/reports',{body:{...signal,username:'ExAmPlE'}});assert.equal(denied.status,429);assert.equal(calls.length,0);
 assert.equal(quotas.at(-1).identity,'example');assert.equal(quotas.at(-1).limits.window,300);assert.equal(quotas.at(-1).limits.global,null);
 setFound(false);
 // Formal notice has distinct target scope and reaches the RPC even when the signal budget denies.
 const formalResult=await request('/api/reports',{body:{...formal,username:'EXAMPLE'}});assert.equal(formalResult.status,202);assert.deepEqual(await formalResult.json(),{ok:true});
 assert.equal(quotas.at(-1).scope,'moderation-target-formal');assert.equal(calls.at(-1).args.p_username,'example');
 setQuota(false);setCapacity(true);
 const unavailable=await request('/api/reports',{body:formal});assert.equal(unavailable.status,503);
 const payload=await unavailable.json();assert.equal(payload.code,'MODERATION_UNAVAILABLE');assert.equal(payload.ok,undefined);
 assert.ok(!JSON.stringify(payload).includes('PRIVATE-DB-CONSTRAINT'));assert.ok(!JSON.stringify(payload).includes(formal.reporterEmail));
 assert.match(payload.error,/Politica de Privacidade/);
}));
test('admin detail mismatch is rejected before any contact or description is exposed',()=>fixture(async({request,setMismatchedDetail})=>{
 setMismatchedDetail(true);
 const response=await request('/api/admin/reports/'+report+'/detail',{session:'admin2',body:{password:'fixture-password'}});
 assert.equal(response.status,503);const body=await response.text();assert.ok(!body.includes('fixture@example.test'));assert.ok(!body.includes('Synthetic notice'));assert.ok(!body.includes(ownerId));
}));
test('versioned report derives projection match on server, never exposes existence or reference status',()=>fixture(async({request,calls,quotas,reads,setProjection,setFound,setQuota})=>{
 const submit=body=>request('/api/reports',{body});
 const referenced={...formal,observedVersion:revision,reference:{kind:'link',linkId:publicLink},reporterRole:'representative'};
 for(const body of [{...referenced,p_projection_match:true},{...referenced,verified:true},{...referenced,observedVersion:'2026-01-01T00:00:00Z'},{...referenced,reference:{kind:'link',linkId:'https://evil.invalid'}},{...signal,reporterRole:'representative'}]) assert.equal((await submit(body)).status,400);
 assert.equal(reads.length,0);assert.equal(calls.length,0);
 setQuota(true);assert.equal((await submit(referenced)).status,429);assert.equal(reads.length,0);setQuota(false);
 const response=await submit(referenced);assert.equal(response.status,202);assert.deepEqual(await response.json(),{ok:true});
 assert.equal(calls.at(-1).name,'dwya_report_profile_referenced');assert.deepEqual(calls.at(-1).args,{p_username:'example',p_kind:'formal',p_category:'privacy',p_description:'',p_reporter_name:formal.reporterName,p_reporter_email:formal.reporterEmail,p_observed_version:revision,p_reference_kind:'link',p_reference_field:null,p_reference_link_id:publicLink,p_projection_match:true,p_reporter_role:'representative'});
 for(const body of [{...referenced,reference:{kind:'link',linkId:hiddenLink}},{...referenced,observedVersion:adminId},{...referenced,reference:{kind:'profile_text',field:'availability'}},{...referenced,observedVersion:undefined}]){
  const r=await submit(body);assert.equal(r.status,202);assert.deepEqual(await r.json(),{ok:true});assert.equal(calls.at(-1).args.p_projection_match,false);
 }
 setProjection(null);setFound(false);
 const absent=await submit(referenced);assert.equal(absent.status,202);assert.deepEqual(await absent.json(),{ok:true});assert.equal(calls.at(-1).args.p_projection_match,false);
}));
