import test from 'node:test';
import assert from 'node:assert/strict';
import {safeImagePath,safeLinkUrl,linkDestination,readProfile,safeSocialIcon} from '../src/profile-safety.js';
import {api,adminMutation,readBoundSession,ApiError,requireOk,retryDelay} from '../src/api.js';
import {initialProfile} from '../server/schema.js';
const id='01234567-0123-0123-0123-012345678901';
test('public and authenticated profile media have distinct allowlists',()=>{
 const path=`/api/profile-settings/media/${id}/${id}.webp`;
 assert.equal(safeImagePath(path),'');
 assert.equal(safeImagePath(path,true),path);
 assert.equal(safeImagePath('/images/dwya-social.png'),'/images/dwya-social.png');
 assert.equal(safeImagePath(`/media/${id}/${id}.webp`),`/media/${id}/${id}.webp`);
 for(const value of ['https://example.invalid/a.webp','//example.invalid/x.webp','/media/../foo.webp','/images/x.svg?external=1','data:image/png;base64,AAA','/api/profile-settings/media/invalid.webp'])assert.equal(safeImagePath(value,true),'');
});
test('links expose actual HTTPS destination and reject deceptive or unsafe addresses',()=>{
 assert.equal(linkDestination('https://example.invalid/path'),'example.invalid');
 assert.equal(safeSocialIcon('instagram','https://www.instagram.com/example'),'instagram');
 assert.equal(safeSocialIcon('instagram','https://instagram.example.invalid/'),'link');
 assert.equal(linkDestination('mailto:person@example.invalid'),'person@example.invalid');
 for(const url of ['http://example.invalid','https://name:pass@example.invalid/','https://name@example.invalid/','javascript:void(0)','data:text/plain,hi','mailto:person@example.invalid?subject=Hi','https:example.invalid','https://example.invalid\\other'])assert.equal(safeLinkUrl(url),'');
});
test('profile renderer validates shape, clamps effects by rejecting bad values, strips untrusted assets and hides unsafe links',()=>{
 const value=structuredClone(initialProfile);
 value.avatar='https://example.invalid/avatar.webp';value.links[0].url='http://example.invalid';
 value.links[1].visible=false;value.links[2].customIcon='/media/invalid.webp';
 const publicModel=readProfile(value);
 assert.ok(publicModel);assert.equal(publicModel.avatar,'');assert.equal(publicModel.links.length,value.links.length-2);assert.ok(publicModel.links.every(l=>l.visible&&safeLinkUrl(l.url)));assert.ok(publicModel.links.every(l=>l.customIcon===''));
 const draft=readProfile(value,{allowPrivate:true});
 assert.equal(draft.links.length,value.links.length);
 assert.equal(draft.links[0].url,'http://example.invalid');
 value.appearance.intensity=1e9;assert.equal(readProfile(value),null);
 assert.equal(readProfile({links:{}}),null);
});
test('API fails closed on invalid JSON, verifies operation success, and honors Retry-After',async()=>{
 const previous=globalThis.fetch;
 try{
  globalThis.fetch=async()=>new Response('<html>Error</html>',{status:200,headers:{'content-type':'text/html'}});
  await assert.rejects(api('/api/test'),e=>e instanceof ApiError&&e.code==='INVALID_RESPONSE');
  globalThis.fetch=async()=>Response.json({ok:false});
  assert.throws(()=>requireOk({ok:false}),e=>e.code==='INVALID_RESPONSE');
  assert.equal(requireOk({ok:true}).ok,true);
  await assert.rejects(api('https://example.invalid/test'),e=>e.code==='INVALID_URL');
  globalThis.fetch=async()=>Response.json({error:'wait'},{status:429,headers:{'Retry-After':'45'}});
  await assert.rejects(api('/api/test'),e=>e.status===429&&e.retryAfter===45);
  assert.equal(retryDelay(new Date(61000).toUTCString(),1000),60);
  globalThis.fetch=async()=>Response.json({}, {status:401});
  await assert.rejects(adminMutation('/api/example',{method:'POST',expectedCsrf:'test-nonce'}),e=>e.sessionExpired&&e.status===401);
  let requests=0;
  // A stale editor must not obtain a fresh CSRF belonging to another login.
  globalThis.fetch=async()=>{requests++;return Response.json({csrf:'new-session'});};
  await assert.rejects(adminMutation('/api/test',{method:'POST',expectedCsrf:'old-session'}),e=>e.code==='SESSION_CHANGED'&&e.sessionExpired);
  assert.equal(requests,1);
  await assert.rejects(adminMutation('/api/test',{method:'POST'}),e=>e.code==='SESSION_CHANGED');
  assert.equal(requests,1);
  requests=0;
  globalThis.fetch=async(url)=>{requests++;return url==='/api/me'?Response.json({csrf:requests===1?'old-session':'new-session'}):Response.json({profile:'wrong session'});};
  await assert.rejects(readBoundSession('/api/profile-settings',{expectedCsrf:'old-session'}),e=>e.code==='SESSION_CHANGED');
  assert.equal(requests,3);
  requests=0;
  globalThis.fetch=async(url,options)=>{requests++;if(url==='/api/me')return Response.json({csrf:'test-nonce'});assert.equal(options.headers.get('x-csrf-token'),'test-nonce');assert.equal(options.credentials,'same-origin');return Response.json({ok:true});};
  requireOk(await adminMutation('/api/test',{method:'POST',body:'{}',expectedCsrf:'test-nonce'}));assert.equal(requests,2);
  globalThis.fetch=async(_url,{signal})=>new Promise((_resolve,reject)=>signal.addEventListener('abort',()=>reject(signal.reason),{once:true}));
  await assert.rejects(api('/api/test',{timeoutMs:10}),e=>e.code==='TIMEOUT');
 }finally{globalThis.fetch=previous;}
});
