import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, rm, readFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { profileSchema, initialProfile } from '../server/schema.js';

const origin='http://localhost:3197';
const password=randomBytes(24).toString('base64url');
let directory,server,output='',cookie,csrf;
async function request(route,options={}) {
  return fetch(origin+route,{...options,headers:{Origin:origin,...(options.body instanceof FormData?{}:{'Content-Type':'application/json'}),...options.headers}});
}
const headers=()=>({'Cookie':cookie,'x-csrf-token':csrf});
async function publishCurrentDraft(){
 const draft=await (await request('/api/profile-settings',{headers:headers()})).json();
 return request('/api/profile-settings/publish',{method:'POST',headers:headers(),body:JSON.stringify({revision:draft.revision})});
}
before(async()=>{
 directory=await mkdtemp(path.join(tmpdir(),'primordial-test-'));
 const env={...process.env,DATA_DIR:directory,PORT:'3197',ADMIN_EMAIL:'owner@example.com',ADMIN_PASSWORD:password,APP_ORIGIN:origin,NODE_ENV:'test',SUPABASE_URL:''};
 const setup=spawnSync(process.execPath,['server/create-admin.js'],{env,encoding:'utf8',windowsHide:true});
 assert.equal(setup.status,0,setup.stderr);
 server=spawn(process.execPath,['server/index.js'],{env,stdio:['ignore','pipe','pipe'],windowsHide:true});
 server.stdout.on('data',d=>output+=d);server.stderr.on('data',d=>output+=d);
 for(let i=0;i<100;i++){try{if((await fetch(origin+'/api/profile')).ok)return;}catch{}await new Promise(r=>setTimeout(r,100));}
 throw new Error(`Servidor não iniciou: ${output}`);
});
after(async()=>{if(server&&server.exitCode===null){const stopped=once(server,'exit');server.kill();await stopped;}if(directory)await rm(directory,{recursive:true,force:true});});

test('public profile loads from SQLite and has security headers',async()=>{
 const res=await request('/api/profile');assert.equal(res.status,200);const {profile}=await res.json();assert.equal(profile.name,initialProfile.name);assert.equal(res.headers.get('x-content-type-options'),'nosniff');assert.match(res.headers.get('cache-control'),/no-store/);
});
test('private reads and writes require authentication',async()=>{
 assert.equal((await request('/api/profile-settings')).status,401);
 assert.equal((await request('/api/profile-settings',{method:'PUT',body:JSON.stringify(initialProfile)})).status,401);
 assert.equal((await request('/api/profile-settings/publish',{method:'POST'})).status,401);
 assert.equal((await request('/api/profile-settings/upload',{method:'POST'})).status,401);
});
test('login rejects foreign origins and invalid credentials',async()=>{
 const body=JSON.stringify({email:'owner@example.com',password});
 assert.equal((await request('/api/login',{method:'POST',body,headers:{Origin:'https://malicious.example'}})).status,403);
 assert.equal((await request('/api/login',{method:'POST',body:JSON.stringify({email:'owner@example.com',password:'wrong-password'})})).status,401);
});
test('owner login issues an HttpOnly SameSite session; CSRF comes from the authenticated endpoint',async()=>{
 const res=await request('/api/login',{method:'POST',body:JSON.stringify({email:'owner@example.com',password})});
 assert.equal(res.status,200);const set=res.headers.get('set-cookie');assert.match(set,/HttpOnly/i);assert.match(set,/SameSite=Strict/i);cookie=set.split(';')[0];assert.deepEqual(await res.json(),{ok:true});
 const session=await request('/api/me',{headers:{Cookie:cookie}});assert.equal(session.status,200);csrf=(await session.json()).csrf;assert.equal(csrf.length,64);
});
test('auth addresses are private UI routes and opening logout keeps the session active',async()=>{
 for(const address of ['/login','/signin','/logout','/signup','/gerenciar-site','/perfil','/perfil/preview']){
  const response=await request(address,{headers:headers()});
  assert.equal(response.status,200);
  assert.match(response.headers.get('x-robots-tag'),/noindex/);
  assert.match(response.headers.get('cache-control'),/no-store/);
 }
 assert.equal((await request('/api/me',{headers:headers()})).status,200);
 assert.equal((await request('/api/logout',{headers:headers()})).status,404);
 assert.equal((await request('/api/me',{headers:headers()})).status,200);
 for(const username of ['login','signin','logout','perfil','profile','gerenciar-site']){
  assert.equal(profileSchema.safeParse({...initialProfile,username}).success,false);
 }
});

test('profile settings and site administration use separate routes in local mode',async()=>{
 for(const [address,location] of [['/profile','/perfil']]){
  const response=await request(address,{redirect:'manual'});
  assert.equal(response.status,302);
  assert.equal(response.headers.get('location'),location);
 }
 for(const address of ['/admin','/admin/preview','/gerenciar-site','/nao-existe','/nao/existe','/recuperar-senha?exclusao=1','/ajuda/nao-existe']){
  const denied=await request(address,{redirect:'manual'});
  assert.equal(denied.status,404,address);
  assert.equal(denied.headers.get('location'),null);
  assert.match(denied.headers.get('cache-control'),/no-store/);
  assert.match(await denied.text(),/data-dwya-page="not-found"/);
 }
 for(const address of ['/ajuda/denunciar','/ajuda/denunciar?perfil=fixture','/recuperar-senha','/recuperar-senha?token=synthetic','/recuperar-senha?exclusao=0']){
  const result=await request(address);assert.equal(result.status,200,address);assert.match(result.headers.get('x-robots-tag'),/noindex/);assert.match(result.headers.get('cache-control'),/no-store/);assert.equal(result.headers.get('referrer-policy'),'no-referrer');assert.doesNotMatch(await result.text(),/data-dwya-ssr-profile|data-dwya-page="not-found"/);
 }
 const oldRoute=await request('/admin?kind=admin&username='+initialProfile.username,{headers:headers(),redirect:'manual'});
 assert.equal(oldRoute.status,404);
 assert.equal(oldRoute.headers.get('location'),null);
 const publicPage=await request('/'+initialProfile.username);
 assert.equal(publicPage.status,200);
 assert.match(await publicPage.text(),new RegExp('<title>'+initialProfile.name+'</title>'));
 assert.equal((await request('/api/admin/overview')).status,401);
 const site=await request('/api/admin/overview',{headers:headers()});
 assert.equal(site.status,200);
 assert.deepEqual(await site.json(),{registrationEnabled:false,projectMode:'local'});
 assert.equal((await request('/api/admin/profile',{headers:headers()})).status,404);
 const settings=await request('/api/profile-settings',{headers:headers()});
 assert.equal(settings.status,200);
 const capabilities=await settings.json();
 assert.equal(capabilities.canDeleteAccount,false);
 assert.equal(capabilities.canAdministerSite,true);
 assert.equal((await request('/api/profile-settings/account',{method:'DELETE',headers:headers(),body:JSON.stringify({password})})).status,404);
});

test('authenticated writes still require CSRF and same origin',async()=>{
 assert.equal((await request('/api/profile-settings/publish',{method:'POST',headers:{Cookie:cookie}})).status,403);
 assert.equal((await request('/api/profile-settings/publish',{method:'POST',headers:{...headers(),Origin:'https://malicious.example'}})).status,403);
});
test('draft is persisted and remains separate from the published profile',async()=>{
 const profile=structuredClone(initialProfile);profile.name='Rascunho privado';profile.links.reverse();profile.links[0].visible=false;
 assert.equal((await request('/api/profile-settings',{method:'PUT',headers:headers(),body:JSON.stringify(profile)})).status,200);
 const draft=await (await request('/api/profile-settings',{headers:headers()})).json();assert.equal(draft.profile.name,'Rascunho privado');assert.equal(draft.profile.links[0].visible,false);assert.equal(draft.profile.links[0].id,profile.links[0].id);
 assert.equal((await (await request('/api/profile')).json()).profile.name,initialProfile.name);
});
test('server rejects script links, invalid paths and out of range effects',async()=>{
 for(const mutate of [p=>p.links[0].url='javascript:alert(1)',p=>p.avatar='/uploads/../../.env',p=>p.appearance.intensity=10000]){
  const profile=structuredClone(initialProfile);mutate(profile);assert.equal((await request('/api/profile-settings',{method:'PUT',headers:headers(),body:JSON.stringify(profile)})).status,400);
 }
 assert.equal(profileSchema.safeParse(initialProfile).success,true);
});
test('uploads reject SVG and disguised image content',async()=>{
 for(const type of ['image/svg+xml','image/png']){const body=new FormData();body.append('image',new Blob(['<svg><script>alert(1)</script></svg>'],{type}),'icon.png');assert.equal((await request('/api/profile-settings/upload',{method:'POST',headers:headers(),body})).status,400);}
});
test('uploads produce a real, persistent optimized WebP',async()=>{
 const body=new FormData();body.append('image',new Blob([await readFile('public/images/avatar.webp')],{type:'image/webp'}),'avatar.webp');
 const res=await request('/api/profile-settings/upload?kind=avatar',{method:'POST',headers:headers(),body});assert.equal(res.status,200);const {url}=await res.json();assert.match(url,/^\/uploads\/[\da-f-]+\.webp$/);
 const image=await fetch(origin+url);assert.equal(image.status,200);assert.match(image.headers.get('content-type'),/image\/webp/);assert.ok((await readFile(path.join(directory,url))).length>100);
});
test('single authenticated owner uploads are bounded before multipart parsing across sessions and spoofed headers',async()=>{
 const endpoint='/api/profile-settings/upload?kind=avatar';
 const invalidBody=()=>{const body=new FormData();body.append('image',new Blob(['fixture not an image'],{type:'image/png'}),'fixture.png');return body;};
 // Three authenticated upload attempts were already made by the preceding fixtures.
 // Anonymous requests must not consume the per-authenticated-upload action budget.
 for(let i=0;i<3;i++)assert.equal((await request(endpoint,{method:'POST',body:invalidBody()})).status,401);
 assert.equal((await request(endpoint,{method:'POST',headers:{...headers(),'x-csrf-token':'0'.repeat(64)},body:invalidBody()})).status,403);
 for(let i=0;i<9;i++){
  const response=await request(endpoint,{method:'POST',headers:{...headers(),'X-Forwarded-For':`192.0.2.${i+1}`},body:invalidBody()});assert.equal(response.status,400);
 }
  const anotherLogin=await request('/api/login',{method:'POST',body:JSON.stringify({email:'owner@example.com',password})});assert.equal(anotherLogin.status,200);
 const anotherCookie=anotherLogin.headers.get('set-cookie').split(';')[0];assert.notEqual(anotherCookie,cookie);
 const anotherSession=await request('/api/me',{headers:{Cookie:anotherCookie}});assert.equal(anotherSession.status,200);const anotherCsrf=(await anotherSession.json()).csrf;
 const filesBefore=await readdir(path.join(directory,'uploads'));
 const valid=new FormData();valid.append('image',new Blob([await readFile('public/images/avatar.webp')],{type:'image/webp'}),'avatar.webp');
 const denied=await request(endpoint,{method:'POST',headers:{Cookie:anotherCookie,'x-csrf-token':anotherCsrf,'X-Forwarded-For':'198.51.100.15','x-vercel-forwarded-for':'198.51.100.16'},body:valid});
 assert.equal(denied.status,429);assert.equal((await denied.json()).code,'RATE_LIMITED');assert.match(denied.headers.get('cache-control'),/no-store/);assert.ok(Number(denied.headers.get('retry-after'))>0);
 assert.deepEqual(await readdir(path.join(directory,'uploads')),filesBefore);
 assert.equal((await request('/api/profile-settings',{headers:headers()})).status,200);
});
test('Liquid Glass is optional and keeps its settings when disabled',async()=>{
 const endpoint='/api/profile-settings';
 const fixture=structuredClone(initialProfile);
 delete fixture.appearance.liquidGlass;
 assert.equal((await request(endpoint,{method:'PUT',headers:headers(),body:JSON.stringify(fixture)})).status,200);
 const legacy=await (await request(endpoint,{headers:headers()})).json();
 assert.equal(legacy.profile.appearance.liquidGlass,true);
 fixture.appearance.liquidGlass='false';
 assert.equal((await request(endpoint,{method:'PUT',headers:headers(),body:JSON.stringify(fixture)})).status,400);
 Object.assign(fixture.appearance,{liquidGlass:false,glass:73,blur:31});
 assert.equal((await request(endpoint,{method:'PUT',headers:headers(),body:JSON.stringify(fixture)})).status,200);
 assert.equal((await publishCurrentDraft()).status,200);
 const published=await (await request('/api/profiles/'+fixture.username)).json();
 const {liquidGlass,glass,blur}=published.profile.appearance;
 assert.deepEqual({liquidGlass,glass,blur},{liquidGlass:false,glass:73,blur:31});
});

test('liquid metal persists as a fixed finish without losing saved glass settings',async()=>{
 const endpoint='/api/profile-settings';
 const fixture=structuredClone(initialProfile);
 Object.assign(fixture.appearance,{buttonFinish:'paint',glass:73,blur:22});
 assert.equal((await request(endpoint,{method:'PUT',headers:headers(),body:JSON.stringify(fixture)})).status,400);
 fixture.appearance.buttonFinish='metal';
 assert.equal((await request(endpoint,{method:'PUT',headers:headers(),body:JSON.stringify(fixture)})).status,200);
 assert.equal((await publishCurrentDraft()).status,200);
 const {profile}=await (await request('/api/profiles/'+fixture.username)).json();
 assert.deepEqual([profile.appearance.buttonFinish,profile.appearance.glass,profile.appearance.blur],['metal',73,22]);
});

test('color opacity survives validation, draft storage and publication',async()=>{
 const profile=structuredClone(initialProfile);
 profile.appearance.background='#22222280';
 profile.appearance.lightBackground='#E9E9E900';
 profile.appearance.accent='#FFFFFFA0';
 const bad=structuredClone(profile);
 bad.appearance.background='#123456xx';
 assert.equal((await request('/api/profile-settings',{method:'PUT',headers:headers(),body:JSON.stringify(bad)})).status,400);
 assert.equal((await request('/api/profile-settings',{method:'PUT',headers:headers(),body:JSON.stringify(profile)})).status,200);
 const draft=await (await request('/api/profile-settings',{headers:headers()})).json();
 assert.equal(draft.profile.appearance.background,'#22222280');
 assert.equal(draft.publishedUsername,initialProfile.username);
 assert.equal((await publishCurrentDraft()).status,200);
 const published=await (await request('/api/profiles/'+initialProfile.username)).json();
 assert.equal(published.profile.appearance.lightBackground,'#E9E9E900');
 assert.equal(published.profile.appearance.accent,'#FFFFFFA0');
});

test('publishing makes the saved draft public and updates metadata',async()=>{
 const profile=structuredClone(initialProfile);profile.name='Ana $& Lia';profile.seo.title='Título atualizado';profile.links[0].visible=false;
 await request('/api/profile-settings',{method:'PUT',headers:headers(),body:JSON.stringify(profile)});
 const beforePublish=await (await fetch(origin+'/'+profile.username)).text();
 assert.match(beforePublish,/<title>Alex Morgan<\/title>/);
 assert.equal((await publishCurrentDraft()).status,200);
 const published=(await (await request('/api/profile')).json()).profile;
 assert.equal(published.name,'Ana $& Lia');assert.equal(published.links.length,profile.links.length-1);assert.ok(published.links.every(l=>l.visible));
 const html=await (await fetch(origin+'/'+profile.username)).text();assert.match(html,/<title>Ana \$&amp; Lia<\/title>/);assert.match(html,/property="og:title" content="Título atualizado"/);assert.match(html,/property="og:image"/);
});
test('profile editor rejects new hyphenated names and publishes an allowed dotted URL',async()=>{
 const endpoint='/api/profile-settings';
 const fixture={...structuredClone(initialProfile),username:'new-name'};
 const put=()=>request(endpoint,{method:'PUT',headers:headers(),body:JSON.stringify(fixture)});
 assert.equal((await put()).status,400);
 fixture.username='.Dan_23';
 assert.equal((await put()).status,200);
 assert.equal((await publishCurrentDraft()).status,200);
 const response=await request('/.dan_23');
 assert.equal(response.status,200);
 const published=await (await request('/api/profiles/.dan_23')).json();
 assert.equal(published.profile.username,'.dan_23');
});
test('publishing stale draft revision is rejected atomically instead of exposing another saved draft',async()=>{
 const first=structuredClone(initialProfile);first.name='First confirmed draft';
 const second=structuredClone(initialProfile);second.name='Second private draft';
 async function save(profile){const response=await request('/api/profile-settings',{method:'PUT',headers:headers(),body:JSON.stringify(profile)});assert.equal(response.status,200);return (await response.json()).revision;}
 const before=(await (await request('/api/profile')).json()).profile.name;
 const firstRevision=await save(first);const secondRevision=await save(second);assert.notEqual(firstRevision,secondRevision);
 const publish=revision=>request('/api/profile-settings/publish',{method:'POST',headers:headers(),body:JSON.stringify({revision})});
 assert.equal((await publish(firstRevision)).status,409);assert.equal((await (await request('/api/profile')).json()).profile.name,before);
 assert.equal((await publish(secondRevision)).status,200);assert.equal((await (await request('/api/profile')).json()).profile.name,second.name);
});
test('logout revokes the stored session immediately',async()=>{
 assert.equal((await request('/api/logout',{method:'POST',headers:headers()})).status,200);
 assert.equal((await request('/api/profile-settings',{headers:headers()})).status,401);
});
test('failed login attempts are rate limited',async()=>{
 let response;
 for(let i=0;i<11;i++) response=await request('/api/login',{method:'POST',body:JSON.stringify({email:'blocked@example.com',password:'invalid-password'})});
 assert.equal(response.status,429);
});

 test('crawler resources are public and contain only intentional canonical routes',async()=>{
  const robots=await request('/robots.txt');
  assert.equal(robots.status,200);assert.match(robots.headers.get('content-type'),/text\/plain/);
  const rules=await robots.text();assert.match(rules,/User-agent: \*/);assert.match(rules,/Allow: \/api\/profiles\//);assert.match(rules,/Disallow: \/api\//);assert.match(rules,/Sitemap: https:\/\/www\.dwya\.lat\/sitemap\.xml/);
  const sitemap=await request('/sitemap.xml');assert.equal(sitemap.status,200);assert.match(sitemap.headers.get('content-type'),/xml/);
  const xml=await sitemap.text();assert.deepEqual([...xml.matchAll(/<loc>(.*?)<\/loc>/g)].map(m=>m[1]),['https://www.dwya.lat/']);
  const api=await request('/api/profile');assert.match(api.headers.get('x-robots-tag'),/noindex/);
  const login=await request('/login');assert.match(login.headers.get('x-robots-tag'),/noindex/);
 });
