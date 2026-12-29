import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { initialProfile } from '../server/schema.js';

const origin = 'https://www.example.test';
const authOrigin = 'https://dwya-auth-test.invalid';
const ownerId = 'c4076b14-4ca6-465a-b823-019d13e20a50';
const siteAdminId = 'b84f8043-1c55-4b76-9be5-aad47e7740fe';
const realFetch = globalThis.fetch;
let registeredDraft, signupLookups = [], signupRequests = 0, uniqueConflict = false;
let server, url, providerResponse, submittedEmail, calls = 0, signOutStatus = 204, signOutScope;
const mockUser = { id: ownerId, email: 'owner@example.test', email_confirmed_at: '2026-01-01T00:00:00Z', user_metadata: { role:'admin' } };
const mockSiteAdmin = { ...mockUser, id:siteAdminId, email:'site-admin@example.test', user_metadata:{} };
const deletedUsers = new Set();
const storageObjects = new Map();
const destructiveCalls = [];
let tokenRequests = 0, storageRemoveStatus = 200;
const encode = data => Buffer.from(JSON.stringify(data)).toString('base64url');
function makeAccess(id,sessionId,expiresAt=Math.floor(Date.now()/1000)+3600) {
  const segments = encode({ alg: 'HS256', typ: 'JWT' }) + '.' + encode({ sub:id, ...(sessionId?{session_id:sessionId}:{}), exp:expiresAt });
  return segments + '.' + createHmac('sha256', 'fixture-key-for-local-provider').update(segments).digest('base64url');
}
const mockAccess = makeAccess(ownerId);
const mockAdminAccess = makeAccess(siteAdminId);
const mockSessionFor = user => Response.json({ access_token:user.id===siteAdminId?mockAdminAccess:mockAccess, refresh_token:'mock-refresh', expires_in:3600, token_type:'bearer', user });
const mockSession = () => mockSessionFor(mockUser);
function fixtureUser(init) {
  const token = new Headers(init?.headers).get('authorization');
  return token===`Bearer ${mockAdminAccess}` ? mockSiteAdmin : mockUser;
}
const previous = Object.fromEntries(['APP_ORIGIN', 'NODE_ENV', 'SUPABASE_URL', 'SUPABASE_PUBLISHABLE_KEY', 'SESSION_COOKIE_KEY', 'SUPABASE_SECRET_KEY', 'ENABLE_PUBLIC_SIGNUP', 'SITE_ADMIN_IDS','VERCEL'].map(key => [key, process.env[key]]));

before(async () => {
  Object.assign(process.env, { VERCEL:'1', SUPABASE_SECRET_KEY:'test-service-key', ENABLE_PUBLIC_SIGNUP:'true', SITE_ADMIN_IDS:siteAdminId, APP_ORIGIN: origin, NODE_ENV: 'production', SUPABASE_URL: authOrigin, SUPABASE_PUBLISHABLE_KEY: 'test-publishable-key', SESSION_COOKIE_KEY: Buffer.alloc(32, 11).toString('base64url') });
  globalThis.fetch = async (input, init) => {
    const target = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    assert.equal(target.origin, authOrigin, 'The provider client must not contact any real service');
    calls += 1;
    if (target.pathname === '/auth/v1/token') {
      tokenRequests += 1;
      submittedEmail = JSON.parse(init.body).email;
      return providerResponse();
    }
    if (target.pathname === '/rest/v1/rpc/dwya_username_available') {
      const {p_username}=JSON.parse(init.body);
      signupLookups.push(p_username);
      return Response.json(p_username!=='taken');
    }
    if (target.pathname === '/rest/v1/rpc/dwya_initialize_account') {
      if (uniqueConflict) return Response.json({code:'23505',message:'duplicate login name'},{status:409});
      registeredDraft=JSON.parse(init.body).p_draft;
      return Response.json(true);
    }
    if (target.pathname === '/rest/v1/rpc/dwya_login_email') return Response.json('owner@example.test');
    if (target.pathname === '/auth/v1/signup') {
      signupRequests+=1;
      return Response.json({user:{id:ownerId,email:'newuser@example.test'}});
    }
    if (target.pathname === '/auth/v1/verify') return mockSession();
    if (target.pathname === '/auth/v1/user') {
      const user=fixtureUser(init);
      return deletedUsers.has(user.id)
        ? Response.json({code:'user_not_found',message:'Mock user not found'},{status:404})
        : Response.json(user);
    }
    if (target.pathname === '/storage/v1/object/list/profile-images') {
      const {prefix, offset=0, limit=100} = JSON.parse(init.body);
      const normalizedPrefix=prefix.replace(/\/$/,'');
      destructiveCalls.push(['list',normalizedPrefix]);
      return Response.json((storageObjects.get(normalizedPrefix)||[]).slice(offset,offset+limit).map(name=>({id:name,name})));
    }
    if (target.pathname === '/storage/v1/object/profile-images' && init.method === 'DELETE') {
      const {prefixes} = JSON.parse(init.body);
      destructiveCalls.push(['remove',prefixes]);
      if(storageRemoveStatus!==200) return Response.json({message:'Mock storage outage'},{status:storageRemoveStatus});
      for(const fullPath of prefixes){
        const [id,name]=fullPath.split('/');
        storageObjects.set(id,(storageObjects.get(id)||[]).filter(object=>object!==name));
      }
      return Response.json(prefixes.map(name=>({name})));
    }
    if (target.pathname.startsWith('/auth/v1/admin/users/') && init.method === 'GET') {
      const id=target.pathname.split('/').at(-1);
      assert.equal(new Headers(init.headers).get('apikey'),'test-service-key');
      assert.ok([ownerId,siteAdminId].includes(id));
      const user=id===siteAdminId?mockSiteAdmin:mockUser;
      return Response.json(user);
    }
    if (target.pathname.startsWith('/auth/v1/admin/users/') && init.method === 'DELETE') {
      const id=target.pathname.split('/').at(-1);
      destructiveCalls.push(['delete',id,JSON.parse(init.body).should_soft_delete]);
      deletedUsers.add(id);
      return Response.json({});
    }
    if (target.pathname === '/auth/v1/logout') {
      signOutScope = target.searchParams.get('scope');
      return signOutStatus === 204 ? new Response(null, { status: 204 }) : Response.json({ message: 'mock outage' }, { status: signOutStatus });
    }
    if (target.pathname === '/rest/v1/profiles') {
      if (target.searchParams.has('username')) {
        assert.equal(target.searchParams.get('select'),'published,updated_at');
        const found=target.searchParams.get('username')==='eq.public-admin';
        return Response.json(found?[{published:{...structuredClone(initialProfile),name:'Admin & autor',username:'public-admin',seo:{title:'Site',description:'Descrição',image:''}},updated_at:'2026-01-02T00:00:00Z'}]:[]);
      }
      const user=fixtureUser(init);
      assert.equal(target.searchParams.get('owner_id'),`eq.${user.id}`);
      assert.equal(target.searchParams.get('select'),'username,updated_at');
      return Response.json(user.id===siteAdminId?[{username:'public-admin',updated_at:'2026-01-02T00:00:00Z'}]:[]);
    }
    if (target.pathname === '/rest/v1/profile_drafts') {
      const user=fixtureUser(init);
      assert.equal(target.searchParams.get('owner_id'),`eq.${user.id}`);
      if (deletedUsers.has(user.id)) return Response.json([]);
      const row={owner_id:user.id,draft:{username:user.id===siteAdminId?'site-admin':'fixture-owner'},updated_at:'2026-01-01T00:00:00Z'};
      return new Headers(init?.headers).get('accept')==='application/vnd.pgrst.object+json' ? Response.json(row) : Response.json([row]);
    }
    throw new Error('Unexpected mock route');
  };
  const { default: app } = await import('../server/cloud.js');
  const {createPageHandler} = await import('../api/page.js');
  const {createAdminPageHandler} = await import('../api/admin-page.js');
  const {createNotFoundHandler} = await import('../api/not-found.js');
  const {default:express} = await import('express');
  const integration = express();
  const shell = await readFile('index.html','utf8');
  integration.use('/api/page',createPageHandler(async()=>shell));
  integration.use('/api/admin-page',createAdminPageHandler(async()=>shell));
  integration.use('/api/not-found',createNotFoundHandler(async()=>shell));
  integration.use(app);
  server = integration.listen(0, '127.0.0.1');
  await once(server, 'listening');
  url = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) {
    server.close();
    await once(server, 'close');
  }
  globalThis.fetch = realFetch;
  for (const [key, value] of Object.entries(previous)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

const login = (headers = {}) => realFetch(url + '/api/login', {
  method: 'POST',
  headers: { Origin: origin, 'Content-Type': 'application/json', ...headers },
  body: JSON.stringify({ email: ' Owner@Example.TEST ', password: 'test password' }),
});

test('cloud login preserves the response contract and issues protected cookies', async () => {
  providerResponse = mockSession;
  const response = await login();
  assert.equal(response.status, 200);
  assert.equal(submittedEmail, 'owner@example.test');
  assert.deepEqual(await response.json(), {ok:true});
  const cookies = response.headers.getSetCookie();
  assert.equal(cookies.length, 2);
  for (const cookie of cookies) {
    assert.match(cookie, /^__Host-dwya-v2-(access|refresh)=/);
    assert.match(cookie, /; HttpOnly/);
    assert.match(cookie, /; Secure/);
    assert.match(cookie, /; SameSite=Strict/);
    assert.match(cookie, /; Path=\//);
    assert.doesNotMatch(cookie, /; Domain=/);
    assert(!cookie.includes(mockAccess) && !cookie.includes('mock-refresh'),'Provider credentials must not appear in the browser cookie');
  }
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('cloud login distinguishes provider downtime from invalid credentials', async () => {
  for (const [status, expected] of [[503, 503], [429, 429], [400, 401]]) {
    providerResponse = () => Response.json({ message: 'mock failure' }, { status });
    const response = await login();
    assert.equal(response.status, expected);
    assert.equal(typeof (await response.json()).error, 'string');
    assert.equal(response.headers.getSetCookie().length, 0);
  }
});

test('cloud private session lookup without a browser session does not call the provider', async () => {
  const before = calls;
  const response = await realFetch(url + '/api/me');
  assert.equal(response.status, 401);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(calls, before);
});

test('cloud logout revokes only the current session and removes cookies before responding', async () => {
  for (const status of [204, 503]) {
    providerResponse = mockSession;
    signOutStatus = status;
    signOutScope = undefined;
    const loggedIn = await login();
    assert.equal(loggedIn.status, 200);
    const cookie = loggedIn.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
    const session = await realFetch(url + '/api/me', { headers: { Cookie: cookie } });
    assert.equal(session.status, 200);
    const { csrf } = await session.json();
    assert.match(csrf, /^[a-f0-9]{64}$/);
    const response = await realFetch(url + '/api/logout', {
      method: 'POST',
      headers: { Origin: origin, Cookie: cookie, 'x-csrf-token': csrf },
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true });
    assert.equal(signOutScope, 'local');
    const cookies = response.headers.getSetCookie();
    assert.equal(cookies.length, 2);
    for (const value of cookies) {
      assert.match(value, /^__Host-dwya-v2-(access|refresh)=;/);
      assert.match(value, /Expires=Thu, 01 Jan 1970/);
      assert.doesNotMatch(value, /Max-Age=/);
    }
  }
});

test('registration checks the name and returns acceptance without issuing session cookies',async()=>{
  const response=await realFetch(url+'/api/auth/register',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},
    body:JSON.stringify({username:'NEWUSER',email:'newuser@example.test',password:'test password 1234'})});
  assert.equal(response.status,202);
  assert.deepEqual(await response.json(),{ok:true});
  assert.equal(response.headers.getSetCookie().length,0);
  assert.equal(registeredDraft.username,'newuser');
  assert.deepEqual(registeredDraft.links,[]);
});

const registerName = (username, password = 'aB3!eF7?',address='192.0.2.10') => realFetch(url+'/api/auth/register',{
  method:'POST', headers:{Origin:origin,'Content-Type':'application/json','x-vercel-forwarded-for':address},
  body:JSON.stringify({username,email:'newuser@example.test',password}),
});

test('registration validates the new bounds before contacting the provider',async()=>{
  const previousCalls=calls;
  assert.equal((await registerName('x','aB3!eF7')).status,400);
  assert.equal((await registerName('x'.repeat(15))).status,400);
  assert.equal(calls,previousCalls);
  for(const username of ['x','x2','x2b','x'.repeat(14)]){
    const response=await registerName(username,'aB3!eF7?','192.0.2.13');
    assert.equal(response.status,202);
    assert.equal(registeredDraft.username,username);
  }
});

test('already used usernames are rejected on every attempt before sending email',async()=>{
  const before=signupRequests;
  for(const username of ['TaKeN','taken']){
    const response=await registerName(username,'aB3!eF7?','192.0.2.11');
    assert.equal(response.status,409);
    assert.match((await response.json()).error,/em uso/);
  }
  assert.deepEqual(signupLookups.slice(-2),['taken','taken']);
  assert.equal(signupRequests,before);
});

test('a concurrent uniqueness conflict still rejects the duplicate username',async()=>{
  uniqueConflict=true;
  try{
    const response=await registerName('competing.name','aB3!eF7?','192.0.2.12');
    assert.equal(response.status,409);
    assert.match((await response.json()).error,/em uso/);
    assert.equal(response.headers.getSetCookie().length,0);
  }finally{
    uniqueConflict=false;
  }
});

test('email verification does not start a browser session',async()=>{
  signOutStatus=204;
  const response=await realFetch(url+'/api/auth/verify',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},
    body:JSON.stringify({email:'newuser@example.test',code:'012345'})});
  assert.equal(response.status,200);
  assert.equal(response.headers.getSetCookie().length,0);
});

test('username login resolves the email on the backend only',async()=>{
  providerResponse=mockSession;
  const response=await realFetch(url+'/api/login',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},
    body:JSON.stringify({identifier:'fixture-owner',password:'test password'})});
  assert.equal(response.status,200);
  assert.equal(submittedEmail,'owner@example.test');
  assert.deepEqual(await response.json(),{ok:true});
});

const adminOverview = cookie => realFetch(url+'/api/admin/overview',{headers:cookie?{Cookie:cookie}:{}});
const profileSettings = cookie => realFetch(url+'/api/profile-settings',{headers:cookie?{Cookie:cookie}:{}});
const deleteAccount = (headers = {}, body = { password:'test password' }) => realFetch(url+'/api/profile-settings/account',{
  method:'DELETE', headers:{Origin:origin,'Content-Type':'application/json',...headers}, body:JSON.stringify(body),
});
async function fixtureBrowserSession(user=mockUser) {
  providerResponse=()=>mockSessionFor(user);
  const loggedIn=await login();
  assert.equal(loggedIn.status,200);
  const cookie=loggedIn.headers.getSetCookie().map(value=>value.split(';')[0]).join('; ');
  const session=await realFetch(url+'/api/me',{headers:{Cookie:cookie}});
  assert.equal(session.status,200);
  const {csrf}=await session.json();
  assert.match(csrf,/^[a-f0-9]{64}$/);
  return {Cookie:cookie,'x-csrf-token':csrf};
}

test('site administration requires the server allowlist and exposes no private records',async()=>{
  assert.equal((await adminOverview()).status,401);
  const profileOwner=await fixtureBrowserSession();
  assert.equal((await adminOverview(profileOwner.Cookie)).status,403,'Editable user metadata must be ignored');
  const siteAdmin=await fixtureBrowserSession(mockSiteAdmin);
  const response=await adminOverview(siteAdmin.Cookie);
  assert.equal(response.status,200);
  assert.equal(response.headers.get('cache-control'),'no-store');
  const data=await response.json();
  assert.deepEqual(Object.keys(data).sort(),['projectMode','registrationEnabled']);
  assert.equal(data.registrationEnabled,true);
  assert.equal(typeof data.projectMode,'string');
});

test('the Vercel admin page function protects visitors and users but serves the verified administrator',async()=>{
  const page='/api/admin-page';
  const member=await fixtureBrowserSession();
  const admin=await fixtureBrowserSession(mockSiteAdmin);
  for (const [session,status] of [[{},404],[member,404],[admin,200]]) {
   const response=await realFetch(url+page,{headers:session,redirect:'manual'});
   assert.equal(response.status,status);
   assert.equal(response.headers.get('location'),null);
   assert.match(response.headers.get('cache-control'),/no-store/);
   assert.match(response.headers.get('x-robots-tag'),/noindex/);
   const text=await response.text();
   if(status===404)assert.match(text,/data-dwya-page="not-found"/);
   else assert.match(text,/<title>Administração do site \| dwya<\/title>/);
  }
  for (const address of ['/api/not-found?kind=admin&username=public-admin','/api/page?kind=admin&username=admin','/api/page?username=inexistente']) {
   const response=await realFetch(url+address,{headers:admin,redirect:'manual'});
   assert.equal(response.status,404);
   assert.match(await response.text(),/data-dwya-page="not-found"/);
  }
  const publicPage=await realFetch(url+'/api/page?username=public-admin');
  assert.equal(publicPage.status,200);
  assert.match(await publicPage.text(),/<title>Admin &amp; autor<\/title>/);
});

test('authenticated users open only their own profile settings, not through legacy admin routes',async()=>{
  assert.equal((await profileSettings()).status,401);
  const profileOwner=await fixtureBrowserSession();
  const response=await profileSettings(profileOwner.Cookie);
  assert.equal(response.status,200);
  const data=await response.json();
  assert.equal(data.profile.username,'fixture-owner');
  assert.equal(data.publishedUsername,null);
  assert.equal(data.publishedAt,null);
  assert.equal(data.canDeleteAccount,true);
  const legacy=await realFetch(url+'/api/admin/profile',{headers:{Cookie:profileOwner.Cookie}});
  assert.equal(legacy.status,404);
});

test('provider refresh cannot silently replace a verified native session ID',async()=>{
 const {createSessionCodec}=await import('../server/session-envelope.js');
 const prior='11111111-1111-4111-8111-111111111111',replacement='22222222-2222-4222-8222-222222222222';
 const previousToken=makeAccess(ownerId,prior,Math.floor(Date.now()/1000)-60);
 const seal=await createSessionCodec(process.env.SESSION_COOKIE_KEY).seal({access_token:previousToken,refresh_token:'fixture-refresh'},ownerId);
 const Cookie='__Host-dwya-v2-access='+seal.cookies[0]+'; __Host-dwya-v2-refresh='+seal.cookies[1];
 providerResponse=()=>Response.json({access_token:makeAccess(ownerId,replacement),refresh_token:'fixture-new-refresh',expires_in:3600,token_type:'bearer',user:mockUser});
 const response=await realFetch(url+'/api/me',{headers:{Cookie}});
 assert.equal(response.status,401);assert.equal(response.headers.getSetCookie().length,0);
 providerResponse=mockSession;
});
test('site administrator is protected from self-deletion',async()=>{
  const admin=await fixtureBrowserSession(mockSiteAdmin);
  const settings=await profileSettings(admin.Cookie);
  assert.equal(settings.status,200);
  const profile=await settings.json();
  assert.equal(profile.canDeleteAccount,false);
  assert.equal(profile.profile.username,'site-admin');
  assert.equal(profile.publishedUsername,'public-admin');
  assert.equal(profile.publishedAt,'2026-01-02T00:00:00Z');
  const beforeCalls=destructiveCalls.length, beforeTokens=tokenRequests;
  assert.equal((await deleteAccount(admin)).status,403);
  assert.equal(destructiveCalls.length,beforeCalls);
  assert.equal(tokenRequests,beforeTokens);
});

test('account deletion needs session, origin, CSRF and a strict password-only body',async()=>{
  const headers=await fixtureBrowserSession();
  const beforeCalls=destructiveCalls.length, beforeTokens=tokenRequests;
  assert.equal((await deleteAccount()).status,401);
  assert.equal((await deleteAccount({...headers,Origin:'https://other.example.test'})).status,403);
  assert.equal((await deleteAccount({Cookie:headers.Cookie})).status,403);
  assert.equal((await deleteAccount({...headers,'x-csrf-token':'0'.repeat(64)})).status,403);
  assert.equal((await deleteAccount(headers,{})).status,400);
  assert.equal((await deleteAccount(headers,{password:'test password',userId:siteAdminId})).status,400);
  assert.equal(destructiveCalls.length,beforeCalls);
  assert.equal(tokenRequests,beforeTokens);
});

test('account deletion stops before storage if the password or reconfirmed identity is wrong',async()=>{
  const headers=await fixtureBrowserSession();
  const beforeCalls=destructiveCalls.length;
  providerResponse=()=>Response.json({code:'invalid_credentials',message:'Mock invalid credentials'},{status:400});
  const wrong=await deleteAccount(headers);
  assert.ok([401,403].includes(wrong.status),'An incorrect password must fail closed');
  providerResponse=()=>mockSessionFor(mockSiteAdmin);
  const other=await deleteAccount(headers);
  assert.ok([401,403].includes(other.status),'A different verified user must fail closed');
  assert.equal(destructiveCalls.length,beforeCalls);
});

test('a Storage removal failure prevents Auth account deletion',async()=>{
  const headers=await fixtureBrowserSession();
  storageObjects.set(ownerId,['old-avatar.webp']);
  const beforeCalls=destructiveCalls.length;
  storageRemoveStatus=503;
  try{
    const response=await deleteAccount(headers);
    assert.equal(response.status,503);
    assert.ok(destructiveCalls.slice(beforeCalls).some(([operation])=>operation==='remove'));
    assert.ok(!destructiveCalls.slice(beforeCalls).some(([operation])=>operation==='delete'));
  }finally{
    storageRemoveStatus=200;
  }
});

test('verified self-deletion clears only the caller, associated media, and both browser cookies',async()=>{
  const headers=await fixtureBrowserSession();
  const ownMedia=['avatar.webp','banner.webp',...Array.from({length:99},(_,index)=>`old-${index}.webp`)];
  storageObjects.set(ownerId,ownMedia);
  storageObjects.set(siteAdminId,['other-avatar.webp']);
  const beforeCalls=destructiveCalls.length, beforeTokens=tokenRequests;
  const response=await deleteAccount(headers);
  assert.equal(response.status,200);
  assert.deepEqual(await response.json(),{ok:true});
  assert.equal(tokenRequests,beforeTokens+1);
  assert.equal(submittedEmail,mockUser.email);
  const ordered=destructiveCalls.slice(beforeCalls);
  const lists=ordered.filter(([op])=>op==='list');
  assert.ok(lists.length>=2,'All pages must be checked');
  assert.ok(lists.every(([,prefix])=>prefix===ownerId));
  assert.deepEqual(ordered.filter(([op])=>op==='remove').flatMap(([,keys])=>keys).sort(),ownMedia.map(name=>`${ownerId}/${name}`).sort());
  assert.deepEqual(ordered.at(-1),['delete',ownerId,false]);
  assert.deepEqual(storageObjects.get(ownerId),[]);
  assert.deepEqual(storageObjects.get(siteAdminId),['other-avatar.webp']);
  const cookies=response.headers.getSetCookie();
  assert.equal(cookies.length,2);
  for(const cookie of cookies){
    assert.match(cookie,/^__Host-dwya-v2-(access|refresh)=;/);
    assert.match(cookie,/Expires=Thu, 01 Jan 1970/);
  }
  assert.equal((await profileSettings(headers.Cookie)).status,401);
});

test('cloud signup quota cannot be bypassed with untrusted forwarding and rejects before provider',async()=>{
 const address='192.0.2.80';const before=signupRequests;
 for(let i=0;i<5;i++)assert.equal((await registerName('quota'+i,'aB3!eF7?',address)).status,202);
 const denied=await realFetch(url+'/api/auth/register',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json','x-vercel-forwarded-for':address,'x-forwarded-for':'192.0.2.81'},body:JSON.stringify({username:'quota6',email:'fixture@example.test',password:'aB3!eF7?'})});
 assert.equal(denied.status,429);assert.ok(denied.headers.get('retry-after'));assert.match(denied.headers.get('cache-control'),/no-store/);assert.equal(signupRequests-before,5);
});