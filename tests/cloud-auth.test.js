import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHmac } from 'node:crypto';

const origin = 'https://www.example.test';
const authOrigin = 'https://dwya-auth-test.invalid';
const ownerId = 'c4076b14-4ca6-465a-b823-019d13e20a50';
const realFetch = globalThis.fetch;
let registeredDraft, signupLookups = [], signupRequests = 0, uniqueConflict = false;
let server, url, providerResponse, submittedEmail, calls = 0, signOutStatus = 204, signOutScope;
const mockUser = { id: ownerId, email: 'owner@example.test', email_confirmed_at: '2026-01-01T00:00:00Z' };
const encode = data => Buffer.from(JSON.stringify(data)).toString('base64url');
const segments = encode({ alg: 'HS256', typ: 'JWT' }) + '.' + encode({ sub: ownerId, exp: Math.floor(Date.now() / 1000) + 3600 });
const mockAccess = segments + '.' + createHmac('sha256', 'fixture-key-for-local-provider').update(segments).digest('base64url');
const mockSession = () => Response.json({ access_token: mockAccess, refresh_token: 'mock-refresh', expires_in: 3600, token_type: 'bearer', user: mockUser });
const previous = Object.fromEntries(['APP_ORIGIN', 'NODE_ENV', 'SUPABASE_URL', 'SUPABASE_PUBLISHABLE_KEY', 'SESSION_COOKIE_KEY', 'SUPABASE_SECRET_KEY', 'ENABLE_PUBLIC_SIGNUP'].map(key => [key, process.env[key]]));

before(async () => {
  Object.assign(process.env, { SUPABASE_SECRET_KEY:'test-service-key', ENABLE_PUBLIC_SIGNUP:'true', APP_ORIGIN: origin, NODE_ENV: 'production', SUPABASE_URL: authOrigin, SUPABASE_PUBLISHABLE_KEY: 'test-publishable-key', SESSION_COOKIE_KEY: Buffer.alloc(32, 11).toString('base64url') });
  globalThis.fetch = async (input, init) => {
    const target = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    assert.equal(target.origin, authOrigin, 'The provider client must not contact any real service');
    calls += 1;
    if (target.pathname === '/auth/v1/token') {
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
    if (target.pathname === '/auth/v1/user') return Response.json(mockUser);
    if (target.pathname === '/auth/v1/logout') {
      signOutScope = target.searchParams.get('scope');
      return signOutStatus === 204 ? new Response(null, { status: 204 }) : Response.json({ message: 'mock outage' }, { status: signOutStatus });
    }
    if (target.pathname === '/rest/v1/profile_drafts') return Response.json([{ owner_id: ownerId }]);
    throw new Error('Unexpected mock route');
  };
  const { default: app } = await import('../server/cloud.js');
  server = app.listen(0, '127.0.0.1');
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

const registerName = (username, password = 'aB3!eF7?') => realFetch(url+'/api/auth/register',{
  method:'POST', headers:{Origin:origin,'Content-Type':'application/json'},
  body:JSON.stringify({username,email:'newuser@example.test',password}),
});

test('registration validates the new bounds before contacting the provider',async()=>{
  const previousCalls=calls;
  assert.equal((await registerName('x','aB3!eF7')).status,400);
  assert.equal((await registerName('x'.repeat(15))).status,400);
  assert.equal(calls,previousCalls);
  for(const username of ['x','x2','x2b','x'.repeat(14)]){
    const response=await registerName(username);
    assert.equal(response.status,202);
    assert.equal(registeredDraft.username,username);
  }
});

test('already used usernames are rejected on every attempt before sending email',async()=>{
  const before=signupRequests;
  for(const username of ['TaKeN','taken']){
    const response=await registerName(username);
    assert.equal(response.status,409);
    assert.match((await response.json()).error,/em uso/);
  }
  assert.deepEqual(signupLookups.slice(-2),['taken','taken']);
  assert.equal(signupRequests,before);
});

test('a concurrent uniqueness conflict still rejects the duplicate username',async()=>{
  uniqueConflict=true;
  try{
    const response=await registerName('competing-name');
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
