import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHmac, randomUUID } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { accountDraft } from '../server/accounts.js';

const origin = 'https://www.example.test';
const authOrigin = 'https://dwya-auth-test.invalid';
const ownerId = 'c4076b14-4ca6-465a-b823-019d13e20a50';
const siteAdminId = 'b84f8043-1c55-4b76-9be5-aad47e7740fe';
const ownerProviderSid='11111111-1111-4111-8111-111111111111',adminProviderSid='22222222-2222-4222-8222-222222222222';
let rejectProviderSid=null,auditDeniedEvent=null,mfaVerifyCalls=0,nativeFactor=null,denyAdminFactor=false;
const draftRevisions=new Map(),publishedRevisions=new Map();let raceAfterMediaList=false;
const realFetch = globalThis.fetch;
let registeredDraft, signupLookups = [], signupRequests = 0, uniqueConflict = false;
let server, url, providerResponse, submittedEmail, calls = 0, signOutStatus = 204, signOutScope;
const mockUser = { id: ownerId, email: 'owner@example.test', email_confirmed_at: '2026-01-01T00:00:00Z', user_metadata: { role:'admin' } };
const testFactorId='a5feebcd-b9ba-40ec-86f2-999999999999';
const testChallengeId='a5feebcd-b9ba-40ec-86f2-888888888888';
const approvedBackupFactor='a5feebcd-b9ba-40ec-86f2-777777777777',unapprovedFactor='a5feebcd-b9ba-40ec-86f2-666666666666',newBackupFactor='a5feebcd-b9ba-40ec-86f2-555555555555';
const mockSiteAdmin = { ...mockUser, id:siteAdminId, email:'site-admin@example.test', user_metadata:{},factors:[{id:testFactorId,status:'verified',factor_type:'totp',friendly_name:'Fixture'},{id:approvedBackupFactor,status:'verified',factor_type:'totp',friendly_name:'Backup'},{id:unapprovedFactor,status:'verified',factor_type:'totp',friendly_name:'Unapproved'}] };
const deletedUsers = new Set();
const pendingDeletion = new Set(), sessions=new Map(), deletionSessions=new Map(), deletionAttempts=new Map();let lastTouch;
const restrictedValid=a=>{const d=deletionSessions.get(a.p_owner);return pendingDeletion.has(a.p_owner)&&!deletedUsers.has(a.p_owner)&&d?.sid===a.p_sid&&d?.nativeSid===a.p_native_sid;};
let quotaDenied=false, publicationRestricted=false, signupTermsFixture=null;
let publicationRaceStage=null,publicationFailureStage=null,publicationRpcCalls=[],publicationStorageCalls=0;
const publicationRaceMedia=ownerId+'/11111111-2222-4333-8444-555555555556.webp';
const storageObjects = new Map();
const destructiveCalls = [];
const reportFixtureVersion='11111111-2222-4333-8444-555555555555', reportFixtureSafe='11111111-2222-4333-8444-555555555556', reportFixtureHidden='11111111-2222-4333-8444-555555555557', reportFixtureUnsafe='11111111-2222-4333-8444-555555555558';
const reportReferenceCalls=[];
let tokenRequests = 0, storageRemoveStatus = 200, otpRecoveryUser=mockUser, recoveryUpdates=0;
const encode = data => Buffer.from(JSON.stringify(data)).toString('base64url');
function makeAccess(id,aal='aal1',nativeSid=id===siteAdminId?adminProviderSid:ownerProviderSid,expiresAt=Math.floor(Date.now()/1000)+3600) {
  const segments = encode({ alg: 'HS256', typ: 'JWT' }) + '.' + encode({ sub:id, aal, session_id:nativeSid, exp:expiresAt });
  return segments + '.' + createHmac('sha256', 'fixture-key-for-local-provider').update(segments).digest('base64url');
}
const mockAccess = makeAccess(ownerId);
const mockAdminAccess = makeAccess(siteAdminId,'aal2');
const mockAdminAal1Access = makeAccess(siteAdminId,'aal1');
const mockSessionFor = (user,aal='aal2') => Response.json({ access_token:user.id===siteAdminId?(aal==='aal2'?mockAdminAccess:mockAdminAal1Access):mockAccess, refresh_token:'mock-refresh', expires_in:3600, token_type:'bearer', user });
const mockSession = () => mockSessionFor(mockUser);
function fixtureUser(init) {
  const token = new Headers(init?.headers).get('authorization');
  return [`Bearer ${mockAdminAccess}`,`Bearer ${mockAdminAal1Access}`].includes(token) ? mockSiteAdmin : mockUser;
}
const previous = Object.fromEntries(['APP_ORIGIN', 'NODE_ENV', 'SUPABASE_URL', 'SUPABASE_PUBLISHABLE_KEY', 'SESSION_COOKIE_KEY', 'SUPABASE_SECRET_KEY', 'ENABLE_PUBLIC_SIGNUP', 'ENABLE_PWNED_PASSWORDS_CHECK', 'SITE_ADMIN_IDS','SITE_ADMIN_TOTP_FACTORS'].map(key => [key, process.env[key]]));

before(async () => {
  Object.assign(process.env, { SUPABASE_SECRET_KEY:'test-service-key', ENABLE_PUBLIC_SIGNUP:'true', ENABLE_PWNED_PASSWORDS_CHECK:'false', SITE_ADMIN_IDS:siteAdminId, SITE_ADMIN_TOTP_FACTORS:JSON.stringify({[siteAdminId]:[testFactorId,approvedBackupFactor]}), APP_ORIGIN: origin, NODE_ENV: 'production', SUPABASE_URL: authOrigin, SUPABASE_PUBLISHABLE_KEY: 'test-publishable-key', SESSION_COOKIE_KEY: Buffer.alloc(32, 11).toString('base64url') });
  globalThis.fetch = async (input, init) => {
    const target = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    assert.equal(target.origin, authOrigin, 'The provider client must not contact any real service');
    calls += 1;
    if (target.pathname === '/auth/v1/token') {
      tokenRequests += 1;
      submittedEmail = JSON.parse(init.body).email;
      return providerResponse();
    }

    if(target.pathname.startsWith('/rest/v1/rpc/dwya_')){
      assert.equal(new Headers(init.headers).get('apikey'),'test-service-key','RPC must be service-only');
      const name=target.pathname.split('/').at(-1), args=JSON.parse(init.body);
      if(name==='dwya_consume_quota')return Response.json(!quotaDenied);
      if(name==='dwya_create_signup_intent')return Response.json(true);
      if(name==='dwya_audit_event')return Response.json(args.p_event!==auditDeniedEvent);
      if(name==='dwya_admin_factor_valid')return Response.json(!denyAdminFactor&&args.p_owner===siteAdminId&&args.p_native_sid===adminProviderSid&&args.p_factor_id===nativeFactor);
      if(name==='dwya_pending_signup')return Response.json(null);
      if(name==='dwya_create_session'){
        assert.equal(args.p_provider_sid,args.p_owner===siteAdminId?adminProviderSid:ownerProviderSid);
        if(args.p_provider_sid===rejectProviderSid||deletedUsers.has(args.p_owner)||pendingDeletion.has(args.p_owner))return Response.json(false);
        assert.match(args.p_sid,/^[a-f0-9-]{36}$/);assert.ok(Date.parse(args.p_exp)<=Date.now()+3600000);
        sessions.set(args.p_sid,args.p_owner);return Response.json(true);
      }
      if(name==='dwya_session_valid'){assert.equal(typeof args.p_touch,'boolean');lastTouch=args.p_touch;return Response.json(sessions.get(args.p_sid)===args.p_owner&&!pendingDeletion.has(args.p_owner)&&!deletedUsers.has(args.p_owner));}
      if(name==='dwya_revoke_session'){if(sessions.get(args.p_sid)===args.p_owner)sessions.delete(args.p_sid);return Response.json(true);}
      if(name==='dwya_revoke_all_sessions'){for(const [sid,user] of sessions)if(user===args.p_owner)sessions.delete(sid);deletionSessions.delete(args.p_owner);return Response.json(true);}
      if(name==='dwya_signup_terms')return Response.json(signupTermsFixture);
      if(name==='dwya_get_draft'){
        if(pendingDeletion.has(args.p_owner)||deletedUsers.has(args.p_owner))return Response.json(null);
        const isAdmin=args.p_owner===siteAdminId;
        const draft=accountDraft(isAdmin?'siteadmin':'fixtureowner');draft.username=isAdmin?'site-admin':'fixture-owner';
        const published=isAdmin?{...draft,username:'public-admin'}:null;
        return Response.json({draft,published,draft_revision:draftRevisions.get(args.p_owner)||null,updated_at:'2026-01-01T00:00:00Z',published_username:isAdmin?'public-admin':null,published_at:isAdmin?'2026-01-02T00:00:00Z':null});
      }
      if(name==='dwya_report_profile_referenced'){reportReferenceCalls.push(args);return Response.json(args.p_username==='reference-fixture');}
      if(name==='dwya_get_public_profile'){
         if(args.p_username==='reference-fixture'){
          const published=accountDraft('refdemo');published.username='reference-fixture';published.links=[
           {id:reportFixtureSafe,title:'Public demo',subtitle:'',url:'https://example.invalid/',icon:'globe',customIcon:'',visible:true,featured:false},
           {id:reportFixtureHidden,title:'Hidden demo',subtitle:'',url:'https://example.invalid/hidden',icon:'globe',customIcon:'',visible:false,featured:false},
           {id:reportFixtureUnsafe,title:'Unsafe demo',subtitle:'',url:'javascript:alert(1)',icon:'globe',customIcon:'',visible:true,featured:false}
          ];return Response.json({published,updated_at:'2026-01-02T00:00:00Z',report_revision:reportFixtureVersion});
         }
        if(args.p_username!=='public-admin')return Response.json(null);
        const published=accountDraft('publicadmin');published.username='public-admin';published.name='Admin & autor';published.seo.title='Admin & autor';
        return Response.json({published,updated_at:'2026-01-02T00:00:00Z'});
      }
      if(name==='dwya_begin_deletion'){if(sessions.get(args.p_normal_sid)!==args.p_owner||pendingDeletion.has(args.p_owner))return Response.json(false);pendingDeletion.add(args.p_owner);for(const [sid,user] of sessions)if(user===args.p_owner)sessions.delete(sid);deletionAttempts.set(args.p_owner,args.p_attempt);return Response.json(true);}
      if(name==='dwya_create_deletion_session'){if(!pendingDeletion.has(args.p_owner)||args.p_native_sid!==(args.p_owner===siteAdminId?adminProviderSid:ownerProviderSid))return Response.json(false);assert.ok(Date.parse(args.p_exp)<=Date.now()+300000);deletionSessions.set(args.p_owner,{sid:args.p_sid,nativeSid:args.p_native_sid});return Response.json(true);}
      if(name==='dwya_deletion_session_valid')return Response.json(restrictedValid(args));
      if(name==='dwya_revoke_deletion_session'){if(!restrictedValid(args))return Response.json(false);deletionSessions.delete(args.p_owner);return Response.json(true);}
      if(name==='dwya_claim_deletion_retry'){if(!restrictedValid(args)||deletionAttempts.has(args.p_owner))return Response.json(false);deletionSessions.delete(args.p_owner);deletionAttempts.set(args.p_owner,args.p_attempt);return Response.json(true);}
      if(name==='dwya_renew_deletion_attempt')return Response.json(deletionAttempts.get(args.p_owner)===args.p_attempt&&pendingDeletion.has(args.p_owner));
      if(name==='dwya_finish_deletion_attempt'){if(deletionAttempts.get(args.p_owner)!==args.p_attempt)return Response.json(false);deletionAttempts.delete(args.p_owner);return Response.json(true);}
      if(name==='dwya_deletion_pending')return Response.json(pendingDeletion.has(args.p_owner));
      if(name==='dwya_publication_allowed')return Response.json(!publicationRestricted&&!pendingDeletion.has(args.p_owner));
      if(name==='dwya_media_is_public')return Response.json(false);
      if(name==='dwya_resolve_public_media')return Response.json(null);
      if(name==='dwya_save_draft'){const revision=randomUUID();draftRevisions.set(args.p_owner,revision);return Response.json(revision);}
      if(name==='dwya_media_to_publish'||name==='dwya_promote_media'||name==='dwya_publish_profile'){
        publicationRpcCalls.push(name);
        if(publicationRaceStage===name){publicationRaceStage=null;publicationRestricted=true;}
        if(publicationRestricted)return Response.json(name==='dwya_promote_media'?false:null);
        if(publicationFailureStage===name){publicationFailureStage=null;return Response.json(name==='dwya_promote_media'?false:null);}
        if(draftRevisions.get(args.p_owner)!==args.p_revision)return Response.json({code:'40001',message:'synthetic revision conflict'},{status:409});
        if(name==='dwya_media_to_publish'){
          if(raceAfterMediaList){draftRevisions.set(args.p_owner,randomUUID());raceAfterMediaList=false;}
          return Response.json(publicationRaceStage==='dwya_promote_media'?[publicationRaceMedia]:[]);
        }
        if(name==='dwya_promote_media')return Response.json(true);
        publishedRevisions.set(args.p_owner,args.p_revision);return Response.json('2026-01-01T00:00:00Z');
      }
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
    if(target.pathname==='/auth/v1/factors/'+testFactorId+'/verify'){mfaVerifyCalls++;nativeFactor=testFactorId;return mockSessionFor(mockSiteAdmin,'aal2');}
    if (target.pathname === '/auth/v1/verify') return mockSessionFor(otpRecoveryUser,'aal1');
    if (['/auth/v1/recover','/auth/v1/resend'].includes(target.pathname))return Response.json({});
    if(target.pathname === '/auth/v1/user' && init.method==='PUT'){recoveryUpdates++;return Response.json(fixtureUser(init));}
    if (target.pathname === '/auth/v1/user') {
      const user=fixtureUser(init);
      return deletedUsers.has(user.id)
        ? Response.json({code:'user_not_found',message:'Mock user not found'},{status:404})
        : Response.json(user);
    }
    if(target.pathname.startsWith('/storage/v1/'))publicationStorageCalls++;
    if(publicationRaceStage==='dwya_promote_media'){
      if(target.pathname==='/storage/v1/object/profile-images-staging/'+publicationRaceMedia&&init.method==='GET'){
        assert.equal(new Headers(init.headers).get('apikey'),'test-service-key');
        return new Response(new Uint8Array([1,2,3]),{headers:{'Content-Type':'image/webp'}});
      }
      if(target.pathname==='/storage/v1/object/profile-images/'+publicationRaceMedia&&init.method==='POST'){
        assert.equal(new Headers(init.headers).get('apikey'),'test-service-key');
        assert.equal(new Headers(init.headers).get('x-upsert'),'false');
        return Response.json({Id:'synthetic',Key:'profile-images/'+publicationRaceMedia});
      }
    }
    if (/^\/storage\/v1\/object\/list\/profile-images(?:-staging)?$/.test(target.pathname)) {
      const {prefix, offset=0, limit=100} = JSON.parse(init.body);
      const normalizedPrefix=prefix.replace(/\/$/,'');
      destructiveCalls.push(['list',normalizedPrefix]);
      return Response.json((storageObjects.get(normalizedPrefix)||[]).slice(offset,offset+limit).map(name=>({id:name,name})));
    }
    if (/^\/storage\/v1\/object\/profile-images(?:-staging)?$/.test(target.pathname) && init.method === 'DELETE') {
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
      deletedUsers.add(id);pendingDeletion.delete(id);deletionSessions.delete(id);deletionAttempts.delete(id);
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
        return Response.json(found?[{published:{name:'Admin & autor',seo:{title:'Site',description:'Descrição'}},updated_at:'2026-01-02T00:00:00Z'}]:[]);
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
  const shell = '<html><head><!--site-meta--><!--/site-meta--><title>dwya</title></head><body><div id="root"><!--home-fallback--><!--/home-fallback--></div></body></html>';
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
    assert.match(cookie, /^__Host-dwya-v3-(access|refresh)=/);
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
    assert.equal(response.status, status===204?200:202);
    assert.deepEqual(await response.json(), status===204?{ ok: true }:{ok:true,providerRevocationConfirmed:false});
    assert.equal((await realFetch(url+'/api/me',{headers:{Cookie:cookie}})).status,401);
    assert.equal(signOutScope, 'local');
    const cookies = response.headers.getSetCookie();
    assert.equal(cookies.length, 2);
    for (const value of cookies) {
      assert.match(value, /^__Host-dwya-v3-(access|refresh)=;/);
      assert.match(value, /Expires=Thu, 01 Jan 1970/);
      assert.doesNotMatch(value, /Max-Age=/);
    }
  }
});

test('provider refresh cannot silently replace a verified native session ID',async()=>{
 const {createSessionCodec}=await import('../server/session-envelope.js');
 const replacement='33333333-3333-4333-8333-333333333333';
 const prior=makeAccess(ownerId,'aal1',ownerProviderSid,Math.floor(Date.now()/1000)-60);
 const sealed=await createSessionCodec(process.env.SESSION_COOKIE_KEY).seal({access_token:prior,refresh_token:'fixture-refresh'},ownerId);
 sessions.set(sealed.sid,ownerId);
 const Cookie='__Host-dwya-v3-access='+sealed.cookies[0]+'; __Host-dwya-v3-refresh='+sealed.cookies[1];
 providerResponse=()=>Response.json({access_token:makeAccess(ownerId,'aal1',replacement),refresh_token:'fixture-replacement-refresh',expires_in:3600,token_type:'bearer',user:mockUser});
 try{
  const before=tokenRequests;
  const response=await realFetch(url+'/api/me',{headers:{Cookie}});
  assert.equal(response.status,401);assert.equal(tokenRequests,before+1);
  assert.equal(response.headers.getSetCookie().length,2);
  for(const cookie of response.headers.getSetCookie())assert.match(cookie,/^__Host-dwya-v3-(access|refresh)=;/);
 }finally{sessions.delete(sealed.sid);providerResponse=mockSession;}
});

const registerName=(username,password='aB3!eF7? secure phrase',extras={})=>realFetch(url+'/api/auth/register',{
 method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},
 body:JSON.stringify({username,email:'newuser@example.test',password,passwordConfirmation:password,termsAccepted:true,termsVersion:'synthetic-v1',...extras})
});
test('new registration stays closed without legal release; valid/missing/stale inputs cannot reach provider',async()=>{
 const beforeRequests=signupRequests,beforeLookups=signupLookups.length,beforeTokens=tokenRequests,beforeDraft=registeredDraft;
 for(const fixture of [null,{version:'synthetic-v1',sourceHash:'a'.repeat(64)}]){
  signupTermsFixture=fixture;
  try{
   const options=await realFetch(url+'/api/auth/options');assert.equal(options.status,200);assert.deepEqual(await options.json(),{registration:false,termsVersion:null});
   for(const extras of [{},{termsAccepted:false},{termsAccepted:undefined},{termsVersion:'other-v1'},{passwordConfirmation:'different'}]){
    const response=await registerName('fixtureclosed','aB3!eF7? secure phrase',extras);
    assert.equal(response.status,503);assert.equal((await response.json()).code,'REGISTRATION_CLOSED');assert.equal(response.headers.getSetCookie().length,0);
   }
   assert.equal(signupRequests,beforeRequests);assert.equal(signupLookups.length,beforeLookups);assert.equal(tokenRequests,beforeTokens);assert.equal(registeredDraft,beforeDraft);
  }finally{signupTermsFixture=null;}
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
async function fixtureBrowserSession(user=mockUser,aal='aal2') {
  providerResponse=()=>mockSessionFor(user,aal);
  const loggedIn=await login();
  assert.equal(loggedIn.status,200);
  const cookie=loggedIn.headers.getSetCookie().map(value=>value.split(';')[0]).join('; ');
  const session=await realFetch(url+'/api/me',{headers:{Cookie:cookie}});
  assert.equal(session.status,200);
  const {csrf}=await session.json();
  assert.match(csrf,/^[a-f0-9]{64}$/);
  const initial={Cookie:cookie,'x-csrf-token':csrf};
  if(user.id!==siteAdminId||aal!=='aal2')return initial;
  // Even when the provider returns AAL2 in a password login, BFF remains AAL1 until approved step-up.
  assert.equal((await adminOverview(cookie)).status,403);
  const verified=await realFetch(url+'/api/admin/mfa/verify',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...initial},body:JSON.stringify({factorId:testFactorId,challengeId:testChallengeId,code:'123456'})});
  assert.equal(verified.status,200);const verification=await verified.json();assert.equal(verification.ok,true);
  return {Cookie:verified.headers.getSetCookie().map(value=>value.split(';')[0]).join('; '),'x-csrf-token':verification.csrf};
}

test('site administration requires the server allowlist and AAL2 and exposes no private records',async()=>{
  assert.equal((await adminOverview()).status,401);
  const profileOwner=await fixtureBrowserSession();
  assert.equal((await adminOverview(profileOwner.Cookie)).status,403,'Editable user metadata must be ignored');
  const aal1=await fixtureBrowserSession(mockSiteAdmin,'aal1');
  const denied=await adminOverview(aal1.Cookie);assert.equal(denied.status,403);assert.equal((await denied.json()).code,'MFA_REQUIRED');
  const mfa=await realFetch(url+'/api/admin/mfa/status',{headers:{Cookie:aal1.Cookie}});assert.equal(mfa.status,200);assert.equal((await mfa.json()).aal,'aal1');
  const siteAdmin=await fixtureBrowserSession(mockSiteAdmin);
  const response=await adminOverview(siteAdmin.Cookie);
  assert.equal(response.status,200);
  assert.equal(response.headers.get('cache-control'),'no-store');
  const data=await response.json();
  assert.deepEqual(Object.keys(data).sort(),['projectMode','registrationEnabled']);
  assert.equal(data.registrationEnabled,false);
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
   assert.equal(response.headers.get('referrer-policy'),'no-referrer');
   assert.equal(response.headers.get('permissions-policy'),'camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=(), browsing-topics=()');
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
  assert.equal(data.hasPendingDraft,true);assert.equal(data.publicationAllowed,true);
  assert.equal(data.canDeleteAccount,true);
  const legacy=await realFetch(url+'/api/admin/profile',{headers:{Cookie:profileOwner.Cookie}});
  assert.equal(legacy.status,404);
});

test('site administrator is protected from self-deletion',async()=>{
  const admin=await fixtureBrowserSession(mockSiteAdmin);
  const settings=await profileSettings(admin.Cookie);
  assert.equal(settings.status,200);
  const profile=await settings.json();
  assert.equal(profile.canDeleteAccount,false);
  assert.equal(profile.hasPendingDraft,false);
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
    assert.equal((await profileSettings(headers.Cookie)).status,401,'pending deletion immediately denies prior session');
    assert.ok(pendingDeletion.has(ownerId));
  }finally{
    storageRemoveStatus=200;pendingDeletion.delete(ownerId);deletionAttempts.delete(ownerId);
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
    assert.match(cookie,/^__Host-dwya-v3-(access|refresh)=;/);
    assert.match(cookie,/Expires=Thu, 01 Jan 1970/);
  }
  assert.equal((await profileSettings(headers.Cookie)).status,401);
});

test('pending deletion resumes only behind authenticated settings, and old public retry does not exist',async()=>{
 deletedUsers.delete(ownerId);pendingDeletion.delete(ownerId);storageObjects.set(ownerId,['fixture-avatar.webp']);
 const normal=await fixtureBrowserSession();storageRemoveStatus=503;
 try{
  const failed=await deleteAccount(normal);assert.equal(failed.status,503);assert.equal((await failed.json()).code,'DELETION_PENDING');
  assert.equal((await profileSettings(normal.Cookie)).status,401);
  const old=await realFetch(url+'/api/auth/deletion/retry',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({email:'owner@example.test',password:'test password'})});
  assert.equal(old.status,404);
  const entry=await login();assert.equal(entry.status,200);assert.deepEqual(await entry.json(),{ok:true,deletionPending:true});
  const cookies=entry.headers.getSetCookie();assert.equal(cookies.length,1);
  assert.match(cookies[0],/^__Host-dwya-deletion-only-v1=.+; Max-Age=\d+;/i);assert.match(cookies[0],/HttpOnly/i);assert.match(cookies[0],/Secure/i);assert.match(cookies[0],/SameSite=Strict/i);
  const cookie=cookies[0].split(';')[0];
  const me=await realFetch(url+'/api/me',{headers:{Cookie:cookie}});const status=await me.json();assert.equal(me.status,200);assert.equal(status.deletionPending,true);
  const h={Cookie:cookie,'x-csrf-token':status.csrf};assert.equal((await profileSettings(cookie)).status,401);assert.equal((await adminOverview(cookie)).status,401);
  assert.equal((await realFetch(url+'/api/profile-settings/moderation',{headers:{Cookie:cookie}})).status,401);
  assert.equal((await realFetch(url+'/api/profile-settings/export',{method:'POST',headers:{...h,Origin:origin,'Content-Type':'application/json'},body:'{}'})).status,401);
  const before=destructiveCalls.length;
  assert.equal((await deleteAccount({...h,Origin:'https://evil.example.test'})).status,403);
  assert.equal((await deleteAccount({Cookie:cookie})).status,403);
  assert.equal((await deleteAccount(h,{password:'test password',ownerId:siteAdminId})).status,400);
  providerResponse=()=>mockSessionFor(mockSiteAdmin);
  assert.equal((await deleteAccount(h)).status,401);assert.equal(destructiveCalls.length,before);
  providerResponse=mockSession;storageRemoveStatus=200;
  const result=await deleteAccount(h);assert.equal(result.status,200);
  assert.equal((await deleteAccount(h)).status,401);
  assert.deepEqual(destructiveCalls.at(-1),['delete',ownerId,false]);
  assert.equal((await realFetch(url+'/api/me',{headers:{Cookie:cookie}})).status,401);
 }finally{storageRemoveStatus=200;deletedUsers.delete(ownerId);pendingDeletion.delete(ownerId);deletionSessions.delete(ownerId);deletionAttempts.delete(ownerId);providerResponse=mockSession;}
});
test('pending restricted session revokes on logout and recovery OTP; admin and unrelated identity cannot use it',async()=>{
 pendingDeletion.add(ownerId);
 try{
  providerResponse=mockSession;
  const h=await fixtureBrowserSession();
  const logoff=await realFetch(url+'/api/logout',{method:'POST',headers:{Origin:origin,...h}});assert.equal(logoff.status,200);
  assert.equal((await realFetch(url+'/api/me',{headers:{Cookie:h.Cookie}})).status,401);
  const next=await fixtureBrowserSession();
  const reset=await realFetch(url+'/api/auth/recovery/reset',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',Cookie:next.Cookie},body:JSON.stringify({email:'owner@example.test',code:'012345',password:'secure unique recovery phrase'})});
  assert.equal(reset.status,200);assert.equal(pendingDeletion.has(ownerId),true);
  assert.equal((await realFetch(url+'/api/me',{headers:{Cookie:next.Cookie}})).status,401);
  const renewed=await fixtureBrowserSession();assert.equal((await profileSettings(renewed.Cookie)).status,401);
  pendingDeletion.add(siteAdminId);providerResponse=()=>mockSessionFor(mockSiteAdmin);
  const denied=await login();assert.equal(denied.status,403);assert(!denied.headers.getSetCookie().some(c=>c.startsWith('__Host-dwya-deletion-only-v1=')));
 }finally{pendingDeletion.delete(ownerId);pendingDeletion.delete(siteAdminId);deletionSessions.delete(ownerId);providerResponse=mockSession;}
});

test('distributed quota rejects auth before provider call and emits retry hint',async()=>{
 quotaDenied=true;
 try {const before=tokenRequests; const response=await login();assert.equal(response.status,429);assert.equal(response.headers.get('retry-after'),'60');assert.equal(tokenRequests,before);}
 finally{quotaDenied=false;}
});
test('public media requires database publication reference before any Storage download',async()=>{
 const response=await realFetch(url+'/api/media/'+ownerId+'/00000000-0000-4000-8000-000000000001.webp');
 assert.equal(response.status,404);assert.equal(response.headers.get('cache-control'),'no-store');
});
test('recovery request and resend return generic acceptance with validated origin',async()=>{
 for(const route of ['/api/auth/recovery/request','/api/auth/resend']){
  const response=await realFetch(url+route,{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({email:'other@example.test'})});
  assert.equal(response.status,202);assert.deepEqual(await response.json(),{ok:true});
  assert.equal((await realFetch(url+route,{method:'POST',headers:{Origin:'https://foreign.example.test','Content-Type':'application/json'},body:JSON.stringify({email:'other@example.test'})})).status,403);
 }
});

test('successful password recovery revokes existing BFF session and creates no authenticated cookie',async()=>{
 deletedUsers.delete(ownerId);pendingDeletion.delete(ownerId);signOutStatus=204;
 const session=await fixtureBrowserSession();
 const response=await realFetch(url+'/api/auth/recovery/reset',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({email:'owner@example.test',code:'012345',password:'secure unique recovery phrase'})});
 assert.equal(response.status,200);assert.deepEqual(await response.json(),{ok:true});
 assert(response.headers.getSetCookie().every(c=>/dwya-v3-(access|refresh)=;/.test(c)));
 assert.equal((await profileSettings(session.Cookie)).status,401);
});

test('compressed JSON is rejected before any authentication or provider calls',async()=>{
 const beforeCalls=calls;
 const response=await realFetch(url+'/api/login',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json','Content-Encoding':'gzip'},body:gzipSync(JSON.stringify({email:'owner@example.test',password:'fixture password'}))});
 assert.equal(response.status,415);
 assert.equal(calls,beforeCalls);
});

test('MFA step-up revokes the old browser SID and returns CSRF from the exact newly issued session',async()=>{
 const old=await fixtureBrowserSession(mockSiteAdmin,'aal1');
 const response=await realFetch(url+'/api/admin/mfa/verify',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...old},body:JSON.stringify({factorId:testFactorId,challengeId:testChallengeId,code:'123456'})});
 assert.equal(response.status,200);
 const {ok,csrf}=await response.json();assert.equal(ok,true);assert.match(csrf,/^[0-9a-f]{64}$/);assert.notEqual(csrf,old['x-csrf-token']);
 const cookie=response.headers.getSetCookie().map(c=>c.split(';')[0]).join('; ');
 assert.equal((await adminOverview(old.Cookie)).status,401);
 assert.equal((await adminOverview(cookie)).status,200);
 const me=await realFetch(url+'/api/me',{headers:{Cookie:cookie}});assert.deepEqual(await me.json(),{csrf});
});
test('data export requires current session, CSRF, origin, and verified current password',async()=>{
 const session=await fixtureBrowserSession();
 const send=(headers={},body={password:'fixture password'})=>realFetch(url+'/api/profile-settings/export',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...headers},body:JSON.stringify(body)});
 assert.equal((await send()).status,401);
 assert.equal((await send({Cookie:session.Cookie})).status,403);
 assert.equal((await send({...session,Origin:'https://foreign.example.test'})).status,403);
 assert.equal((await send(session,{password:'fixture password',ownerId:siteAdminId})).status,400);
 providerResponse=()=>Response.json({message:'invalid credentials'},{status:400});
 assert.equal((await send(session)).status,401);
 providerResponse=mockSession;
 const response=await send(session);assert.equal(response.status,200);assert.match(response.headers.get('cache-control'),/no-store/);assert.match(response.headers.get('content-disposition'),/attachment; filename="dwya-dados.json"/);
 const data=await response.json();assert.equal(data.ok,true);assert.equal(data.account.email,mockUser.email);assert.equal(data.profile.username,'fixture-owner');assert.equal(data.publishedProfile,null);assert.equal(data.mediaIncluded,false);
 assert(!JSON.stringify(data).includes(mockAccess));assert(!JSON.stringify(data).includes(siteAdminId));assert(!JSON.stringify(data).includes('user_metadata'));
 const admin=await fixtureBrowserSession(mockSiteAdmin);
 const exported=await send(admin);assert.equal(exported.status,200);const adminData=await exported.json();assert.equal(adminData.profile.username,'site-admin');assert.equal(adminData.publishedProfile.username,'public-admin');
});
test('a delayed provider login after native session revocation cannot mint an application session',async()=>{
 deletedUsers.delete(ownerId);pendingDeletion.delete(ownerId);providerResponse=mockSession;rejectProviderSid=ownerProviderSid;
 try{const response=await login();assert.equal(response.status,403);assert(response.headers.getSetCookie().every(cookie=>!/^__Host-dwya-v3-(access|refresh)=[^;]/.test(cookie)));}
 finally{rejectProviderSid=null;}
});
test('cloud publish requires exact saved revision and rejects changes before and during publication',async()=>{
 deletedUsers.delete(ownerId);pendingDeletion.delete(ownerId);const session=await fixtureBrowserSession();
 const hdr={Origin:origin,'Content-Type':'application/json',...session};
 const save=async name=>{const result=await realFetch(url+'/api/profile-settings',{method:'PUT',headers:hdr,body:JSON.stringify({...accountDraft('fixtureowner'),name})});assert.equal(result.status,200);const {ok,revision}=await result.json();assert.equal(ok,true);assert.match(revision,/^[a-f0-9-]{36}$/);return revision;};
 const publish=body=>realFetch(url+'/api/profile-settings/publish',{method:'POST',headers:hdr,body:JSON.stringify(body)});
 const first=await save('First draft');const latest=await save('Latest private draft');assert.notEqual(first,latest);
 assert.equal((await publish({})).status,400);
 const stale=await publish({revision:first});assert.equal(stale.status,409);assert.equal((await stale.json()).code,'DRAFT_CHANGED');assert.equal(publishedRevisions.has(ownerId),false);
 raceAfterMediaList=true;const raced=await publish({revision:latest});assert.equal(raced.status,409);assert.equal((await raced.json()).code,'DRAFT_CHANGED');assert.equal(publishedRevisions.has(ownerId),false);
 const reviewed=await save('Reviewed draft');assert.equal((await publish({revision:reviewed})).status,200);assert.equal(publishedRevisions.get(ownerId),reviewed);
});
test('moderation restricts publication while retaining private draft and exact-revision retry',async()=>{
 const session=await fixtureBrowserSession(),headers={Origin:origin,'Content-Type':'application/json',...session};
 const saved=await realFetch(url+'/api/profile-settings',{method:'PUT',headers,body:JSON.stringify({...accountDraft('fixtureowner'),name:'Retained private draft'})});
 assert.equal(saved.status,200);const {revision}=await saved.json();
 const previous=publishedRevisions.get(ownerId);
 publicationRestricted=true;
 try{
  const restricted=await realFetch(url+'/api/profile-settings',{headers:{Cookie:session.Cookie}});assert.equal(restricted.status,200);const state=await restricted.json();assert.equal(state.publicationAllowed,false);assert.equal(state.hasPendingDraft,true);assert.equal(state.revision,revision);
  publicationRpcCalls=[];const storageBefore=publicationStorageCalls;
  const rejected=await realFetch(url+'/api/profile-settings/publish',{method:'POST',headers,body:JSON.stringify({revision})});assert.equal(rejected.status,403);assert.equal((await rejected.json()).code,'PUBLICATION_RESTRICTED');assert.equal(publishedRevisions.get(ownerId),previous);
  assert.deepEqual(publicationRpcCalls,[]);assert.equal(publicationStorageCalls,storageBefore);
 }finally{publicationRestricted=false;}
 for(const stage of ['dwya_media_to_publish','dwya_promote_media','dwya_publish_profile']){
  publicationRaceStage=stage;publicationRpcCalls=[];const storageBefore=publicationStorageCalls;
  try{
   const rejected=await realFetch(url+'/api/profile-settings/publish',{method:'POST',headers,body:JSON.stringify({revision})});
   assert.equal(rejected.status,403);assert.equal((await rejected.json()).code,'PUBLICATION_RESTRICTED');
   assert.equal(publicationRaceStage,null);assert.equal(publicationRpcCalls.at(-1),stage);assert.equal(publishedRevisions.get(ownerId),previous);
   assert.equal(publicationStorageCalls,storageBefore+(stage==='dwya_promote_media'?2:0));
   if(stage==='dwya_promote_media'){
    assert.equal((await realFetch(url+'/api/media/'+publicationRaceMedia)).status,404);assert.equal(publicationStorageCalls,storageBefore+2);
   }
  }finally{publicationRestricted=false;publicationRaceStage=null;}
 }
 for(const stage of ['dwya_media_to_publish','dwya_publish_profile']){
  publicationFailureStage=stage;
  try{
   const unavailable=await realFetch(url+'/api/profile-settings/publish',{method:'POST',headers,body:JSON.stringify({revision})});
   assert.equal(unavailable.status,503);assert.equal(publicationFailureStage,null);assert.equal(publishedRevisions.get(ownerId),previous);
  }finally{publicationFailureStage=null;}
 }
 const reviewed=await realFetch(url+'/api/profile-settings/publish',{method:'POST',headers,body:JSON.stringify({revision})});assert.equal(reviewed.status,200);assert.equal(publishedRevisions.get(ownerId),revision);
});
test('silent session polls and private asset reads do not extend idle activity',async()=>{
 deletedUsers.delete(ownerId);pendingDeletion.delete(ownerId);const session=await fixtureBrowserSession();assert.equal(lastTouch,false);
 assert.equal((await profileSettings(session.Cookie)).status,200);assert.equal(lastTouch,true);
 const asset=await realFetch(url+'/api/profile-settings/media/'+siteAdminId+'/22222222-2222-4222-8222-222222222222.webp',{headers:{Cookie:session.Cookie}});
 assert.equal(asset.status,404);assert.equal(lastTouch,false);
});
test('administrator MFA auditing fails closed before provider step-up and before minting elevated cookies',async()=>{
 const old=await fixtureBrowserSession(mockSiteAdmin,'aal1');
 const verify=()=>realFetch(url+'/api/admin/mfa/verify',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...old},body:JSON.stringify({factorId:testFactorId,challengeId:testChallengeId,code:'123456'})});
 const before=mfaVerifyCalls;
 try{
  auditDeniedEvent='mfa-verify-attempt';const first=await verify();assert.equal(first.status,503);assert.equal(mfaVerifyCalls,before);assert(!first.headers.getSetCookie().some(c=>/^__Host-dwya-v3-(access|refresh)=[^;]/.test(c)));
  auditDeniedEvent='mfa-verify';const second=await verify();assert.equal(second.status,503);assert.equal(mfaVerifyCalls,before+1);assert(!second.headers.getSetCookie().some(c=>/^__Host-dwya-v3-(access|refresh)=[^;]/.test(c)));assert.equal((await adminOverview(old.Cookie)).status,401);
 }finally{auditDeniedEvent=null;}
});
test('closed signup and password recovery over 72 bytes do not contact the credential provider',async()=>{
 const password='FixtureA'+'xY'.repeat(31)+'xé';assert.equal(Buffer.byteLength(password,'utf8'),73);
 const beforeSignup=signupRequests;assert.equal((await registerName('fixture73',password)).status,503);assert.equal(signupRequests,beforeSignup);const beforeCalls=calls;
 const recovery=await realFetch(url+'/api/auth/recovery/reset',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({email:'fixture@example.test',code:'012345',password})});
 assert.equal(recovery.status,400);assert.equal(calls,beforeCalls);
});
test('production forbids initial enrollment and denies unapproved provider factors',async()=>{
 const old=await fixtureBrowserSession(mockSiteAdmin,'aal1');
 const original=mockSiteAdmin.factors;mockSiteAdmin.factors=[];
 try{
  const response=await realFetch(url+'/api/admin/mfa/enroll',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...old},body:JSON.stringify({password:'fixture password'})});
  assert.equal(response.status,403);assert.equal((await response.json()).code,'MFA_ENROLLMENT_MANAGED');
  const status=await realFetch(url+'/api/admin/mfa/status',{headers:{Cookie:old.Cookie}});const data=await status.json();assert.equal(data.canEnroll,false);assert.equal(data.configurationRequired,true);assert.deepEqual(data.factors,[]);
 }finally{mockSiteAdmin.factors=original;}
 const status=await realFetch(url+'/api/admin/mfa/status',{headers:{Cookie:old.Cookie}});assert.deepEqual((await status.json()).factors.map(f=>f.id),[testFactorId,approvedBackupFactor]);
 const before=mfaVerifyCalls;const verify=await realFetch(url+'/api/admin/mfa/verify',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...old},body:JSON.stringify({factorId:unapprovedFactor,challengeId:testChallengeId,code:'123456'})});
 assert.equal(verify.status,400);assert.equal(mfaVerifyCalls,before);
 const challenge=await realFetch(url+'/api/admin/mfa/challenge',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...old},body:JSON.stringify({factorId:unapprovedFactor})});assert.equal(challenge.status,400);
});

test('provider AAL2 alone does not elevate: native factor mismatch and changed allowlist invalidate admin access',async()=>{
 const initial=await fixtureBrowserSession(mockSiteAdmin,'aal1');denyAdminFactor=true;
 try{const result=await realFetch(url+'/api/admin/mfa/verify',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json',...initial},body:JSON.stringify({factorId:testFactorId,challengeId:testChallengeId,code:'123456'})});assert.equal(result.status,403);assert(!result.headers.getSetCookie().some(cookie=>/^__Host-dwya-v3-(access|refresh)=[^;]/.test(cookie)));}
 finally{denyAdminFactor=false;}
 const elevated=await fixtureBrowserSession(mockSiteAdmin);assert.equal((await adminOverview(elevated.Cookie)).status,200);
 const previousFactors=process.env.SITE_ADMIN_TOTP_FACTORS;let alternate;
 try{
  process.env.SITE_ADMIN_TOTP_FACTORS=JSON.stringify({[siteAdminId]:[approvedBackupFactor,newBackupFactor]});
  const {default:changed}=await import('../server/cloud.js?fixtureFactorPolicyChanged');alternate=changed.listen(0,'127.0.0.1');await once(alternate,'listening');
  const response=await realFetch('http://127.0.0.1:'+alternate.address().port+'/api/admin/overview',{headers:{Cookie:elevated.Cookie}});assert.equal(response.status,401);
 }finally{process.env.SITE_ADMIN_TOTP_FACTORS=previousFactors;if(alternate){alternate.close();await once(alternate,'close');}}
 assert.equal((await adminOverview(elevated.Cookie)).status,401,'the superseded elevated session is revoked');
});

test('administrator personal profile requires approved MFA without blocking session, logout, or normal accounts',async()=>{
  const low=await fixtureBrowserSession(mockSiteAdmin,'aal1');
  const headers={Origin:origin,'Content-Type':'application/json',...low};
  const draftBefore=draftRevisions.get(siteAdminId),publishedBefore=publishedRevisions.get(siteAdminId),tokensBefore=tokenRequests;
  const candidate={...accountDraft('fixtureadmin'),name:'MFA protected fixture'};
  const media='/api/profile-settings/media/'+ownerId+'/22222222-2222-4222-8222-222222222222.webp';
  for(const [path,method,body] of [
    ['/api/profile-settings','GET'],['/api/profile-settings','PUT',candidate],
    ['/api/profile-settings/publish','POST',{revision:randomUUID()}],
    ['/api/profile-settings/upload?kind=avatar','POST',{}],
    ['/api/profile-settings/export','POST',{password:'fixture password'}],
    [media,'GET']
  ]){
    const response=await realFetch(url+path,{method,headers,...(body?{body:JSON.stringify(body)}:{})});
    assert.equal(response.status,403,path);assert.equal((await response.json()).code,'MFA_REQUIRED',path);
    assert.equal(response.headers.get('cache-control'),'no-store');
  }
  assert.equal(draftRevisions.get(siteAdminId),draftBefore);assert.equal(publishedRevisions.get(siteAdminId),publishedBefore);
  assert.equal(tokenRequests,tokensBefore,'denied export cannot perform password reauthentication');
  assert.equal((await realFetch(url+'/api/me',{headers:low})).status,200);
  assert.equal((await realFetch(url+'/api/admin/mfa/status',{headers:low})).status,200);
  const logout=await realFetch(url+'/api/logout',{method:'POST',headers,body:'{}'});assert.equal(logout.status,200);
  const high=await fixtureBrowserSession(mockSiteAdmin);
  assert.equal((await profileSettings(high.Cookie)).status,200);
  const elevatedHeaders={Origin:origin,'Content-Type':'application/json',...high};
  const save=await realFetch(url+'/api/profile-settings',{method:'PUT',headers:elevatedHeaders,body:JSON.stringify(candidate)});
  assert.equal(save.status,200);const {revision}=await save.json();assert.ok(revision);
  const publish=await realFetch(url+'/api/profile-settings/publish',{method:'POST',headers:elevatedHeaders,body:JSON.stringify({revision})});
  assert.equal(publish.status,200);assert.equal(publishedRevisions.get(siteAdminId),revision);
  assert.equal((await realFetch(url+'/api/profile-settings/upload?kind=avatar',{method:'POST',headers:elevatedHeaders,body:'{}'})).status,415);
  assert.equal((await realFetch(url+media,{headers:high})).status,404,'MFA never bypasses owner isolation');
  const regular=await fixtureBrowserSession(mockUser,'aal1');
  assert.equal((await profileSettings(regular.Cookie)).status,200,'normal members retain existing login');
});

test('direct cloud ingress budget preserves the exact shared per-IP limit and precedes parsing', async()=>{
  const { REQUEST_RATE_POLICY }=await import('../server/request-rate-limits.js');
  const {default:isolated}=await import('../server/cloud.js?fixtureIngressBudget');
  const listener=isolated.listen(0,'127.0.0.1');await once(listener,'listening');
  const base='http://127.0.0.1:'+listener.address().port;
  try{
   const before=calls;
   for(let index=0;index<REQUEST_RATE_POLICY.api.clientLimit;index++){
    const response=await realFetch(base+'/api/auth/options',{headers:{'X-Forwarded-For':'192.0.2.'+(index%254+1)}});
    assert.equal(response.status,200,'quota must not count each request twice');await response.text();
   }
   const rejected=await realFetch(base+'/api/login',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json','X-Forwarded-For':'192.0.2.250'},body:'{malformed'});
   assert.equal(rejected.status,429);
   assert.equal((await rejected.json()).code,'RATE_LIMITED');
   assert.equal(rejected.headers.get('cache-control'),'private, no-store');
   assert.ok(Number(rejected.headers.get('retry-after'))>=1);
   assert.equal(calls,before,'no upstream providers were contacted');
  }finally{
   listener.close();await once(listener,'close');
  }
});

test('distributed login quota rejects spoofed forwarding before contacting the auth provider',async()=>{
 quotaDenied=true;
 try{
  const before=tokenRequests;
  const response=await realFetch(url+'/api/login',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json','x-vercel-forwarded-for':'192.0.2.80','x-forwarded-for':'192.0.2.81'},body:JSON.stringify({email:'fixture@example.test',password:'aB3!eF7? secure phrase'})});
  assert.equal(response.status,429);assert.ok(response.headers.get('retry-after'));assert.match(response.headers.get('cache-control'),/no-store/);assert.equal(tokenRequests,before);
 }finally{quotaDenied=false;}
});

test('actual public projection returns only the safe report-version context and intake rechecks sanitized links',async()=>{
 const profile=await realFetch(url+'/api/profiles/reference-fixture');assert.equal(profile.status,200);
 const data=await profile.json();assert.equal(data.reportVersion,reportFixtureVersion);assert.deepEqual(data.profile.links.map(link=>link.id),[reportFixtureSafe]);
 assert.equal((await (await realFetch(url+'/api/profiles/public-admin')).json()).reportVersion,null);
 assert.doesNotMatch(JSON.stringify(data),/Hidden demo|Unsafe demo|javascript:/);
 const send=body=>realFetch(url+'/api/reports',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify(body)});
 const base={username:'reference-fixture',kind:'signal',category:'privacy',observedVersion:reportFixtureVersion};
 const start=reportReferenceCalls.length;
 for(const [linkId,expected] of [[reportFixtureSafe,true],[reportFixtureHidden,false],[reportFixtureUnsafe,false]]){
  const result=await send({...base,reference:{kind:'link',linkId}});assert.equal(result.status,202);assert.deepEqual(await result.json(),{ok:true});
  const args=reportReferenceCalls.at(-1);assert.equal(args.p_projection_match,expected);assert.equal(args.p_reference_link_id,linkId);assert.equal(args.p_observed_version,reportFixtureVersion);
 }
 const invalid=await send({...base,reference:{kind:'link',linkId:reportFixtureSafe},p_projection_match:true});assert.equal(invalid.status,400);assert.equal(reportReferenceCalls.length,start+3);
 const missing=await send({...base,username:'missingfixture',reference:{kind:'whole_profile'}});assert.equal(missing.status,202);assert.deepEqual(await missing.json(),{ok:true});assert.equal(reportReferenceCalls.at(-1).p_projection_match,false);
});
test('ordinary recovery permits exactly eight characters after OTP, admin retains 15 without update',async()=>{
 deletedUsers.delete(ownerId);pendingDeletion.delete(ownerId);
 const send=password=>realFetch(url+'/api/auth/recovery/reset',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({email:otpRecoveryUser.email,code:'012345',password})});
 const before=recoveryUpdates;
 try{
  otpRecoveryUser=mockUser;
  assert.equal((await send('Qx7!vC2')).status,400);assert.equal(recoveryUpdates,before);
  assert.equal((await send('Qx7!vC2z')).status,200);assert.equal(recoveryUpdates,before+1);
  otpRecoveryUser=mockSiteAdmin;
  const short=await send('Qx7!vC2z');assert.equal(short.status,400);assert.equal((await short.json()).code,'ADMIN_PASSWORD_MINIMUM');assert.equal(recoveryUpdates,before+1);
 }finally{otpRecoveryUser=mockUser;}
});
