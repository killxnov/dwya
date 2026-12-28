import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSessionCodec } from '../server/session-envelope.js';

const fixtureKey = byte => Buffer.alloc(32, byte).toString('base64url');
const tokens = { access_token: 'fixture-access', refresh_token: 'fixture-refresh' };

test('cloud sessions require a canonical server key', () => {
  assert.equal(createSessionCodec(undefined), null);
  assert.equal(createSessionCodec('short-key'), null);
  assert(createSessionCodec(fixtureKey(56)));
});

test('cloud sessions round-trip in encrypted envelopes without raw provider tokens', async () => {
  const codec = createSessionCodec(fixtureKey(56));
  const result = await codec.seal(tokens, 'fixture-owner');
  assert.equal(result.cookies.length, 2);
  assert(result.cookies.every(value => value.split('.').length === 5 && !value.includes('fixture-')));
  const opened = await codec.open(result.cookies);
  assert.equal(opened.access, tokens.access_token);
  assert.equal(opened.refresh, tokens.refresh_token);
  assert.equal(opened.sub, 'fixture-owner');
  assert.equal(opened.exp-opened.iat,3600);
  assert.match(opened.sid,/^[a-f0-9-]{36}$/);
  assert.match(opened.csrf, /^[0-9a-f]{64}$/);
  assert(result.maxAge > 0 && result.maxAge <= 3600000);
});

test('session rotation retains its existing deadline and nonce, and rekeying requires sign-in', async () => {
  const codec = createSessionCodec(fixtureKey(56));
  const original = await codec.seal(tokens, 'fixture-owner');
  const opened = await codec.open(original.cookies);
  const next = await codec.seal({...tokens,refresh_token:'fixture-renewed'}, 'fixture-owner', opened);
  const rotated = await codec.open(next.cookies);
  assert.equal(rotated.csrf, opened.csrf);
  assert.equal(rotated.exp, opened.exp);
  assert.equal(rotated.refresh, 'fixture-renewed');
  assert.equal(await createSessionCodec(fixtureKey(57)).open(next.cookies), null);
});

test('mixed paired cookies and tampered ciphertext are rejected',async()=>{
 const codec=createSessionCodec(fixtureKey(56));
 const one=await codec.seal(tokens,'owner-one');
 const two=await codec.seal(tokens,'owner-two');
 assert.equal(await codec.open([one.cookies[0],two.cookies[1]]),null);
 const parts=one.cookies[0].split('.');parts[3]=(parts[3][0]==='a'?'b':'a')+parts[3].slice(1);
 assert.equal(await codec.open([parts.join('.'),one.cookies[1]]),null);
});

test('MFA step-up changes the session and CSRF but never extends the original deadline',async()=>{
 const codec=createSessionCodec(fixtureKey(56));
 const issued=await codec.seal(tokens,'fixture-owner');
 const previous=await codec.open(issued.cookies);
 const stepped=await codec.seal({...tokens,access_token:'fixture-aal2'},'fixture-owner',previous,{rotateSid:true,assurance:'aal2',factorId:'22222222-2222-4222-8222-222222222222'});
 const verified=await codec.open(stepped.cookies);
 assert.notEqual(verified.sid,previous.sid);
 assert.notEqual(verified.csrf,previous.csrf);
 assert.equal(verified.iat,previous.iat);
 assert.equal(verified.exp,previous.exp);
 assert.equal(verified.access,'fixture-aal2');
 assert.equal(verified.assurance,'aal2');assert.equal(verified.factor,'22222222-2222-4222-8222-222222222222');
 assert.equal(await codec.open([issued.cookies[0],stepped.cookies[1]]),null);
});
test('refresh of a low-assurance envelope cannot silently gain MFA privilege',async()=>{
 const codec=createSessionCodec(fixtureKey(56));
 const original=await codec.seal(tokens,'fixture-owner');const previous=await codec.open(original.cookies);assert.equal(previous.assurance,'aal1');
 const refreshed=await codec.seal({...tokens,access_token:'fixture-provider-aal2'},'fixture-owner',previous,{assurance:'aal2'});
 const opened=await codec.open(refreshed.cookies);assert.equal(opened.assurance,'aal1');assert.equal(opened.sid,previous.sid);assert.equal(opened.exp,previous.exp);
});
test('an elevated envelope requires a specific factor and retains it on refresh',async()=>{
 const codec=createSessionCodec(fixtureKey(56));const factorId='22222222-2222-4222-8222-222222222222';
 await assert.rejects(codec.seal(tokens,'fixture-owner',null,{assurance:'aal2'}));
 const elevated=await codec.seal(tokens,'fixture-owner',null,{assurance:'aal2',factorId});const previous=await codec.open(elevated.cookies);
 const refreshed=await codec.seal({...tokens,access_token:'fixture-renewed'},'fixture-owner',previous);assert.equal((await codec.open(refreshed.cookies)).factor,factorId);
});