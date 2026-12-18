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
  assert.match(opened.csrf, /^[0-9a-f]{64}$/);
  assert(result.maxAge > 0 && result.maxAge <= 12 * 3600000);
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
