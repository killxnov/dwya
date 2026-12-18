import { test } from 'node:test';
import assert from 'node:assert/strict';
import { authServiceStatus, configuredOrigin, hashPassword, loginCredentials, matchesCsrfToken, sessionCookieAttributes, verifyPassword } from '../server/auth.js';

test('login normalizes email without changing the supplied password', () => {
  assert.deepEqual(loginCredentials({ email: ' Owner@Example.COM ', password: ' pass phrase ' }), { email: 'owner@example.com', password: ' pass phrase ' });
  assert.equal(loginCredentials({ email: ' ', password: 'value' }), null);
  assert.equal(loginCredentials({ email: 'owner@example.com', password: '' }), null);
});

test('stored password hashes are checked and invalid records fail closed', async () => {
  const stored = await hashPassword('test password');
  assert.equal(await verifyPassword('test password', stored), true);
  assert.equal(await verifyPassword('different password', stored), false);
  assert.equal(await verifyPassword('test password', null), false);
  assert.equal(await verifyPassword('test password', 'invalid-record'), false);
});

test('cookie attributes can be reused for deletion without a lifetime', () => {
  assert.deepEqual(sessionCookieAttributes(true), { httpOnly: true, secure: true, sameSite: 'strict', path: '/' });
  assert.equal(sessionCookieAttributes(false).secure, false);
});

test('configuration accepts an exact HTTPS production origin', () => {
  assert.equal(configuredOrigin('https://www.example.com', true), 'https://www.example.com');
  assert.equal(configuredOrigin('https://www.example.com/profile', true), null);
  assert.equal(configuredOrigin('http://localhost:3000', true), null);
  assert.equal(configuredOrigin('http://localhost:3000', false), 'http://localhost:3000');
});

test('CSRF tokens must be complete and match the current session', () => {
  const token = '01'.repeat(32);
  assert.equal(matchesCsrfToken(token, token), true);
  assert.equal(matchesCsrfToken(token, undefined), false);
  assert.equal(matchesCsrfToken(token, '02'.repeat(32)), false);
});

test('service outages and rate limits are not reported as bad credentials', () => {
  assert.equal(authServiceStatus({ status: 429 }), 429);
  assert.equal(authServiceStatus({ status: 502 }), 503);
  assert.equal(authServiceStatus({ name: 'AuthRetryableFetchError' }), 503);
  assert.equal(authServiceStatus({ status: 400 }), null);
});
