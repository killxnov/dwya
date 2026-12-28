import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync } from 'node:fs';
import { createConnection, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { cleanupTemporaryDirectory } from './ci-gitleaks.mjs';

async function availableLoopbackPort() {
  const reservation = createServer();
  reservation.listen(0, '127.0.0.1');
  await once(reservation, 'listening');
  const port = reservation.address().port;
  await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()));
  return port;
}

function waitForOwnServer(child, port) {
  // Only begin making requests after the child we launched confirms binding.
  // A race with another process cannot cause requests to an unrelated service.
  return new Promise((resolve, reject) => {
    let output = '';
    const marker = 'Primordial em http://localhost:' + port;
    let settled = false;
    const finish = error => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      child.stdout.removeListener('data', onData);
      child.removeListener('exit', onExit);
      child.removeListener('error', onError);
      child.stdout.resume();
      error ? reject(error) : resolve();
    };
    const onData = bytes => {
      output = (output + String(bytes)).slice(-4096);
      if (output.includes(marker)) finish();
    };
    const onExit = () => finish(new Error('DAST synthetic server exited before readiness.'));
    const onError = () => finish(new Error('DAST synthetic server could not start.'));
    const timer = setTimeout(() => finish(new Error('DAST synthetic server readiness timeout.')), 20_000);
    child.stdout.on('data', onData);
    child.stderr.resume();
    child.once('exit', onExit);
    child.once('error', onError);
  });
}

// This defensive negative test sends exactly one malformed request per own
// loopback connection, never a pipeline or proxy/CDN request. It validates
// only Node's default parser behavior, not intermediary request framing.
async function assertAmbiguousFrameRejected(port, framingHeaders) {
  const reply = await new Promise((resolve, reject) => {
    const socket = createConnection({ host: '127.0.0.1', port });
    let response = '';
    socket.setTimeout(4000, () => socket.destroy(new Error('Loopback framing timeout.')));
    socket.once('connect', () => socket.end([
      'POST /api/auth/options HTTP/1.1',
      'Host: 127.0.0.1:' + port,
      'Connection: close',
      ...framingHeaders,
      '', '',
    ].join('\r\n')));
    socket.on('data', bytes => {
      response += String(bytes);
      if(response.length > 8192) socket.destroy(new Error('Unexpected framing response size.'));
    });
    socket.once('error', reject);
    socket.once('close', hadError => {
      if(hadError) reject(new Error('Loopback framing socket failed.'));
      else resolve(response);
    });
  });
  assert.match(reply, /^HTTP\/1\.[01] 400(?: |\r\n)/);
}

export async function scanDynamic({ snapshot, env }) {
  const prefix = 'dwya-ci-dast-';
  const directory = mkdtempSync(path.join(tmpdir(), prefix));
  const email = 'dast-fixture@example.invalid';
  const password = randomBytes(24).toString('hex');
  let active, cookie, csrf, passed = 0;
  try {
    const port = await availableLoopbackPort();
    const base = 'http://127.0.0.1:' + port;
    // HTTPS origin is simulated to exercise production cookie options over the
    // loopback HTTP listener. This is not a TLS handshake or CDN/GoTrue scan.
    const origin = 'https://localhost:' + port;
    const fixtureEnv = { ...env, HOST: '127.0.0.1', PORT: String(port), DATA_DIR: directory,
      APP_ORIGIN: origin, ADMIN_EMAIL: email, ADMIN_PASSWORD: password, NODE_ENV: 'production',
      SUPABASE_URL: '', ENABLE_PUBLIC_SIGNUP: 'false' };
    for (const key of ['SUPABASE_SECRET_KEY', 'SUPABASE_PUBLISHABLE_KEY', 'SESSION_COOKIE_KEY',
      'RESEND_API_KEY', 'DATABASE_URL', 'SITE_ADMIN_IDS', 'NODE_OPTIONS', 'VERCEL', 'VERCEL_ENV']) delete fixtureEnv[key];
    const setup = spawnSync(process.execPath, ['server/create-admin.js'], {
      cwd: snapshot, env: fixtureEnv, encoding: 'utf8', timeout: 20_000, windowsHide: true,
    });
    if (setup.error || setup.status !== 0) throw new Error('DAST synthetic fixture creation failed.');
    delete fixtureEnv.ADMIN_PASSWORD;
    active = spawn(process.execPath, ['server/index.js', '--production'], {
      cwd: snapshot, env: fixtureEnv, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
    });
    await waitForOwnServer(active, port);

    const request = async (route, options = {}) => {
      if (!route.startsWith('/') || route.startsWith('//') || new URL(base + route).origin !== base) {
        throw new Error('DAST may access only its own loopback fixture.');
      }
      return fetch(base + route, { ...options, redirect: 'manual',
        headers: { Origin: origin, ...options.headers }, signal: AbortSignal.timeout(5000) });
    };
    const status = async (route, expected, options) => assert.equal((await request(route, options)).status, expected);
    const headers = () => ({ Cookie: cookie, 'x-csrf-token': csrf });
    const check = async (label, fn) => {
      try { await fn(); passed++; console.log('DAST PASS: ' + label); }
      catch { throw new Error('DAST loopback check failed: ' + label); }
    };

    await check('homepage CSP and security headers', async () => {
      const r = await request('/');
      assert.equal(r.status, 200);
      assert.match(r.headers.get('content-security-policy'), /script-src 'self' 'sha256-/);
      assert.doesNotMatch(r.headers.get('content-security-policy'), /script-src[^;]*unsafe/);
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(r.headers.get('strict-transport-security'), 'max-age=63072000');
      assert.ok(r.headers.get('permissions-policy'));
      assert.equal(r.headers.get('x-powered-by'), null);
    });
    await check('private cache and indexing protection', async () => {
      for (const route of ['/login', '/signin', '/signup', '/logout', '/perfil', '/perfil/preview', '/recuperar-senha', '/privacidade', '/termos']) {
        const r = await request(route);
        assert.equal(r.status, 200);
        assert.match(r.headers.get('cache-control'), /no-store/);
        assert.match(r.headers.get('x-robots-tag'), /noindex/);
        assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
      }
    });
    await check('anonymous authenticated routes denied', async () => {
      for (const [route, method] of [['/api/me', 'GET'], ['/api/profile-settings', 'GET'],
        ['/api/admin/overview', 'GET'], ['/api/profile-settings', 'PUT'],
        ['/api/profile-settings/publish', 'POST'], ['/api/profile-settings/upload', 'POST'], ['/api/logout', 'POST']]) {
        const r = await request(route, { method });
        assert.equal(r.status, 401);
        assert.match(r.headers.get('cache-control'), /no-store/);
        assert.match(r.headers.get('x-robots-tag'), /noindex/);
      }
    });
    await check('sensitive files are inaccessible', async () => {
      for (const route of ['/admin', '/gerenciar-site', '/.env', '/.git/config', '/server/cloud.js',
        '/package-lock.json', '/uploads/..%2f.env']) await status(route, 404);
    });
    await check('foreign origin login and CORS denied', async () => {
      const r = await request('/api/login', { method: 'POST',
        body: JSON.stringify({ email, password }),
        headers: { 'Content-Type': 'application/json', Origin: 'https://not-allowed.invalid' } });
      assert.equal(r.status, 403);
      assert.equal(r.headers.get('access-control-allow-origin'), null);
      const pre = await request('/api/login', { method: 'OPTIONS',
        headers: { Origin: 'https://not-allowed.invalid', 'Access-Control-Request-Method': 'POST' } });
      assert.equal(pre.headers.get('access-control-allow-origin'), null);
    });
    await check('synthetic login secure cookie and CSRF', async () => {
      const r = await request('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }) });
      assert.equal(r.status, 200);
      const c = r.headers.getSetCookie()[0];
      assert.match(c, /^__Host-profile=/);
      assert.match(c, /; Secure/i);
      assert.match(c, /; HttpOnly/i);
      assert.match(c, /; SameSite=Strict/i);
      assert.doesNotMatch(c, /Domain=/i);
      cookie = c.split(';')[0];
      const me = await request('/api/me', { headers: { Cookie: cookie } });
      assert.equal(me.status, 200);
      csrf = (await me.json()).csrf;
      assert.match(csrf, /^[0-9a-f]{64}$/);
    });
    await check('missing, wrong and foreign CSRF denied', async () => {
      for (const head of [{ Cookie: cookie }, { Cookie: cookie, 'x-csrf-token': 'x'.repeat(64) },
        { ...headers(), Origin: 'https://not-allowed.invalid' }]) {
        await status('/api/profile-settings/publish', 403, { method: 'POST', headers: head });
      }
    });
    await check('malformed/oversized JSON returns 400/413 without stack', async () => {
      for (const [body, expected] of [['{' + ' '.repeat(130 * 1024), 413], ['{', 400]]) {
        const r = await request('/api/profile-settings', { method: 'PUT',
          headers: { ...headers(), 'Content-Type': 'application/json' }, body });
        assert.equal(r.status, expected);
        assert.doesNotMatch(await r.text(), /node_modules|SyntaxError|<html/i);
      }
    });
    await check('Node parser rejects ambiguous HTTP framing and closes connection', async () => {
      await assertAmbiguousFrameRejected(port, ['Content-Length: 0', 'Transfer-Encoding: chunked']);
      await assertAmbiguousFrameRejected(port, ['Content-Length: 0', 'Content-Length: 1']);
    });
    await check('GET logout and unsupported methods do not mutate session', async () => {
      await status('/api/logout', 404);
      await status('/api/me', 404, { method: 'DELETE' });
      await status('/api/me', 200, { headers: headers() });
    });
    await check('logout session replay rejected', async () => {
      await status('/api/logout', 200, { method: 'POST', headers: headers() });
      await status('/api/me', 401, { headers: { Cookie: cookie } });
    });
    console.log('DAST summary: ' + passed + '/11 checks; synthetic SQLite loopback only (not TLS, GoTrue, CDN or full ZAP).');
  } finally {
    if (active && active.exitCode === null && active.signalCode === null && active.pid) {
      const stopped = once(active, 'exit');
      active.kill();
      await stopped;
    }
    cleanupTemporaryDirectory(directory, prefix);
  }
}
