import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdtempSync, mkdirSync, writeFileSync, renameSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { cleanupTemporaryDirectory } from '../scripts/ci-gitleaks.mjs';
import { assertAudit, assertEnvExample, assertLockfile, assertSbom, assertSnapshotPath, fingerprintFiles, assertSnapshotUnchanged, safeEnvironment } from '../scripts/ci-gate.mjs';

test('CI snapshot does not accept private files, hidden environment variants, traversal or Windows ADS', () => {
  assert.equal(assertSnapshotPath('.env.example'), '.env.example');
  assert.equal(assertSnapshotPath('server/cloud.js'), 'server/cloud.js');
  for (const relative of ['../etc', '/absolute', 'sub/../../outside', 'x\\file', 'x:stream', 'sub/.env', 'sub/.env.local', 'private.pem', '.npmrc', '.vercel/id.json', 'data/profile.sqlite', 'backups/db.sql.gz', 'foo.db', 'private.p12']) {
    assert.throws(() => assertSnapshotPath(relative), relative);
  }
});

test('CI process environment never inherits application secrets or Node preload settings', () => {
  const source = { PATH: 'trusted', USERPROFILE: 'home', SUPABASE_SECRET_KEY: 'fixture', SESSION_COOKIE_KEY: 'fixture', RESEND_API_KEY: 'fixture', NODE_OPTIONS: '-r unsafe', GITHUB_TOKEN: 'fixture', NPM_CONFIG_REGISTRY: 'https://untrusted.invalid', ADMIN_PASSWORD: 'fixture', APP_ORIGIN: 'https://production.invalid', ENABLE_PWNED_PASSWORDS_CHECK: 'true' };
  const env = safeEnvironment(source, path.join('temp', 'fixture'));
  assert.equal(env.PATH, 'trusted');
  assert.equal(env.npm_config_registry, 'https://registry.npmjs.org/');
  for (const name of Object.keys(source).filter(key => !['PATH', 'USERPROFILE'].includes(key))) assert.ok(!(name in env));
});

test('environment sample rejects a nonempty privileged credential', () => {
  assert.doesNotThrow(() => assertEnvExample('SUPABASE_SECRET_KEY=\nSESSION_COOKIE_KEY=\nADMIN_PASSWORD=""\nAPP_ORIGIN=https://example.invalid\n'));
  assert.throws(() => assertEnvExample('SUPABASE_SECRET_KEY=not-empty'));
  assert.throws(() => assertEnvExample('ADMIN_PASSWORD="not-empty"'));
});

test('CI rejects dependency sources outside the HTTPS npm registry or missing integrity', () => {
  const packageEntry = { resolved: 'https://registry.npmjs.org/example/-/example-1.0.0.tgz', integrity: 'sha512-YWJjZA==' };
  const lock = { lockfileVersion: 3, packages: { '': {}, 'node_modules/example': packageEntry } };
  assert.equal(assertLockfile(lock), 1);
  assert.throws(() => assertLockfile({ ...lock, packages: { 'node_modules/example': { ...packageEntry, resolved: 'https://untrusted.invalid/mod.tgz' } } }));
  assert.throws(() => assertLockfile({ ...lock, packages: { 'node_modules/example': { ...packageEntry, integrity: '' } } }));
});

test('audit and SBOM gates fail closed on invalid responses and high severity findings', () => {
  const clean = { metadata: { vulnerabilities: { low: 0, moderate: 0, high: 0, critical: 0, total: 0 } } };
  assert.equal(assertAudit(clean, 0).total, 0);
  assert.throws(() => assertAudit({}, 0));
  assert.throws(() => assertAudit(clean, 1));
  assert.throws(() => assertAudit({ metadata: { vulnerabilities: { low: 0, moderate: 0, high: 1, critical: 0, total: 1 } } }, 0));
  assert.equal(assertSbom({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [{}], dependencies: [] }).components, 1);
  assert.throws(() => assertSbom({ components: [] }));
});

test('snapshot fingerprint is deterministic, framed by path and bytes, and drift fails closed', () => {
  const prefix = 'dwya-ci-digest-test-';
  const root = mkdtempSync(path.join(tmpdir(), prefix));
  try {
    mkdirSync(path.join(root, 'src'));
    writeFileSync(path.join(root, 'src', 'a.js'), 'synthetic-a');
    writeFileSync(path.join(root, 'b.js'), 'synthetic-b');
    const original = fingerprintFiles(root, ['src/a.js', 'b.js']);
    assert.match(original, /^[0-9a-f]{64}$/);
    assert.equal(fingerprintFiles(root, ['b.js', 'src/a.js']), original);
    assert.doesNotThrow(() => assertSnapshotUnchanged(original, original));
    writeFileSync(path.join(root, 'src', 'a.js'), 'synthetic-CHANGED');
    assert.throws(() => assertSnapshotUnchanged(original, fingerprintFiles(root, ['src/a.js','b.js'])), /drift/);
    writeFileSync(path.join(root, 'src', 'a.js'), 'synthetic-a');
    renameSync(path.join(root, 'b.js'), path.join(root, 'c.js'));
    assert.notEqual(fingerprintFiles(root, ['src/a.js','c.js']), original);
    assert.throws(() => fingerprintFiles(root, ['.env']), /not permitted/);
    assert.throws(() => fingerprintFiles(root, ['src/a.js','src/a.js']), /inventory/);
  } finally {
    cleanupTemporaryDirectory(root, prefix);
  }
});
