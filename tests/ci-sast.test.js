import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { assertRulePack, validateScanReport, assertDockerfileRuleSet, DOCKERFILE_RULE_IDS, reconstructPinnedRulePack, scannerUserArgs } from '../scripts/ci-sast.mjs';

test('SAST rule pack hash and shape are validated fail-closed', () => {
  const valid = Buffer.from(JSON.stringify({ rules: [{ id: 'synthetic-test' }] }));
  const digest = createHash('sha256').update(valid).digest('hex');
  assert.equal(assertRulePack(valid, digest).length, 1);
  assert.throws(() => assertRulePack(Buffer.from('{}'), digest), /checksum/);
  const empty = Buffer.from('{"rules":[]}');
  assert.throws(() => assertRulePack(empty, createHash('sha256').update(empty).digest('hex')), /malformed/);
});

test('official YAML presentation must reconstruct the exact original pinned JSON', () => {
  const parsed = { rules: [{ id: 'synthetic-test', languages: ['javascript'], pattern: 'call($X)', metadata: { license: 'fixture' } }] };
  const original = Buffer.from(JSON.stringify({ rules: parsed.rules, missed: 7 }));
  const digest = createHash('sha256').update(original).digest('hex');
  assert.deepEqual(reconstructPinnedRulePack(parsed, 7, digest), parsed.rules);
  // One semantic-byte change, a different original informational field, or
  // unexpected document metadata must never pass the pinned JSON check.
  const changed = { rules: [{ ...parsed.rules[0], pattern: 'call($Y)' }] };
  assert.throws(() => reconstructPinnedRulePack(changed, 7, digest), /checksum/);
  assert.throws(() => reconstructPinnedRulePack(parsed, 8, digest), /checksum/);
  assert.throws(() => reconstructPinnedRulePack({ ...parsed, extra: true }, 7, digest), /shape/);
  assert.throws(() => reconstructPinnedRulePack({ ...parsed, missed: 7 }, 7, digest), /shape/);
});

test('SAST report requires expected version, findings/errors arrays and actual required source coverage', () => {
  const sample = { version: '1.188.0', results: [], errors: [], paths: { scanned: ['scan/source/server/cloud.js'] } };
  assert.deepEqual(validateScanReport(sample, ['server/cloud.js']), { version: '1.188.0', scanned: 1, errors: 0, findings: 0 });
  assert.throws(() => validateScanReport(sample, ['server/index.js']), /coverage/);
  assert.throws(() => validateScanReport({ ...sample, errors: null }, ['server/cloud.js']), /invalid/);
});

test('alternate official Dockerfile pack must preserve all seven IDs, source and license notices', () => {
  const rules = DOCKERFILE_RULE_IDS.map(id => ({ id, languages: ['dockerfile'],
    metadata: { source: 'https://semgrep.dev/r/' + id, license: 'Semgrep Rules License v1.0. For more details, visit semgrep.dev/legal/rules-license' } }));
  assert.equal(assertDockerfileRuleSet(rules).length, 7);
  assert.throws(() => assertDockerfileRuleSet(rules.slice(1)), /identity/);
  assert.throws(() => assertDockerfileRuleSet([...rules.slice(1), rules[1]]), /identity/);
  const altered = rules.map((rule, i) => i === 0 ? { ...rule, metadata: { ...rule.metadata, license: 'altered' } } : rule);
  assert.throws(() => assertDockerfileRuleSet(altered), /license/);
});

test('Linux scanner runs as private bind-mount owner without changing Windows behavior', () => {
  assert.deepEqual(scannerUserArgs('linux', 1001, 1001), ['--user', '1001:1001', '--env', 'HOME=/tmp']);
  assert.deepEqual(scannerUserArgs('linux', 1234, 5678), ['--user', '1234:5678', '--env', 'HOME=/tmp']);
  assert.deepEqual(scannerUserArgs('win32', undefined, undefined), []);
  assert.throws(() => scannerUserArgs('linux', -1, 1001), /ownership/);
  assert.throws(() => scannerUserArgs('linux', 1001, '1001'), /ownership/);
});
