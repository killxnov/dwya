import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { cleanupTemporaryDirectory } from './ci-gitleaks.mjs';

// CE container identity and registry rule byte hashes verified on 2026-12-26.
// Registry packs can change; a mismatch is an intentional release blocker.
const IMAGE = 'semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8';
const VERSION = '1.188.0';
const RULE_PACKS = Object.freeze({
  javascript: '51d46dd13e59ca19d49e4e0d1152e15a08b5c67fad8b951cc1c103e5eb59e0b0',
  react: 'ad2723cb2c9cc74ece86e1bad703599d9ef126600204da2b55cc9887847ac6ed',
  dockerfile: '668a3ef613e9261996d2f1bce55343ef1d566ba4fad1164892bf45db933c1e1c',
  'docker-compose': '6ea390da0c802921630363f0da376411aadcd92061b97d80028aab2fbb1098dc',
  'github-actions': '076d07434884cf64089a534a7948aa638eb57b96a8e08edb0de7ed65f10bc379',
});
// The official registry's equivalent YAML presentation omits this top-level
// informational field. Each value reproduces the original pinned JSON bytes.
const RULE_PACK_MISSED = Object.freeze({
  javascript: 242, react: 1, dockerfile: 20, 'docker-compose': 0, 'github-actions': 0,
});
// The official Dockerfile pack is sometimes returned as YAML rather than the
// earlier JSON bytes. On 2026-12-26, the exact YAML below was verified against
// all seven individual official rule endpoints (semantics, IDs and notices).
// No rule text is committed or distributed; both representations are pinned.
const DOCKERFILE_YAML_SHA256 = 'e0a371f2d78121435704b63abb59609621ed77ea796f6747c82549e642dc85ae';
export const DOCKERFILE_RULE_IDS = Object.freeze([
  'dockerfile.security.last-user-is-root.last-user-is-root',
  'dockerfile.security.missing-user.missing-user',
  'generic.dockerfile.missing-zypper-no-confirm-switch.missing-zypper-no-confirm-switch',
  'dockerfile.security.missing-user-entrypoint.missing-user-entrypoint',
  'dockerfile.security.no-sudo-in-dockerfile.no-sudo-in-dockerfile',
  'dockerfile.security.dockerd-socket-mount.dockerfile-dockerd-socket-mount',
  'dockerfile.audit.dockerfile-pip-extra-index-url.dockerfile-pip-extra-index-url',
]);
const DOCKERFILE_LICENSE = 'Semgrep Rules License v1.0. For more details, visit semgrep.dev/legal/rules-license';

export function assertDockerfileRuleSet(rules) {
  if (!Array.isArray(rules) || rules.length !== DOCKERFILE_RULE_IDS.length ||
      new Set(rules.map(rule => rule?.id)).size !== DOCKERFILE_RULE_IDS.length ||
      DOCKERFILE_RULE_IDS.some(id => !rules.some(rule => rule?.id === id)) ||
      rules.some(rule => !Array.isArray(rule.languages) || !rule.languages.includes('dockerfile') ||
        rule.metadata?.source !== 'https://semgrep.dev/r/' + rule.id || rule.metadata?.license !== DOCKERFILE_LICENSE)) {
    throw new Error('Dockerfile rule pack identity or license mismatch.');
  }
  return rules;
}

const SAFE_RULE_YAML_PARSER = `import sys,json
from ruamel.yaml import YAML
from ruamel.yaml.events import AliasEvent, MappingStartEvent, MappingEndEvent, SequenceStartEvent, SequenceEndEvent
raw=sys.stdin.buffer.read(5000001)
if len(raw)>5000000: raise ValueError("Rule configuration too large")
source=raw.decode("utf8")
loader=YAML(typ="safe")
loader.allow_duplicate_keys=False
depth=0
for i,event in enumerate(loader.parse(source)):
    if i>=200000 or isinstance(event,AliasEvent) or getattr(event,"anchor",None) is not None or getattr(event,"tag",None) is not None:
        raise ValueError("Unsupported YAML construct")
    if isinstance(event,(MappingStartEvent,SequenceStartEvent)): depth+=1
    if isinstance(event,(MappingEndEvent,SequenceEndEvent)): depth-=1
    if depth>64: raise ValueError("Rule nesting exceeds limit")
loader=YAML(typ="safe")
loader.allow_duplicate_keys=False
print(json.dumps(loader.load(source),ensure_ascii=False,separators=(",",":"),allow_nan=False))`;

export function parseOfficialRuleYaml(bytes, directory, env) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > MAX_PACK_BYTES) {
    throw new Error('Semgrep YAML rule size is invalid.');
  }
  // Parse only public registry bytes in the pinned container, with no source
  // mount or network. Reject aliases/anchors/tags/duplicates and bound parser
  // resources even if the upstream response is malicious.
  const result = spawnSync('docker', [
    'run', '--rm', '--pull=missing', '-i', '--network', 'none', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--cpus', '1', '--memory', '256m',
    '--entrypoint', 'python', IMAGE, '-c', SAFE_RULE_YAML_PARSER,
  ], { cwd: directory, env, input: bytes, encoding: 'utf8', timeout: 30_000, maxBuffer: MAX_PACK_BYTES, windowsHide: true });
  if (result.error || result.status !== 0) throw new Error('Official Semgrep YAML could not be parsed safely.');
  try { return JSON.parse(result.stdout); } catch { throw new Error('Invalid Semgrep YAML parser output.'); }
}

export function reconstructPinnedRulePack(parsed, missed, expectedDigest) {
  // Reject any unexpected field, rather than silently stripping it. Recreate
  // precisely the compact JSON representation and validate its original hash.
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
      Object.keys(parsed).length !== 1 || !Object.hasOwn(parsed, 'rules') ||
      !Array.isArray(parsed.rules) || !Number.isSafeInteger(missed) || missed < 0) {
    throw new Error('Unexpected Semgrep YAML rule pack shape.');
  }
  const reconstructed = Buffer.from(JSON.stringify({ rules: parsed.rules, missed }), 'utf8');
  return assertRulePack(reconstructed, expectedDigest);
}

const SCAN_ROOTS = ['src', 'server', 'api', 'scripts', 'supabase', '.github', 'Dockerfile', 'compose.yaml', 'Caddyfile', 'vite.config.js', 'vercel.json', 'index.html'];
const REQUIRED_PATHS = ['server/cloud.js', 'server/index.js', 'server/page-shell.js', 'server/request-rate-limits.js', 'server/security-headers.js', 'api/page.js', 'api/admin-page.js', 'src/api.js', 'src/profile-safety.js', 'scripts/ci-gate.mjs', 'scripts/assert-json-ld-hash.mjs', '.github/workflows/security.yml'];
const MAX_PACK_BYTES = 5_000_000;

export function assertRulePack(bytes, expectedDigest) {
  if (!Buffer.isBuffer(bytes) || bytes.length > MAX_PACK_BYTES || createHash('sha256').update(bytes).digest('hex') !== expectedDigest) {
    throw new Error('Semgrep rule checksum mismatch; review the official update before changing pinned hashes.');
  }
  let parsed;
  try { parsed = JSON.parse(bytes.toString('utf8')); } catch { throw new Error('Invalid Semgrep rule JSON.'); }
  if (!Array.isArray(parsed.rules) || !parsed.rules.length || parsed.rules.some(rule => typeof rule?.id !== 'string' || !rule.id)) {
    throw new Error('Empty or malformed Semgrep rule pack.');
  }
  return parsed.rules;
}

function scannedPath(value, relative) {
  return typeof value === 'string' && (value === relative || value.endsWith('/' + relative));
}

export function validateScanReport(report, expectedPaths = REQUIRED_PATHS) {
  if (report?.version !== VERSION || !Array.isArray(report.results) || !Array.isArray(report.errors) ||
      !Array.isArray(report.paths?.scanned) || !report.paths.scanned.length ||
      expectedPaths.some(relative => !report.paths.scanned.some(item => scannedPath(item, relative)))) {
    throw new Error('Semgrep report is invalid or lacks mandatory source coverage.');
  }
  return { version: report.version, scanned: report.paths.scanned.length, errors: report.errors.length, findings: report.results.length };
}

function safeResultDiagnostic(finding) {
  const rule = /^[a-z0-9_.-]{1,250}$/i.test(finding.check_id || '') ? finding.check_id : 'unknown-rule';
  const source = String(finding.path || '').replace(/^\/?scan\/source\//, '').replace(/^source\//, '');
  const safe = /^[a-z0-9_/. -]{1,200}$/i.test(source) && !source.split('/').includes('..') ? source : '[path withheld]';
  const line = Number.isSafeInteger(finding.start?.line) ? finding.start.line : 0;
  return `${rule} ${safe}:${line}`;
}

// On Linux the private 0700/0600 bind mount belongs to the runner, not
// container root. With all capabilities dropped, matching UID/GID is required.
export function scannerUserArgs(platform = process.platform, uid = process.getuid?.(), gid = process.getgid?.()) {
  if (platform !== 'linux') return [];
  if (!Number.isSafeInteger(uid) || uid < 0 || !Number.isSafeInteger(gid) || gid < 0) {
    throw new Error('Cannot determine Linux scanner mount ownership.');
  }
  return ['--user', `${uid}:${gid}`, '--env', 'HOME=/tmp'];
}

export async function scanSource({ snapshot, env, diagnostics = false }) {
  const prefix = 'dwya-ci-sast-';
  const directory = mkdtempSync(path.join(tmpdir(), prefix));
  try {
    const source = path.join(directory, 'source');
    mkdirSync(source, { mode: 0o700 });
    // Input is already the safe staged snapshot, not the active checkout. Copy
    // only source/infra paths; there is intentionally no .env, .git, repo data,
    // node_modules, build output or reports mounted in the scanner.
    for (const name of SCAN_ROOTS) {
      const from = path.join(snapshot, name);
      if (existsSync(from)) cpSync(from, path.join(source, name), { recursive: true, errorOnExist: true });
    }
    const rules = new Map();
    const yamlRuleIds = [];
    const configArgs = ['--config', '/scan/rules.json'];
    for (const [pack, digest] of Object.entries(RULE_PACKS)) {
      const response = await fetch('https://semgrep.dev/c/p/' + pack, { signal: AbortSignal.timeout(30_000) });
      if (!response.ok || Number(response.headers.get('content-length') || 0) > MAX_PACK_BYTES) throw new Error('Semgrep public rule download failed.');
      const bytes = Buffer.from(await response.arrayBuffer());
      const actualDigest = createHash('sha256').update(bytes).digest('hex');
      if (pack === 'dockerfile' && actualDigest === DOCKERFILE_YAML_SHA256) {
        const parsed = assertDockerfileRuleSet(parseOfficialRuleYaml(bytes, directory, env).rules);
        for (const rule of parsed) yamlRuleIds.push(rule.id);
        // Preserve the licensed original bytes and notices; no conversion or
        // rule text publication. The scanner consumes it as another config.
        writeFileSync(path.join(directory, 'dockerfile.yml'), bytes, { mode: 0o600 });
        configArgs.push('--config', '/scan/dockerfile.yml');
      } else {
        let parsed;
        const mime = (response.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
        if (actualDigest !== digest && ['text/yaml','application/yaml','application/x-yaml'].includes(mime)) {
          parsed = reconstructPinnedRulePack(parseOfficialRuleYaml(bytes, directory, env), RULE_PACK_MISSED[pack], digest);
        } else {
          parsed = assertRulePack(bytes, digest);
        }
        if (pack === 'dockerfile') assertDockerfileRuleSet(parsed);
        for (const rule of parsed) rules.set(rule.id, rule);
      }
    }
    const totalRules = new Set([...rules.keys(), ...yamlRuleIds]).size;
    if (totalRules !== 99) throw new Error('Pinned Semgrep rule inventory changed unexpectedly.');
    const config = path.join(directory, 'rules.json');
    writeFileSync(config, JSON.stringify({ rules: [...rules.values()] }), { mode: 0o600 });
    const result = spawnSync('docker', [
      'run', '--rm', '--pull=missing', '--network', 'none', '--cap-drop', 'ALL',
      '--security-opt', 'no-new-privileges', '--cpus', '2', '--memory', '2g',
      ...scannerUserArgs(),
      '--mount', 'type=bind,source=' + directory + ',target=/scan,readonly',
      IMAGE, 'semgrep', 'scan', '--metrics=off', '--disable-version-check',
      '--no-git-ignore', '--no-rewrite-rule-ids', ...configArgs,
      '--json', '--quiet', '/scan/source', '/scan/source/.github/workflows/security.yml',
    ], { cwd: directory, env, encoding: 'utf8', timeout: 240_000, maxBuffer: 10 * 1024 * 1024, windowsHide: true });
    if (result.error || result.status !== 0) {
      // Public CI reports only numeric exit status, never scanner stdout/stderr.
      const status = Number.isInteger(result.status) ? result.status : 'unavailable';
      throw new Error(`Offline SAST scanner failed (exit ${status}); Docker and public pinned image are required.`);
    }
    let report;
    try { report = JSON.parse(result.stdout); } catch { throw new Error('Semgrep returned an invalid report.'); }
    const requiredPaths = [...REQUIRED_PATHS];
    // Backup implementation is intentionally not part of this migration-free hotfix.
    // Its source coverage becomes mandatory whenever that implementation exists.
    if (existsSync(path.join(snapshot, 'scripts/backup-core.mjs'))) requiredPaths.push('scripts/backup-core.mjs');
    const summary = validateScanReport(report, requiredPaths);
    console.log('SAST: ' + JSON.stringify({ ...summary, rules: totalRules }));
    if (summary.errors || summary.findings) {
      if (diagnostics) for (const finding of report.results.slice(0, 20)) console.error('SAST metadata: ' + safeResultDiagnostic(finding));
      // Never print report code, match values or findings metadata in public CI.
      throw new Error('SAST found code concerns or scanner errors; review privately before release.');
    }
  } finally {
    cleanupTemporaryDirectory(directory, prefix);
  }
}
