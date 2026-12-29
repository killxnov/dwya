import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const VERSION = '8.30.1';
const ASSETS = Object.freeze({
  'linux-x64': { file: 'gitleaks_8.30.1_linux_x64.tar.gz', digest: '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb', binary: 'gitleaks' },
  'win32-x64': { file: 'gitleaks_8.30.1_windows_x64.zip', digest: 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e', binary: 'gitleaks.exe' },
});

export function cleanupTemporaryDirectory(directory, prefix) {
  // Delete only the dedicated, freshly-created directory, never an arbitrary path.
  const actual = realpathSync(directory);
  if (path.dirname(actual) !== realpathSync(tmpdir()) || !path.basename(actual).startsWith(prefix)) {
    throw new Error('Refusing unsafe temporary directory cleanup');
  }
  rmSync(actual, { recursive: true, force: true });
}

function run(binary, args, cwd, env) {
  const result = spawnSync(binary, args, { cwd, env, encoding: 'utf8', timeout: 120_000, maxBuffer: 2 * 1024 * 1024, windowsHide: true });
  if (result.error) throw new Error('Security scanner could not run successfully');
  return result;
}

function reportInfo(file, target, diagnostics) {
  try {
    const report = JSON.parse(readFileSync(file, 'utf8'));
    if (!Array.isArray(report)) return null;
    if (diagnostics) {
      for (const finding of report.slice(0, 20)) {
        const source = typeof finding.File === 'string' ? finding.File : '';
        const relative = (path.isAbsolute(source) ? path.relative(target, source) : source).replaceAll(path.sep, '/');
        const rule = /^[a-z0-9_-]{1,100}$/i.test(finding.RuleID || '') ? finding.RuleID : 'unknown-rule';
        // Local development diagnostics include only safe relative paths, line
        // numbers and rule identifiers. Never print Secret, Match or context.
        const safe = /^[a-z0-9_/. -]{1,200}$/i.test(relative) && !relative.split('/').includes('..') ? relative : '[path withheld]';
        const line = Number.isSafeInteger(finding.StartLine) ? finding.StartLine : 0;
        console.error(`Scanner metadata: ${rule} ${safe}:${line}`);
      }
    }
    return report.length;
  } catch {
    return null;
  }
}

export async function scanSecrets({ repository, snapshot, env, diagnostics = false }) {
  const asset = ASSETS[`${process.platform}-${process.arch}`];
  if (!asset) throw new Error('Unsupported Gitleaks platform; gate must run on a supported x64 Linux or Windows computer.');
  const prefix = 'dwya-ci-gitleaks-';
  const directory = mkdtempSync(path.join(tmpdir(), prefix));
  try {
    const url = `https://github.com/gitleaks/gitleaks/releases/download/v${VERSION}/${asset.file}`;
    const response = await fetch(url, { signal: AbortSignal.timeout(90_000) });
    if (!response.ok || Number(response.headers.get('content-length') || 0) > 30_000_000) {
      throw new Error('Official scanner download unsuccessful');
    }
    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.length > 30_000_000 || createHash('sha256').update(bytes).digest('hex') !== asset.digest) {
      throw new Error('Gitleaks release SHA-256 mismatch');
    }
    const archive = path.join(directory, asset.file);
    writeFileSync(archive, bytes, { mode: 0o600 });
    const extracted = run('tar', ['-xf', archive, '-C', directory, asset.binary], directory, env);
    if (extracted.status !== 0) throw new Error('Gitleaks extraction failed');
    const binary = path.join(directory, asset.binary);
    const config = path.join(snapshot, '.gitleaks.toml');
    const scans = [
      ['history', ['git', '--log-opts=--all'], repository],
      ['snapshot', ['dir'], snapshot],
    ];
    for (const [kind, command, target] of scans) {
      const report = path.join(directory, `${kind}.json`);
      const result = run(binary, [
        ...command, '--config', config, '--redact=100', '--no-banner',
        '--log-level=error', '--report-format=json', '--report-path', report,
        target,
      ], directory, env);
      // Reports and scanner output stay in temporary storage. Never place
      // potentially sensitive findings in Actions logs, SBOM or artifacts.
      if (result.status !== 0) {
        const count = reportInfo(report, target, diagnostics);
        throw new Error(`Gitleaks ${kind} failed${count === null ? ' (scanner error)' : ` (${count} findings)`}; review privately before proceeding.`);
      }
      console.log(`Gitleaks ${kind}: passed (redacted, local report discarded)`);
    }
  } finally {
    cleanupTemporaryDirectory(directory, prefix);
  }
}
