import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync,
  readFileSync, realpathSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { cleanupTemporaryDirectory, scanSecrets } from './ci-gitleaks.mjs';
import { scanSource } from './ci-sast.mjs';
import { scanDynamic } from './ci-dast.mjs';

const SAFE_ENV = new Set([
  'PATH', 'PATHEXT', 'SYSTEMROOT', 'WINDIR', 'COMSPEC',
  'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMFILES',
  'PROGRAMFILES(X86)', 'PROGRAMDATA', 'SYSTEMDRIVE', 'HOMEDRIVE', 'HOMEPATH',
  'TMP', 'TEMP', 'TMPDIR', 'LANG', 'LC_ALL', 'NUMBER_OF_PROCESSORS',
]);

export function safeEnvironment(source, temporaryDirectory) {
  const env = Object.fromEntries(Object.entries(source).filter(([key]) => SAFE_ENV.has(key.toUpperCase())));
  return {
    ...env,
    CI: 'true',
    npm_config_userconfig: path.join(temporaryDirectory, 'empty.npmrc'),
    npm_config_globalconfig: path.join(temporaryDirectory, 'empty-global.npmrc'),
    npm_config_cache: path.join(temporaryDirectory, 'npm-cache'),
    npm_config_registry: 'https://registry.npmjs.org/',
    npm_config_fetch_retries: '1',
    npm_config_fetch_timeout: '45000',
  };
}

export function assertSnapshotPath(relative) {
  if (typeof relative !== 'string' || !relative || /[\\:\u0000-\u001f]/.test(relative) ||
      path.isAbsolute(relative) || relative.split('/').some(segment => !segment || segment === '.' || segment === '..')) {
    throw new Error('Invalid snapshot path');
  }
  const lower = relative.toLowerCase();
  const segments = lower.split('/');
  const name = segments.at(-1);
  if (segments.some(part => ['.git', '.vercel', '.ci-artifacts', 'node_modules', 'dist', 'data', 'backups', 'test-results', 'playwright-report', 'coverage'].includes(part)) ||
      (name.startsWith('.env') && name !== '.env.example') ||
      ['.npmrc', '.netrc', 'id_rsa', 'id_ed25519'].includes(name) ||
      /\.(?:pem|key|p12|pfx|sqlite|sqlite3|db|sql\.gz|log)$/.test(name)) {
    throw new Error('Tracked or unignored file is not permitted in a CI snapshot');
  }
  return relative;
}

export function assertEnvExample(text) {
  // The example must not supply any working private credentials.
  const sensitive = /(?:PASSWORD|SECRET|TOKEN|PRIVATE_KEY|SERVICE_ROLE|COOKIE_KEY|DATABASE_URL|API_KEY|SECRET_KEY)$/i;
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (!match || !sensitive.test(match[1])) continue;
    if (!/^(?:\s*|\s*#.*|\s*["']{2}\s*)$/.test(match[2])) {
      throw new Error('Sensitive environment example must use an empty value');
    }
  }
}

export function assertLockfile(lock) {
  if (lock?.lockfileVersion !== 3 || !lock.packages || typeof lock.packages !== 'object') {
    throw new Error('Expected npm lockfileVersion 3');
  }
  const entries = Object.entries(lock.packages).filter(([name]) => name !== '');
  if (!entries.length) throw new Error('Empty dependency lockfile');
  for (const [name, item] of entries) {
    if (!name.startsWith('node_modules/') || typeof item?.resolved !== 'string' ||
        !item.resolved.startsWith('https://registry.npmjs.org/') ||
        typeof item.integrity !== 'string' || !/^sha(?:512|384|256)-[A-Za-z0-9+/=]+$/.test(item.integrity)) {
      throw new Error('Dependency source or integrity outside approved lockfile policy');
    }
  }
  return entries.length;
}

export function assertAudit(report, status) {
  const severity = report?.metadata?.vulnerabilities;
  if (report?.error || !severity || !['low', 'moderate', 'high', 'critical', 'total'].every(name => Number.isSafeInteger(severity[name]) && severity[name] >= 0)) {
    throw new Error('npm audit did not return a valid vulnerability summary');
  }
  if (status !== 0 || severity.high > 0 || severity.critical > 0) throw new Error('npm audit gate failed; address or investigate locally');
  return severity;
}

export function assertSbom(report) {
  if (report?.bomFormat !== 'CycloneDX' || typeof report.specVersion !== 'string' ||
      !Array.isArray(report.components) || !report.components.length ||
      !Array.isArray(report.dependencies)) throw new Error('Invalid or empty dependency SBOM');
  return { specVersion: report.specVersion, components: report.components.length };
}

function inside(root, absolute) {
  const relative = path.relative(root, absolute);
  return relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

function safeSourceFile(root, relative, { allowMissing = false } = {}) {
  assertSnapshotPath(relative);
  let filename = root;
  let info;
  for (const segment of relative.split('/')) {
    filename = path.join(filename, segment);
    try { info = lstatSync(filename); }
    catch (error) {
      if (allowMissing && error?.code === 'ENOENT') return null;
      throw error;
    }
    if (info.isSymbolicLink()) throw new Error('Symlinks are prohibited in the CI snapshot');
  }
  if (!info?.isFile() || !inside(root, filename) || !inside(root, realpathSync(filename))) {
    throw new Error('External or non-regular files are prohibited in the CI snapshot');
  }
  return { filename, info };
}

function lengthFrame(length) {
  const result = Buffer.alloc(8);
  result.writeBigUInt64BE(BigInt(length));
  return result;
}

export function fingerprintFiles(directory, relativePaths) {
  const root = realpathSync(directory);
  if (!Array.isArray(relativePaths) || !relativePaths.length ||
      new Set(relativePaths).size !== relativePaths.length) throw new Error('Invalid fingerprint path inventory');
  const digest = createHash('sha256');
  digest.update('DWYA-CI-SNAPSHOT-v1\0');
  for (const relative of [...relativePaths].sort()) {
    const before = safeSourceFile(root, relative);
    const content = readFileSync(before.filename);
    const after = safeSourceFile(root, relative);
    if (before.info.size !== content.length || before.info.size !== after.info.size ||
        before.info.mtimeMs !== after.info.mtimeMs || before.info.ctimeMs !== after.info.ctimeMs ||
        before.info.ino !== after.info.ino || before.info.dev !== after.info.dev) {
      throw new Error('Snapshot file changed during fingerprint; rerun once edits finish');
    }
    const name = Buffer.from(relative, 'utf8');
    digest.update(lengthFrame(name.length)).update(name).update(lengthFrame(content.length)).update(content);
  }
  return digest.digest('hex');
}

export function assertSnapshotUnchanged(expected, observed) {
  if (expected !== observed) throw new Error('Checkout byte drift detected; rerun the gate after all edits freeze');
}

function workingTreePaths(root) {
  const files = [...new Set(git(root, ['ls-files', '-z', '--cached', '--others', '--exclude-standard']).split('\0').filter(Boolean))];
  // Deliberately tolerate tracked removals in a development snapshot. Even a
  // dangling symlink is rejected; private/ignored paths are never opened.
  return files.filter(relative => safeSourceFile(root, relative, { allowMissing: true })).sort();
}

function fingerprintWorkingTree(root) {
  const before = workingTreePaths(root);
  const value = fingerprintFiles(root, before);
  const after = workingTreePaths(root);
  if (JSON.stringify(before) !== JSON.stringify(after)) {
    throw new Error('Checkout path drift detected; rerun the gate after all edits freeze');
  }
  return value;
}

function execute(command, args, { cwd, env, capture = false, allowNonZero = false, timeout = 180_000 }) {
  const result = spawnSync(command, args, {
    cwd, env, encoding: 'utf8', windowsHide: true,
    stdio: capture ? ['ignore', 'pipe', 'pipe'] : ['ignore', 'inherit', 'inherit'],
    maxBuffer: 20 * 1024 * 1024, timeout,
  });
  if (result.error || result.status === null || (!allowNonZero && result.status !== 0)) {
    throw new Error(`CI step failed: ${path.basename(command)} ${args.slice(0, 2).join(' ')}`);
  }
  return result;
}

function git(root, args) {
  return execute('git', args, { cwd: root, env: process.env, capture: true }).stdout;
}

function npm(args, options) {
  // Node's CLI avoids interpolating arguments into a Windows .cmd shell.
  if (process.platform === 'win32') {
    const cli = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');
    if (!existsSync(cli)) throw new Error('npm CLI not found beside the Windows Node installation');
    return execute(process.execPath, [cli, ...args], options);
  }
  return execute('npm', args, options);
}

function stage(root, snapshot, workingTree, commit) {
  if (!workingTree) {
    // Certify bytes from the immutable Git object, not the mutable working
    // copy (which could hide changes through assume-unchanged/skip-worktree).
    const entries = git(root, ['ls-tree', '-r', '-z', commit]).split('\0').filter(Boolean);
    const paths = entries.map(entry => {
      const match = entry.match(/^(100644|100755) blob [0-9a-f]{40,64}\t(.+)$/s);
      if (!match) throw new Error('Release snapshot contains a symlink, submodule or unsupported Git object');
      return assertSnapshotPath(match[2]);
    });
    const archive = path.join(path.dirname(snapshot), 'checkout.tar');
    execute('git', ['archive', '--format=tar', '--output', archive, commit], {
      cwd: root, env: process.env, capture: true,
    });
    execute('tar', ['-xf', archive, '-C', snapshot], {
      cwd: snapshot, env: process.env, capture: true,
    });
    for (const relative of paths) {
      const destination = path.resolve(snapshot, relative);
      if (!existsSync(destination) || !lstatSync(destination).isFile() || !inside(snapshot, realpathSync(destination))) {
        throw new Error('Release archive omitted or exported an unsafe tracked file');
      }
    }
    assertEnvExample(readFileSync(path.join(snapshot, '.env.example'), 'utf8'));
    return paths;
  }
  const paths = workingTreePaths(root);
  for (const relative of paths) {
    const source = safeSourceFile(root, relative).filename;
    const destination = path.resolve(snapshot, relative);
    if (!inside(snapshot, destination)) throw new Error('Snapshot path outside checkout');
    mkdirSync(path.dirname(destination), { recursive: true });
    copyFileSync(source, destination);
  }
  assertEnvExample(readFileSync(path.join(snapshot, '.env.example'), 'utf8'));
  return paths;
}

export async function main(argv) {
  if (argv.some(arg => !['--working-tree', '--sbom', '--scanner-only'].includes(arg))) {
    throw new Error('Usage: node scripts/ci-gate.mjs [--working-tree] [--sbom] [--scanner-only]');
  }
  const workingTree = argv.includes('--working-tree');
  const scannerOnly = argv.includes('--scanner-only');
  const retainSbom = argv.includes('--sbom');
  if (scannerOnly && retainSbom) throw new Error('Scanner-only mode does not generate a SBOM');
  const root = realpathSync(fileURLToPath(new URL('../', import.meta.url)));
  const initialHead = git(root, ['rev-parse', 'HEAD']).trim();
  const initialStatus = git(root, ['status', '--porcelain=v1', '--untracked-files=all']);
  if (!workingTree && initialStatus.trim()) throw new Error('Release gate requires a clean checkout; use --working-tree for development only');
  if (workingTree) console.log('Development snapshot: this run does not certify a committed release.');
  const prefix = 'dwya-ci-snapshot-';
  const temp = mkdtempSync(path.join(tmpdir(), prefix));
  try {
    const snapshot = path.join(temp, 'checkout');
    mkdirSync(snapshot, { mode: 0o700 });
    writeFileSync(path.join(temp, 'empty.npmrc'), '', { mode: 0o600 });
    writeFileSync(path.join(temp, 'empty-global.npmrc'), '', { mode: 0o600 });
    const env = safeEnvironment(process.env, temp);
    const paths = stage(root, snapshot, workingTree, initialHead);
    const snapshotHash = fingerprintFiles(snapshot, paths);
    const verifyCheckout = () => {
      if (git(root, ['rev-parse', 'HEAD']).trim() !== initialHead) throw new Error('Git HEAD changed during gate');
      if (workingTree) assertSnapshotUnchanged(snapshotHash, fingerprintWorkingTree(root));
      else if (git(root, ['status', '--porcelain=v1', '--untracked-files=all']).trim()) throw new Error('Checkout changed during release gate');
    };
    verifyCheckout();
    const lockSize = assertLockfile(JSON.parse(readFileSync(path.join(snapshot, 'package-lock.json'), 'utf8')));
    console.log(`Snapshot: ${paths.length} tracked or unignored paths; ${lockSize} dependency lock entries.`);
    console.log('Snapshot SHA-256 (paths + bytes): ' + snapshotHash);
    await scanSecrets({ repository: root, snapshot, env, diagnostics: workingTree });
    if (scannerOnly) {
      verifyCheckout();
      console.log('Scanner-only check finished; this is NOT a full CI gate.');
      return;
    }
    await scanSource({ snapshot, env, diagnostics: workingTree });
    const options = { cwd: snapshot, env };
    npm(['ci', '--ignore-scripts', '--include=dev', '--no-audit', '--no-fund'], options);
    npm(['test'], options);
    npm(['run', 'build'], options);
    await scanDynamic({ snapshot, env });
    const audit = npm(['audit', '--json', '--audit-level=high', '--ignore-scripts'], { ...options, capture: true, allowNonZero: true });
    let auditReport;
    try { auditReport = JSON.parse(audit.stdout); } catch { throw new Error('npm audit returned non-JSON response'); }
    const severity = assertAudit(auditReport, audit.status);
    console.log(`npm audit: ${JSON.stringify(severity)} (low/moderate findings require manual review)`);
    const sbomResult = npm(['sbom', '--sbom-format=cyclonedx', '--package-lock-only', '--ignore-scripts'], { ...options, capture: true });
    const sbomReport = JSON.parse(sbomResult.stdout);
    console.log(`SBOM: ${JSON.stringify(assertSbom(sbomReport))}`);
    verifyCheckout();
    console.log('Checkout snapshot unchanged: ' + snapshotHash);
    if (retainSbom) {
      const artifactDirectory = path.join(root, '.ci-artifacts');
      mkdirSync(artifactDirectory, { recursive: true });
      if (!lstatSync(artifactDirectory).isDirectory() || !inside(root, realpathSync(artifactDirectory))) {
        throw new Error('Invalid SBOM artifact directory');
      }
      // An existing symlink must never redirect the generated inventory.
      const filename = path.join(artifactDirectory, 'sbom.cdx.json');
      if (existsSync(filename) && !lstatSync(filename).isFile()) throw new Error('Invalid SBOM output file');
      writeFileSync(filename, sbomResult.stdout, { mode: 0o600 });
    }
    console.log('CI gate passed');
  } finally {
    cleanupTemporaryDirectory(temp, prefix);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
