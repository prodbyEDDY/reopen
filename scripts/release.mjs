#!/usr/bin/env node
// Builds the signed NSIS installer and publishes a GitHub release that installed apps
// pick up through their daily update check (tauri-plugin-updater).
//
//   node scripts/release.mjs --notes notes.md            build + publish
//   node scripts/release.mjs --notes notes.md --skip-build   publish an existing build
//   node scripts/release.mjs --no-publish                build + latest.json only
//
// The version comes from apps/desktop/src-tauri/tauri.conf.json (bump it first).
// The updater key is read from TAURI_SIGNING_PRIVATE_KEY or ~/.tauri/reopen-updater.key.
// See docs/RELEASING.md.

import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const REPO = 'prodbyEDDY/reopen';
const root = resolve(import.meta.dirname, '..');
const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const option = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};

function fail(message) {
  console.error(`\n✖ ${message}`);
  process.exit(1);
}

function run(cmd, cmdArgs, opts = {}) {
  const res = spawnSync(cmd, cmdArgs, { cwd: root, stdio: 'inherit', shell: process.platform === 'win32', ...opts });
  if (res.status !== 0) fail(`${cmd} ${cmdArgs.join(' ')} exited with ${res.status}`);
}

const conf = JSON.parse(readFileSync(join(root, 'apps/desktop/src-tauri/tauri.conf.json'), 'utf8'));
const version = conf.version;
const tag = `v${version}`;
const publish = !flag('--no-publish');
const notesPath = option('--notes');

if (publish && !notesPath) fail('pass --notes <file> with the release notes (or --no-publish)');
if (notesPath && !existsSync(notesPath)) fail(`notes file not found: ${notesPath}`);

if (publish) {
  const dirty = execFileSync('git', ['status', '--porcelain', '--untracked-files=no'], { cwd: root, encoding: 'utf8' }).trim();
  if (dirty && !flag('--allow-dirty')) {
    fail(`uncommitted changes would be shipped in the installer:\n${dirty}\ncommit them first (or pass --allow-dirty)`);
  }
  const existing = spawnSync('gh', ['release', 'view', tag, '-R', REPO], { cwd: root, stdio: 'ignore', shell: true });
  if (existing.status === 0) fail(`release ${tag} already exists: bump "version" in tauri.conf.json`);
}

// ------------------------------------------------------------------ build
const bundleDir = join(root, 'target/release/bundle/nsis');
const installerName = `Reopen_${version}_x64-setup.exe`;
const installer = join(bundleDir, installerName);

if (!flag('--skip-build')) {
  const env = { ...process.env };
  if (!env.TAURI_SIGNING_PRIVATE_KEY) {
    const keyFile = join(homedir(), '.tauri', 'reopen-updater.key');
    if (!existsSync(keyFile)) fail(`updater key not found: ${keyFile} (see docs/RELEASING.md)`);
    env.TAURI_SIGNING_PRIVATE_KEY = readFileSync(keyFile, 'utf8').trim();
  }
  env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD ??= '';
  if (!existsSync(join(root, 'resources/bin/winws2'))) run('pwsh', ['-File', 'resources/fetch.ps1']);
  console.log(`\n▶ Building Reopen ${version}…`);
  run('pnpm', ['--filter', '@reopen/desktop', 'tauri', 'build', '--bundles', 'nsis'], { env });
}

if (!existsSync(installer)) fail(`installer not found: ${installer}`);
if (!existsSync(`${installer}.sig`)) fail(`updater signature not found: ${installer}.sig (build with the key)`);

// ------------------------------------------------------------------ latest.json
const signature = readFileSync(`${installer}.sig`, 'utf8').trim();
const sha256 = createHash('sha256').update(readFileSync(installer)).digest('hex');
const notes = notesPath ? readFileSync(notesPath, 'utf8').trim() : '';
const latest = {
  version,
  notes,
  pub_date: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
  platforms: {
    'windows-x86_64': {
      signature,
      url: `https://github.com/${REPO}/releases/download/${tag}/${installerName}`,
    },
  },
};
const latestPath = join(bundleDir, 'latest.json');
writeFileSync(latestPath, `${JSON.stringify(latest, null, 2)}\n`);
console.log(`\n✔ ${installerName}\n  SHA-256: ${sha256}\n✔ latest.json`);

if (!publish) process.exit(0);

// ------------------------------------------------------------------ publish
const head = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
const remoteHas = spawnSync('git', ['branch', '-r', '--contains', head], { cwd: root, encoding: 'utf8' }).stdout.trim();
if (!remoteHas) fail(`commit ${head.slice(0, 7)} is not pushed yet: git push first`);

const bodyPath = join(tmpdir(), `reopen-release-${version}.md`);
writeFileSync(bodyPath, `${notes}\n\nSHA-256: \`${sha256}\`\n`);
console.log(`\n▶ Publishing ${tag}…`);
run('gh', [
  'release', 'create', tag,
  '-R', REPO,
  '--target', head,
  '--title', `"Reopen ${version}"`,
  '--notes-file', `"${bodyPath}"`,
  '--latest',
  `"${installer}"`,
  `"${installer}.sig"`,
  `"${latestPath}"`,
]);
console.log(`\n✔ https://github.com/${REPO}/releases/tag/${tag}\n  Installed apps will offer the update within a day.`);
