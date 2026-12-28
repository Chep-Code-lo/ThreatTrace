// Cross-check the release inputs on both hosts before installing dependencies.
// npm ci and Cargo --locked still perform dependency resolution/integrity checks.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const read = name => readFileSync(new URL(name, root), 'utf8');
const run = (program, args) => execFileSync(program, args, { cwd: root, encoding: 'utf8' }).trim();
const pkg = JSON.parse(read('package.json'));
const { productName, identifier, version } = JSON.parse(read('src-tauri/tauri.conf.json'));
const lock = JSON.parse(read('package-lock.json'));
const cargo = JSON.parse(run('cargo', ['metadata', '--format-version', '1', '--no-deps', '--offline', '--locked']));
assert.equal(productName, 'ThreatTrace');
assert.equal(identifier, 'app.threattrace.desktop');
assert.equal(lock.lockfileVersion, 3);
for (const manifest of [pkg, lock, lock.packages[''], ...cargo.packages]) {
  assert.equal(manifest.version, version, 'Release versions differ across Cargo, npm or Tauri');
}
for (const key of ['dependencies', 'devDependencies']) assert.deepEqual(lock.packages[''][key], pkg[key]);
for (const [name, entry] of Object.entries(lock.packages)) {
  if (!name || entry.inBundle) continue; // The parent tarball covers bundled packages.
  assert.match(entry.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/, 'Missing npm SHA-512 for ' + name);
  assert.equal(new URL(entry.resolved).origin, 'https://registry.npmjs.org', 'Unexpected npm source for ' + name);
}

// A lockfile regenerated on one OS can accidentally omit the other OS's
// optional binary packages. Check the exact corresponding wrapper versions.
for (const wrapper of ['@tauri-apps/cli', '@tailwindcss/oxide', 'rolldown', 'lightningcss']) {
  const parent = lock.packages['node_modules/' + wrapper];
  for (const suffix of ['win32-x64-msvc', 'linux-x64-gnu']) {
    const native = Object.keys(parent.optionalDependencies).find(key => key.endsWith('-' + suffix));
    assert.ok(native && lock.packages['node_modules/' + native], 'Missing ' + suffix + ' binary for ' + wrapper);
    assert.equal(lock.packages['node_modules/' + native].version, parent.optionalDependencies[native]);
  }
}
const locks = ['Cargo.lock', 'package-lock.json'];
run('git', ['ls-files', '--error-unmatch', '--', ...locks]);
const digest = name => createHash('sha256').update(read(name).replaceAll('\r\n', '\n')).digest('hex');
console.log(JSON.stringify({
  version, node: process.version, host: process.platform + '-' + process.arch,
  rustc: run('rustc', ['-Vv']), cargo: run('cargo', ['--version']),
  lfNormalizedSha256: Object.fromEntries(locks.map(name => [name, digest(name)])),
}, null, 2));
