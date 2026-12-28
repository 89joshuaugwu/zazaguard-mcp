import assert from 'node:assert/strict';
import fs from 'node:fs';
import {execFileSync} from 'node:child_process';
import {verifyDisclosure} from './verify-disclosure.mjs';
import path from 'node:path';
import {createHash} from 'node:crypto';

const [metadataPath, directory] = process.argv.slice(2);
const manifest = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const packages = JSON.parse(fs.readFileSync(metadataPath, 'utf8'));
assert.equal(packages.length, 1);
const pack = packages[0];
assert.equal(pack.name, manifest.name);
assert.equal(pack.version, manifest.version);
assert.equal(pack.filename, manifest.name + '-' + manifest.version + '.tgz');
assert.deepEqual(manifest.dependencies ?? {}, {});
for (const lifecycle of ['preinstall','install','postinstall','prepare','prepack','postpack','prepublish','prepublishOnly','publish','postpublish']) {
  assert.ok(!Object.hasOwn(manifest.scripts ?? {}, lifecycle), 'Unexpected lifecycle hook: ' + lifecycle);
}
const allowed = new Set(['bin','lib','skills','docs','examples','README.md','LICENSE','DISCLOSURE','PRIVACY.md','SECURITY.md','CHANGELOG.md','package.json']);
const names = new Set();
for (const file of pack.files) {
  const parts = file.path.split('/');
  assert.ok(allowed.has(parts[0]), 'Unexpected package path: ' + file.path);
  assert.ok(parts.every(p => p && p !== '..' && p !== '.' && !/^(?:\.env(?:\..*)?|\.git|\.npmrc|\.ssh|\.aws|node_modules|credentials(?:\.json)?|.*\.(?:pem|key|p12|pfx))$/i.test(p)), 'Sensitive package path: ' + file.path);
  assert.ok(!names.has(file.path), 'Duplicate package path: ' + file.path);
  assert.equal(file.mode & 0o6002, 0, 'Unsafe package mode: ' + file.path);
  if (file.path === 'bin/zazaguard.mjs') assert.ok(file.mode & 0o100, 'Packaged CLI must be executable');
  names.add(file.path);
}
for (const required of ['package.json','bin/zazaguard.mjs','lib/engine.mjs','lib/protocol.mjs','lib/connection-check.mjs','examples/hosted-check.py','docs/connection-checks.md','skills/zazaguard-review/SKILL.md','LICENSE','DISCLOSURE','SECURITY.md','PRIVACY.md']) assert.ok(names.has(required), 'Missing ' + required);
const archive = path.resolve(directory, pack.filename);
const bytes = fs.readFileSync(archive);
const integrity = 'sha512-' + createHash('sha512').update(bytes).digest('base64');
assert.equal(integrity, pack.integrity, 'Tarball integrity mismatch');
// Inspect the actual archive even if the pack metadata lists the expected files.
const reviewed = new URL('../DISCLOSURE', import.meta.url);
assert.ok(fs.lstatSync(reviewed).isFile(), 'DISCLOSURE must be a regular file');
const readMember = member => execFileSync('tar', ['-xOzf', archive, member], {
  encoding: 'utf8', maxBuffer: 1024 * 1024
});
const packedManifest = JSON.parse(readMember('package/package.json'));
assert.deepEqual(packedManifest.contentPolicy, manifest.contentPolicy);
verifyDisclosure(packedManifest, readMember('package/DISCLOSURE'), fs.readFileSync(reviewed, 'utf8'));
console.log(JSON.stringify({name:pack.name,version:pack.version,filename:pack.filename,files:names.size,integrity,sha256:createHash('sha256').update(bytes).digest('hex')},null,2));
