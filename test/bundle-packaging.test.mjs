import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { checkPack } from '../scripts/check-pack.mjs';
import { buildProject } from '../scripts/build.mjs';

const projectRoot = path.resolve(import.meta.dirname, '..');

async function readJson(relative) {
  return JSON.parse(await readFile(path.join(projectRoot, relative), 'utf8'));
}

test('package manifest is an installable DSH bundle with client and metadata', async () => {
  const pkg = await readJson('package.json');
  assert.equal(pkg.name, 'dsh-access-grants');
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.notEqual(pkg.version, '0.0.0');
  assert.equal(pkg.private, undefined);
  assert.equal(pkg.dsh.manifestVersion, 1);
  assert.equal(pkg.dsh.bundle.patch, './cordis.patch.yml');
  assert.equal(pkg.dsh.client.platform, 'web');
  assert.ok(Array.isArray(pkg.dsh.client.inject));
  assert.equal(Object.hasOwn(pkg, 'dependencies'), false);
  for (const entry of ['lib', 'locale', 'cordis.patch.yml', 'README.md', 'README.en.md', 'docs/SECURITY.md', 'docs/PUBLISHING.md']) {
    assert.ok(pkg.files.includes(entry), `files must include ${entry}`);
  }
  assert.equal(pkg.files.some(entry => entry.startsWith('src') || entry.startsWith('test') || entry.startsWith('scripts')), false);
  assert.match(pkg.scripts.prepack, /build/);
  assert.equal(pkg.scripts.postinstall, undefined);
  assert.equal(pkg.scripts.install, undefined);
});

test('bundle patch inserts only the access-grants row without overriding built-in permission', async () => {
  const patch = await readFile(path.join(projectRoot, 'cordis.patch.yml'), 'utf8');
  const yaml = patch.split(/\r?\n/).filter(line => !/^\s*#/.test(line)).join('\n');
  assert.match(yaml, /^- insert:\s*$/m);
  assert.match(yaml, /^\s+- id: access-grants\s*$/m);
  assert.match(yaml, /^\s+name: dsh-access-grants\s*$/m);
  assert.doesNotMatch(yaml, /conversation\.input\.permission/);
  assert.doesNotMatch(yaml, /!!js/);
  assert.doesNotMatch(yaml, /tenantId:|policyPath:|dataDir:|config:/);
  assert.equal(yaml.match(/^\s+- id:/gm)?.length, 1);
});

test('version is synchronized across package-lock, SBOM JSON and SBOM docs', async () => {
  const pkg = await readJson('package.json');
  const lock = await readJson('package-lock.json');
  assert.equal(lock.version, pkg.version);
  assert.equal(lock.packages[''].version, pkg.version);
  const sbom = await readJson('docs/sbom.cdx.json');
  const ref = `pkg:npm/dsh-access-grants@${pkg.version}`;
  assert.equal(sbom.metadata.component.version, pkg.version);
  assert.equal(sbom.metadata.component['bom-ref'], ref);
  assert.equal(sbom.components.some(component => component.name === 'dsh-access-grants'), false);
  assert.equal(sbom.dependencies.find(entry => entry.ref === ref)?.dependsOn.length, 0);
  const sbomDoc = await readFile(path.join(projectRoot, 'docs/SBOM.md'), 'utf8');
  assert.match(sbomDoc, new RegExp(`dsh-access-grants@${pkg.version.replaceAll('.', '\\.')}`));
});

test('npm pack contains bundle patch, built lib, locale and docs but no source or local docs', async () => {
  if (!existsSync(path.join(projectRoot, 'lib', 'index.js')) || !existsSync(path.join(projectRoot, 'lib', 'client.js'))) {
    await buildProject(projectRoot);
  }
  const result = await checkPack(projectRoot);
  assert.equal(result.ok, true, result.errors.join('\n'));
  assert.ok(result.files.includes('package/cordis.patch.yml'));
  assert.ok(result.files.includes('package/lib/index.js'));
  assert.ok(result.files.includes('package/lib/client.js'));
  assert.ok(result.files.some(file => file.startsWith('package/docs/adr/0009-')));
  assert.equal(result.files.some(file => file.startsWith('package/src/')), false);
  assert.equal(result.files.some(file => file.startsWith('package/test/')), false);
  assert.equal(result.files.some(file => file.startsWith('package/scripts/')), false);
});
