#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { parsePackJson, runNpmSync } from './npm-cli.mjs';

const projectRoot = path.resolve(import.meta.dirname, '..');

const REQUIRED_FILES = [
  'package/package.json',
  'package/cordis.patch.yml',
  'package/lib/index.js',
  'package/lib/client.js',
  'package/lib/types/index.d.ts',
  'package/locale/en.json',
  'package/locale/ru.json',
  'package/README.md',
  'package/README.en.md',
  'package/docs/SECURITY.md',
  'package/docs/COMPATIBILITY.md',
  'package/docs/SBOM.md',
  'package/docs/sbom.cdx.json',
  'package/docs/PUBLISHING.md',
  'package/docs/adr/0009-bundle-packaging-and-defaults.md',
];

const FORBIDDEN_PREFIXES = [
  'package/src/',
  'package/test/',
  'package/scripts/',
  'package/docs/SPEC.md',
  'package/docs/PROGRESS.md',
  'package/docs/plans/',
  'package/node_modules/',
  'package/.git/',
];

function isMain() {
  if (!process.argv[1]) return false;
  const entry = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === 'win32'
    ? entry.toLowerCase() === self.toLowerCase()
    : entry === self;
}

/** Minimal tar listing (enough for npm's gzipped tarballs of short paths). */
function listTarballEntries(tarballBuffer) {
  const tar = gunzipSync(tarballBuffer);
  const entries = [];
  let offset = 0;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every(byte => byte === 0)) break;
    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    const prefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const name = prefix.length > 0 ? `${prefix}/${rawName}` : rawName;
    const sizeText = header.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    const size = Number.parseInt(sizeText.length > 0 ? sizeText : '0', 8);
    if (!Number.isFinite(size) || size < 0) break;
    if (!name.startsWith('PaxHeader')) entries.push(name);
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return entries;
}

/**
 * Inspect `npm pack` output for the package root without running lifecycle
 * scripts (the caller builds lib/ first or relies on prepack in real packs).
 * @param {string} [root]
 * @returns {Promise<{ ok: boolean, errors: string[], files: string[], tarball: string | null }>}
 */
export async function checkPack(root = projectRoot) {
  const resolvedRoot = path.resolve(root);
  const errors = [];
  const packDir = await mkdtemp(path.join(os.tmpdir(), 'dsh-access-grants-pack-'));
  let tarballPath = null;
  try {
    let pkg;
    try {
      pkg = JSON.parse(await readFile(path.join(resolvedRoot, 'package.json'), 'utf8'));
    } catch (error) {
      return { ok: false, errors: [`package.json: ${error instanceof Error ? error.message : String(error)}`], files: [], tarball: null };
    }

    const result = runNpmSync(['pack', '--json', '--ignore-scripts', '--pack-destination', packDir], resolvedRoot);
    if (result.error) {
      errors.push(`npm pack failed to start: ${result.error.message}`);
      return { ok: false, errors, files: [], tarball: null };
    }
    if (result.status !== 0) {
      errors.push(`npm pack exited with code ${String(result.status)}: ${(result.stderr ?? result.stdout ?? '').trim()}`);
      return { ok: false, errors, files: [], tarball: null };
    }

    let packed;
    try {
      packed = parsePackJson(result.stdout ?? '');
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
      return { ok: false, errors, files: [], tarball: null };
    }
    const entry = Array.isArray(packed) ? packed[0] : packed;
    if (entry === null || typeof entry !== 'object') {
      errors.push('npm pack --json returned no package entry');
      return { ok: false, errors, files: [], tarball: null };
    }
    if (entry.name !== pkg.name) errors.push(`tarball name ${String(entry.name)} does not match package.json name ${String(pkg.name)}`);
    if (entry.version !== pkg.version) errors.push(`tarball version ${String(entry.version)} does not match package.json version ${String(pkg.version)}`);

    const files = Array.isArray(entry.files)
      ? entry.files
        .map(file => file.path)
        .filter(file => typeof file === 'string')
        .map(file => file.startsWith('package/') ? file : `package/${file}`)
      : [];
    for (const required of REQUIRED_FILES) {
      if (!files.includes(required)) errors.push(`tarball is missing required file ${required}`);
    }
    for (const file of files) {
      if (FORBIDDEN_PREFIXES.some(prefix => file === prefix.slice(0, -1) || file.startsWith(prefix))) {
        errors.push(`tarball must not include ${file}`);
      }
    }

    const filename = typeof entry.filename === 'string' ? entry.filename : null;
    if (filename === null) {
      errors.push('npm pack --json returned no filename');
    } else {
      tarballPath = path.join(packDir, filename);
      if (!existsSync(tarballPath)) {
        errors.push(`tarball ${filename} was not created`);
      } else {
        const buffer = await readFile(tarballPath);
        if (buffer.length === 0) errors.push('tarball is empty');
        const tarEntries = listTarballEntries(buffer);
        for (const required of REQUIRED_FILES) {
          if (!tarEntries.includes(required)) errors.push(`tarball archive is missing ${required}`);
        }
        for (const file of tarEntries) {
          if (FORBIDDEN_PREFIXES.some(prefix => file === prefix.slice(0, -1) || file.startsWith(prefix))) {
            errors.push(`tarball archive must not include ${file}`);
          }
        }
      }
    }
    return { ok: errors.length === 0, errors, files, tarball: tarballPath };
  } finally {
    await rm(packDir, { recursive: true, force: true }).catch(() => undefined);
  }
}

if (isMain()) {
  checkPack().then((result) => {
    if (!result.ok) {
      for (const error of result.errors) console.error(`check-pack: ${error}`);
      process.exitCode = 1;
      return;
    }
    console.log(`check-pack: OK (${String(result.files.length)} files)`);
  }).catch((error) => {
    console.error(`check-pack: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  });
}
