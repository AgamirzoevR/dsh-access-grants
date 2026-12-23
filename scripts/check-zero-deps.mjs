#!/usr/bin/env node
import { readFile, readdir } from 'node:fs/promises';
import { isBuiltin } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = path.resolve(import.meta.dirname, '..');

const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs']);

const REACT_SPECIFIERS = new Set([
  'react',
  'react-dom',
  'react/jsx-runtime',
  'react/jsx-dev-runtime',
]);

/**
 * Recursively list source files under `<root>/src`.
 * A missing `src` directory yields an empty list.
 * @param {string} root
 * @returns {Promise<string[]>}
 */
export async function listSourceFiles(root) {
  const files = [];

  async function walk(dir) {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (error) {
      if (error && typeof error === 'object' && error.code === 'ENOENT') return;
      throw error;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile() && SOURCE_EXTENSIONS.has(path.extname(entry.name))) {
        files.push(full);
      }
    }
  }

  await walk(path.join(root, 'src'));
  return files;
}

/**
 * Replace comments with spaces while preserving line breaks and offsets.
 * String and template literals are left intact.
 * @param {string} source
 * @returns {string}
 */
export function stripComments(source) {
  let out = '';
  let i = 0;
  const n = source.length;
  let state = 'code';
  let quote = '';

  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];

    if (state === 'code') {
      if (ch === '/' && next === '/') {
        state = 'line';
        out += '  ';
        i += 2;
        continue;
      }
      if (ch === '/' && next === '*') {
        state = 'block';
        out += '  ';
        i += 2;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        state = 'string';
        quote = ch;
        out += ch;
        i += 1;
        continue;
      }
      out += ch;
      i += 1;
    } else if (state === 'line') {
      if (ch === '\n') {
        state = 'code';
        out += ch;
      } else {
        out += ' ';
      }
      i += 1;
    } else if (state === 'block') {
      if (ch === '*' && next === '/') {
        state = 'code';
        out += '  ';
        i += 2;
      } else {
        out += ch === '\n' ? '\n' : ' ';
        i += 1;
      }
    } else if (state === 'string') {
      out += ch;
      if (ch === '\\' && i + 1 < n) {
        const escaped = source[i + 1];
        out += escaped === '\n' ? '\n' : escaped;
        i += 2;
        continue;
      }
      if (ch === quote) {
        state = 'code';
      }
      i += 1;
    }
  }

  return out;
}

/**
 * 1-based line number for an offset in `source`.
 * @param {string} source
 * @param {number} index
 * @returns {number}
 */
export function lineAt(source, index) {
  let line = 1;
  const limit = Math.min(index, source.length);
  for (let i = 0; i < limit; i += 1) {
    if (source[i] === '\n') line += 1;
  }
  return line;
}

/**
 * Extract module specifiers (static import/export-from, dynamic import, require).
 * Expects comments to be stripped already (see `stripComments`).
 * @param {string} code
 * @returns {{ specifier: string, index: number }[]}
 */
export function extractSpecifiers(code) {
  const patterns = [
    // Side-effect import: import 'x'
    /\bimport\s*(['"])([^'"\n]+)\1/g,
    // Static import with clause: import x from 'x' / import type { X } from 'x'
    /\bimport\s+(?:type\s+)?[\w*{}$,\s]+?\bfrom\s*(['"])([^'"\n]+)\1/g,
    // Re-export: export * from 'x' / export { x } from 'x'
    /\bexport\s+(?:type\s+)?(?:\*(?:\s+as\s+[\w$]+)?|\{[^}]*\})\s*from\s*(['"])([^'"\n]+)\1/g,
    // Dynamic import with a string literal specifier
    /\bimport\s*\(\s*(['"`])([^'"`\n]+)\1\s*\)/g,
    // CommonJS require / require.resolve with a string literal specifier
    /\brequire(?:\.resolve)?\s*\(\s*(['"`])([^'"`\n]+)\1\s*\)/g,
  ];

  const results = [];
  const seen = new Set();

  for (const pattern of patterns) {
    for (const match of code.matchAll(pattern)) {
      const specifier = match[2];
      if (typeof specifier !== 'string' || specifier.length === 0) continue;
      const offsetInMatch = match[0].lastIndexOf(specifier);
      const index = (match.index ?? 0) + Math.max(0, offsetInMatch);
      const key = `${index}:${specifier}`;
      if (seen.has(key)) continue;
      seen.add(key);
      results.push({ specifier, index });
    }
  }

  results.sort((a, b) => a.index - b.index);
  return results;
}

function isRelativeSpecifier(specifier) {
  return specifier.startsWith('./') || specifier.startsWith('../') || specifier === '.' || specifier === '..';
}

function isNodeBuiltin(specifier) {
  return isBuiltin(specifier);
}

function packageNameOf(specifier) {
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : specifier;
  }
  return specifier.split('/')[0];
}

function toPosix(relativePath) {
  return relativePath.split(path.sep).join('/');
}

/**
 * Verify zero runtime dependencies and a whitelisted import surface.
 * @param {string} [root]
 * @returns {Promise<{ ok: boolean, errors: string[], files: number }>}
 */
export async function checkZeroDeps(root = projectRoot) {
  const resolvedRoot = path.resolve(root);
  const errors = [];

  let pkg;
  try {
    pkg = JSON.parse(await readFile(path.join(resolvedRoot, 'package.json'), 'utf8'));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { ok: false, errors: [`package.json: unable to read or parse: ${message}`], files: 0 };
  }

  if (pkg === null || typeof pkg !== 'object' || Array.isArray(pkg)) {
    return { ok: false, errors: ['package.json: root value must be an object'], files: 0 };
  }

  if (Object.hasOwn(pkg, 'dependencies')) {
    const deps = pkg.dependencies;
    const isEmptyObject =
      deps !== null && typeof deps === 'object' && !Array.isArray(deps) && Object.keys(deps).length === 0;
    if (!isEmptyObject) {
      const keys =
        deps !== null && typeof deps === 'object' && !Array.isArray(deps) ? Object.keys(deps) : [];
      const detail = keys.length > 0 ? ` (${keys.join(', ')})` : '';
      errors.push(`package.json: "dependencies" must be absent or an empty object${detail}`);
    }
  }

  if (Object.hasOwn(pkg, 'optionalDependencies')) {
    const value = pkg.optionalDependencies;
    const isEmptyObject =
      value !== null && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0;
    if (!isEmptyObject) {
      const keys = value !== null && typeof value === 'object' && !Array.isArray(value) ? Object.keys(value) : [];
      errors.push(`package.json: "optionalDependencies" must be absent or an empty object${keys.length > 0 ? ` (${keys.join(', ')})` : ''}`);
    }
  }
  for (const field of ['bundledDependencies', 'bundleDependencies']) {
    if (!Object.hasOwn(pkg, field)) continue;
    const value = pkg[field];
    const isEmpty = value === false
      || (Array.isArray(value) && value.length === 0)
      || (value !== null && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0);
    if (!isEmpty) errors.push(`package.json: "${field}" must be absent or empty`);
  }

  const peerDependencies =
    pkg.peerDependencies !== null &&
    typeof pkg.peerDependencies === 'object' &&
    !Array.isArray(pkg.peerDependencies)
      ? pkg.peerDependencies
      : {};
  for (const [name, range] of Object.entries(peerDependencies)) {
    if (!name.startsWith('@deepseek-ai/') && name !== 'react' && name !== 'react-dom') {
      errors.push(`package.json: peerDependencies must contain only @deepseek-ai/*, react and react-dom (found "${name}")`);
    }
    if (typeof range !== 'string' || range.trim().length === 0) {
      errors.push(`package.json: peerDependencies["${name}"] must be a non-empty range string`);
    }
  }

  const allowedDevDependencies = new Set([
    'typescript',
    'esbuild',
    '@types/node',
    '@types/react',
    '@types/react-dom',
  ]);
  if (pkg.devDependencies !== undefined) {
    if (pkg.devDependencies === null || typeof pkg.devDependencies !== 'object' || Array.isArray(pkg.devDependencies)) {
      errors.push('package.json: "devDependencies" must be an object when present');
    } else {
      for (const name of Object.keys(pkg.devDependencies)) {
        if (!allowedDevDependencies.has(name)) {
          errors.push(`package.json: devDependency "${name}" is not in the agreed build-only set (${[...allowedDevDependencies].join(', ')})`);
        }
      }
    }
  }

  const files = await listSourceFiles(resolvedRoot);

  for (const file of files) {
    const source = await readFile(file, 'utf8');
    const code = stripComments(source);
    const relative = toPosix(path.relative(resolvedRoot, file));

    for (const { specifier, index } of extractSpecifiers(code)) {
      if (isRelativeSpecifier(specifier)) continue;
      if (isNodeBuiltin(specifier)) continue;

      const location = `${relative}:${lineAt(code, index)}`;

      if (REACT_SPECIFIERS.has(specifier)) continue;

      const pkgName = packageNameOf(specifier);

      if (pkgName.startsWith('@deepseek-ai/')) {
        if (!Object.hasOwn(peerDependencies, pkgName)) {
          errors.push(
            `${location}: "${specifier}" imports "${pkgName}", which must be declared in peerDependencies`,
          );
        }
        continue;
      }

      errors.push(
        `${location}: forbidden import specifier "${specifier}" (allowed: relative paths, Node builtins, @deepseek-ai/* peer deps, react, react-dom)`,
      );
    }
  }

  return { ok: errors.length === 0, errors, files: files.length };
}

function isMain() {
  if (!process.argv[1]) return false;
  const entry = path.resolve(process.argv[1]);
  const self = fileURLToPath(import.meta.url);
  return process.platform === 'win32'
    ? entry.toLowerCase() === self.toLowerCase()
    : entry === self;
}

if (isMain()) {
  try {
    const result = await checkZeroDeps();
    if (!result.ok) {
      for (const error of result.errors) console.error(`check-zero-deps: ${error}`);
      process.exitCode = 1;
    } else {
      console.log(`check-zero-deps: OK (${result.files} files scanned)`);
    }
  } catch (error) {
    console.error(`check-zero-deps: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
