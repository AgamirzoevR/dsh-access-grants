#!/usr/bin/env node
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractSpecifiers, lineAt, stripComments } from './check-zero-deps.mjs';
import { maskStringsAndComments } from './check-banned-apis.mjs';

const projectRoot = path.resolve(import.meta.dirname, '..');

const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs']);

const GLOBAL_RULES = [
  { rule: 'globals:process', regex: /\bprocess\b/g, message: 'process is forbidden in core' },
  { rule: 'globals:Buffer', regex: /\bBuffer\b/g, message: 'Buffer is forbidden in core' },
  { rule: 'globals:Date', regex: /\bDate\b/g, message: 'Date is forbidden in core; pass now explicitly' },
  { rule: 'globals:Math.random', regex: /\bMath\s*\.\s*random\b/g, message: 'Math.random is forbidden in core; core must be pure' },
  { rule: 'globals:timer', regex: /\b(?:setTimeout|setInterval|setImmediate|queueMicrotask)\s*\(/g, message: 'timers/microtasks are forbidden in core' },
  { rule: 'globals:fs', regex: /\b(?:__dirname|__filename)\b/g, message: 'filesystem globals are forbidden in core' },
  { rule: 'banned:fetch', regex: /\bfetch\s*\(/g, message: 'fetch() is forbidden in core' },
  { rule: 'banned:require', regex: /\brequire\s*\(/g, message: 'require() is forbidden in core' },
  { rule: 'banned:dynamic-import', regex: /(?<![\w$.])import\s*\(/g, message: 'dynamic import() is forbidden in core' },
];

function isRelativeSpecifier(specifier) {
  return specifier.startsWith('./') || specifier.startsWith('../') || specifier === '.' || specifier === '..';
}

function toPosix(relativePath) {
  return relativePath.split(path.sep).join('/');
}

async function listCoreFiles(root) {
  const coreDir = path.join(root, 'src', 'core');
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
  await walk(coreDir);
  return files;
}

/**
 * Verify that `src/core` imports only relative files inside `src/core` and
 * contains no Node/DSH/external imports, clocks, randomness or banned APIs.
 * @param {string} [root]
 * @returns {Promise<{ ok: boolean, errors: string[], files: number }>}
 */
export async function checkCoreAutonomy(root = projectRoot) {
  const resolvedRoot = path.resolve(root);
  const coreDir = path.resolve(resolvedRoot, 'src', 'core');
  const files = await listCoreFiles(resolvedRoot);
  const errors = [];

  function report(relative, line, rule, message) {
    errors.push(`${relative}:${line}: [${rule}] ${message}`);
  }

  for (const file of files) {
    const source = await readFile(file, 'utf8');
    const relative = toPosix(path.relative(resolvedRoot, file));
    const stripped = stripComments(source);
    const masked = maskStringsAndComments(source);

    for (const { specifier, index } of extractSpecifiers(stripped)) {
      const line = lineAt(stripped, index);
      if (!isRelativeSpecifier(specifier)) {
        report(
          relative,
          line,
          'import:node-or-package',
          `non-relative import "${specifier}" is forbidden in core (Node/DSH/external imports are not allowed)`,
        );
        continue;
      }
      const target = path.resolve(path.dirname(file), specifier);
      const fromCore = path.relative(coreDir, target);
      if (fromCore === '..' || fromCore.startsWith(`..${path.sep}`) || path.isAbsolute(fromCore)) {
        report(relative, line, 'import:outside-core', `import "${specifier}" resolves outside src/core`);
      }
    }

    for (const { rule, regex, message } of GLOBAL_RULES) {
      regex.lastIndex = 0;
      for (const match of masked.matchAll(regex)) {
        const index = match.index ?? 0;
        report(relative, lineAt(masked, index), rule, message);
      }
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
    const result = await checkCoreAutonomy();
    if (!result.ok) {
      for (const error of result.errors) console.error(`check-core-autonomy: ${error}`);
      process.exitCode = 1;
    } else {
      console.log(`check-core-autonomy: OK (${result.files} files scanned)`);
    }
  } catch (error) {
    console.error(`check-core-autonomy: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
