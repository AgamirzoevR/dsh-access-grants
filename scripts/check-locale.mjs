#!/usr/bin/env node
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const projectRoot = path.resolve(import.meta.dirname, '..');
const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs']);
const PLACEHOLDER_PATTERN = /\{([A-Za-z0-9_]+)\}/g;

function toPosix(relativePath) {
  return relativePath.split(path.sep).join('/');
}

function placeholders(value) {
  return [...value.matchAll(PLACEHOLDER_PATTERN)].map(match => match[1]).sort();
}

async function listFiles(directory) {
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
  await walk(directory);
  return files;
}

async function readJson(file, errors, relative) {
  try {
    return JSON.parse(await readFile(file, 'utf8'));
  } catch (error) {
    errors.push(`${relative}: unable to read or parse JSON: ${error instanceof Error ? error.message : String(error)}`);
    return null;
  }
}

function validateDictionary(localeName, dictionary, errors) {
  if (dictionary === null || typeof dictionary !== 'object' || Array.isArray(dictionary)) {
    errors.push(`src/client/locales.ts: ${localeName} must be an object`);
    return {};
  }
  const normalized = {};
  for (const [key, value] of Object.entries(dictionary)) {
    if (typeof value !== 'string') {
      errors.push(`src/client/locales.ts: ${localeName}.${key} must be a string`);
      continue;
    }
    if (value.trim().length === 0) {
      errors.push(`src/client/locales.ts: ${localeName}.${key} must not be empty`);
    }
    normalized[key] = value;
  }
  return normalized;
}

/**
 * Verify EN/RU client dictionary completeness, placeholder parity, literal
 * translation-key usage in browser sources, and plugin display metadata.
 * @param {string} [root]
 * @returns {Promise<{ ok: boolean, errors: string[], keys: number, files: number }>}
 */
export async function checkLocale(root = projectRoot) {
  const resolvedRoot = path.resolve(root);
  const errors = [];
  const localesFile = path.join(resolvedRoot, 'src', 'client', 'locales.ts');
  let module;
  try {
    module = await import(pathToFileURL(localesFile).href);
  } catch (error) {
    errors.push(`src/client/locales.ts: unable to load dictionaries: ${error instanceof Error ? error.message : String(error)}`);
    return { ok: false, errors, keys: 0, files: 0 };
  }
  const en = validateDictionary('en', module.en, errors);
  const ru = validateDictionary('ru', module.ru, errors);
  const enKeys = Object.keys(en).sort();
  const ruKeys = Object.keys(ru).sort();
  const enKeySet = new Set(enKeys);
  const ruKeySet = new Set(ruKeys);

  for (const key of enKeys) {
    if (!ruKeySet.has(key)) {
      errors.push(`src/client/locales.ts: missing RU translation for key "${key}"`);
      continue;
    }
    const enPlaceholders = placeholders(en[key]);
    const ruPlaceholders = placeholders(ru[key]);
    if (enPlaceholders.length !== ruPlaceholders.length
      || enPlaceholders.some((value, index) => value !== ruPlaceholders[index])) {
      errors.push(`src/client/locales.ts: placeholder mismatch for "${key}" (EN: ${enPlaceholders.join(', ')}; RU: ${ruPlaceholders.join(', ')})`);
    }
  }
  for (const key of ruKeys) {
    if (!enKeySet.has(key)) errors.push(`src/client/locales.ts: missing EN translation for key "${key}"`);
  }

  const clientFiles = await listFiles(path.join(resolvedRoot, 'src', 'client'));
  const literalKeyPattern = /\bt\(\s*(['"])([A-Za-z0-9_.-]+)\1/g;
  for (const file of clientFiles) {
    const source = await readFile(file, 'utf8');
    const relative = toPosix(path.relative(resolvedRoot, file));
    for (const match of source.matchAll(literalKeyPattern)) {
      const key = match[2];
      if (!enKeySet.has(key) || !ruKeySet.has(key)) {
        errors.push(`${relative}: translation key "${key}" is missing from EN/RU dictionaries`);
      }
    }
  }

  for (const localeName of ['en', 'ru']) {
    const relative = `locale/${localeName}.json`;
    const parsed = await readJson(path.join(resolvedRoot, 'locale', `${localeName}.json`), errors, relative);
    if (parsed === null) continue;
    const meta = parsed.meta;
    if (meta === null || typeof meta !== 'object' || Array.isArray(meta)) {
      errors.push(`${relative}: meta must be an object`);
      continue;
    }
    for (const field of ['title', 'description']) {
      if (typeof meta[field] !== 'string' || meta[field].trim().length === 0) {
        errors.push(`${relative}: meta.${field} must be a non-empty string`);
      }
    }
  }

  return { ok: errors.length === 0, errors, keys: enKeys.length, files: clientFiles.length };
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
    const result = await checkLocale();
    if (!result.ok) {
      for (const error of result.errors) console.error(`check-locale: ${error}`);
      process.exitCode = 1;
    } else {
      console.log(`check-locale: OK (${result.keys} keys, ${result.files} files scanned)`);
    }
  } catch (error) {
    console.error(`check-locale: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
