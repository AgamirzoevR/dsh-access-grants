#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CODE_RULES, maskStringsAndComments } from './check-banned-apis.mjs';

const projectRoot = path.resolve(import.meta.dirname, '..');

const BASELINE_SPECIFIERS = new Set([
  'react',
  'react/jsx-runtime',
  'react-dom',
  'react-dom/client',
]);

const BASELINE_EXTERNALS = new Set([
  ...BASELINE_SPECIFIERS,
  '@deepseek-ai/cordis',
  'zod',
  '@deepseek-ai/dsh-client-store',
  '@deepseek-ai/dsh-client-ui-slots',
  '@deepseek-ai/dsh-client-ui-primitives',
  '@deepseek-ai/dsh-client-ui-dockkit',
  '@tanstack/react-virtual',
]);

const FORBIDDEN_BUNDLE_PATTERNS = [
  ...CODE_RULES.filter(rule => rule.rule !== 'require'),
  { rule: 'node-process', regex: /\bprocess\s*\.\s*(?:binding|dlopen|env)\b/g, message: 'Node process APIs are forbidden in the browser bundle' },
];

function extractRequireSpecifiers(source) {
  const results = [];
  const pattern = /\brequire\s*\(\s*(['"])([^'"\n]+)\1\s*\)/g;
  const seen = new Set();
  for (const match of source.matchAll(pattern)) {
    const specifier = match[2];
    if (seen.has(specifier)) continue;
    seen.add(specifier);
    results.push(specifier);
  }
  return results.sort();
}

/**
 * Verify the built lazy-CJS client bundle and manifest: loader shape, only
 * DSH baseline module requests, no bundled third-party runtime, and no banned
 * network/dynamic-code APIs.
 * @param {string} [root]
 * @returns {Promise<{ ok: boolean, errors: string[], requires: string[], bytes: number }>}
 */
export async function checkClientBundle(root = projectRoot) {
  const resolvedRoot = path.resolve(root);
  const errors = [];

  let pkg;
  try {
    pkg = JSON.parse(await readFile(path.join(resolvedRoot, 'package.json'), 'utf8'));
  } catch (error) {
    return {
      ok: false,
      errors: [`package.json: unable to read or parse: ${error instanceof Error ? error.message : String(error)}`],
      requires: [],
      bytes: 0,
    };
  }
  if (pkg === null || typeof pkg !== 'object' || Array.isArray(pkg)) {
    return { ok: false, errors: ['package.json: root value must be an object'], requires: [], bytes: 0 };
  }
  const clientExport = pkg.exports && typeof pkg.exports === 'object' ? pkg.exports['./client'] : undefined;
  const clientTarget = typeof clientExport === 'string'
    ? clientExport
    : clientExport && typeof clientExport === 'object'
      ? clientExport.default ?? clientExport.import
      : undefined;
  if (typeof clientTarget !== 'string' || !clientTarget.replace(/^\.\//, '').includes('lib/client.js')) {
    errors.push('package.json: exports["./client"] must point to lib/client.js');
  }
  const dshClient = pkg.dsh && typeof pkg.dsh === 'object' ? pkg.dsh.client : undefined;
  if (dshClient === null || typeof dshClient !== 'object' || Array.isArray(dshClient)) {
    errors.push('package.json: dsh.client manifest is missing');
  } else {
    if (dshClient.platform !== 'web') errors.push('package.json: dsh.client.platform must be "web"');
    if (dshClient.immediately === true) errors.push('package.json: dsh.client.immediately must not be set for a feature plugin');
    if (dshClient.external !== undefined) {
      if (!Array.isArray(dshClient.external)) {
        errors.push('package.json: dsh.client.external must be an array when present');
      } else {
        for (const entry of dshClient.external) {
          if (typeof entry !== 'string') {
            errors.push('package.json: dsh.client.external entries must be strings');
          } else if (BASELINE_EXTERNALS.has(entry)) {
            errors.push(`package.json: dsh.client.external must not list baseline module "${entry}"`);
          } else if (!entry.startsWith('@deepseek-ai/')) {
            errors.push(`package.json: dsh.client.external must not request third-party module "${entry}"`);
          }
        }
      }
    }
  }

  let bundle;
  try {
    bundle = await readFile(path.join(resolvedRoot, 'lib', 'client.js'), 'utf8');
  } catch (error) {
    errors.push(`lib/client.js: unable to read built client bundle (run npm run build): ${error instanceof Error ? error.message : String(error)}`);
    return { ok: false, errors, requires: [], bytes: 0 };
  }

  const requires = extractRequireSpecifiers(bundle);
  for (const specifier of requires) {
    if (!BASELINE_SPECIFIERS.has(specifier)) {
      errors.push(`lib/client.js: third-party or non-baseline require "${specifier}" (allowed DSH baseline only: ${[...BASELINE_SPECIFIERS].join(', ')})`);
    }
  }

  if (!bundle.includes('window.__ModuleLoader__.load({')) {
    errors.push('lib/client.js: missing DSH lazy-CJS loader wrapper window.__ModuleLoader__.load');
  }
  if (!/id\s*:\s*["']dsh-access-grants["']/.test(bundle)) {
    errors.push('lib/client.js: loader id must be "dsh-access-grants"');
  }
  if (!/factory\s*:\s*(?:\(\s*require\s*\)\s*=>|require\s*=>|function\s*\(\s*require\s*\))/.test(bundle)) {
    errors.push('lib/client.js: loader factory must receive require');
  }
  if (!bundle.includes('return module.exports;')) {
    errors.push('lib/client.js: loader factory must return module.exports');
  }
  const wrapperPrefix = bundle.slice(0, bundle.indexOf('var module') >= 0 ? bundle.indexOf('var module') : 2048);
  if (/\b(meta|deps|provides)\s*:/.test(wrapperPrefix)) {
    errors.push('lib/client.js: loader options must stay on the shared id/factory shape without 0.3-only meta/deps/provides');
  }
  if (/^\s*(?:import|export)\s/m.test(bundle)) {
    errors.push('lib/client.js: bundle must be a lazy-CJS factory, not an ES module');
  }

  const masked = maskStringsAndComments(bundle);
  for (const { rule, regex, message } of FORBIDDEN_BUNDLE_PATTERNS) {
    regex.lastIndex = 0;
    if (regex.test(masked)) {
      errors.push(`lib/client.js: forbidden browser API [${rule}] ${message}`);
    }
  }

  return { ok: errors.length === 0, errors, requires, bytes: Buffer.byteLength(bundle, 'utf8') };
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
    const result = await checkClientBundle();
    if (!result.ok) {
      for (const error of result.errors) console.error(`check-client-bundle: ${error}`);
      process.exitCode = 1;
    } else {
      console.log(`check-client-bundle: OK (${String(result.bytes)} bytes, requires: ${result.requires.join(', ') || 'none'})`);
    }
  } catch (error) {
    console.error(`check-client-bundle: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
