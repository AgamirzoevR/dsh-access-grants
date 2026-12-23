#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractSpecifiers, lineAt, listSourceFiles, stripComments } from './check-zero-deps.mjs';

const projectRoot = path.resolve(import.meta.dirname, '..');

const BANNED_MODULE_BASES = new Set([
  'http',
  'https',
  'http2',
  'net',
  'tls',
  'dgram',
  'dns',
  'worker_threads',
  'child_process',
  'cluster',
  'inspector',
  'module',
  'repl',
  'trace_events',
  'vm',
  'wasi',
]);

export const CODE_RULES = [
  {
    rule: 'network:fetch',
    regex: /\bfetch\s*\(/g,
    message: 'fetch() is forbidden in extension source',
  },
  {
    rule: 'network:XMLHttpRequest',
    regex: /\bXMLHttpRequest\b/g,
    message: 'XMLHttpRequest is forbidden in extension source',
  },
  {
    rule: 'network:WebSocket',
    regex: /\bWebSocket\b/g,
    message: 'WebSocket is forbidden in extension source',
  },
  {
    rule: 'network:EventSource',
    regex: /\bEventSource\b/g,
    message: 'EventSource is forbidden in extension source',
  },
  {
    rule: 'network:sendBeacon',
    regex: /\bnavigator\s*\.\s*sendBeacon\b/g,
    message: 'navigator.sendBeacon is forbidden in extension source',
  },
  {
    rule: 'network:WebTransport',
    regex: /\bWebTransport\b/g,
    message: 'WebTransport is forbidden in extension source',
  },
  {
    rule: 'network:RTCPeerConnection',
    regex: /\bRTCPeerConnection\b/g,
    message: 'RTCPeerConnection is forbidden in extension source',
  },
  {
    rule: 'process:execSync',
    regex: /\b(?:execSync|spawnSync|execFileSync)\s*\(/g,
    message: 'synchronous child process execution is forbidden in extension source',
  },
  {
    rule: 'dynamic-code:eval',
    regex: /\beval\s*\(/g,
    message: 'eval() is forbidden in extension source',
  },
  {
    rule: 'dynamic-code:Function',
    regex: /(?<![\w$])Function\s*\(/g,
    message: 'Function constructor is forbidden in extension source',
  },
  {
    rule: 'process:binding',
    regex: /\bprocess\s*\.\s*(?:binding|dlopen)\b/g,
    message: 'process.binding/process.dlopen is forbidden in extension source',
  },
  {
    rule: 'dynamic-import',
    regex: /(?<![\w$.])import\s*\(/g,
    message: 'dynamic import() is forbidden in extension source; use static ESM imports',
  },
  {
    rule: 'require',
    regex: /\brequire\s*\(/g,
    message: 'require() is forbidden in extension source; use ESM imports',
  },
];

/**
 * Replace string/template literal text and comments with spaces while keeping
 * template interpolation expressions visible to the banned-API scan. Newlines
 * and offsets are preserved so line numbers stay accurate.
 * @param {string} source
 * @returns {string}
 */
export function maskStringsAndComments(source) {
  const out = [];
  let i = 0;
  const n = source.length;
  const maskChar = (ch) => {
    out.push(ch === '\n' ? '\n' : ' ');
  };

  function scanQuoted(quote) {
    maskChar(source[i]);
    i += 1;
    while (i < n) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < n) {
        maskChar(ch);
        maskChar(source[i + 1]);
        i += 2;
        continue;
      }
      maskChar(ch);
      i += 1;
      if (ch === quote) return;
    }
  }

  function scanTemplate() {
    maskChar(source[i]);
    i += 1;
    while (i < n) {
      const ch = source[i];
      if (ch === '\\' && i + 1 < n) {
        maskChar(ch);
        maskChar(source[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '`') {
        maskChar(ch);
        i += 1;
        return;
      }
      if (ch === '$' && source[i + 1] === '{') {
        out.push(' ', ' ');
        i += 2;
        scanCode(true);
        continue;
      }
      maskChar(ch);
      i += 1;
    }
  }

  function scanCode(stopAtBrace) {
    let depth = 0;
    while (i < n) {
      const ch = source[i];
      const next = source[i + 1];
      if (stopAtBrace && ch === '}' && depth === 0) {
        out.push('}');
        i += 1;
        return;
      }
      if (ch === '/' && next === '/') {
        out.push('  ');
        i += 2;
        while (i < n && source[i] !== '\n') {
          maskChar(source[i]);
          i += 1;
        }
        continue;
      }
      if (ch === '/' && next === '*') {
        out.push('  ');
        i += 2;
        while (i < n) {
          if (source[i] === '*' && source[i + 1] === '/') {
            out.push('  ');
            i += 2;
            break;
          }
          maskChar(source[i]);
          i += 1;
        }
        continue;
      }
      if (ch === "'" || ch === '"') {
        scanQuoted(ch);
        continue;
      }
      if (ch === '`') {
        scanTemplate();
        continue;
      }
      if (stopAtBrace) {
        if (ch === '{') depth += 1;
        else if (ch === '}' && depth > 0) depth -= 1;
      }
      out.push(ch);
      i += 1;
    }
  }

  scanCode(false);
  return out.join('');
}

function bannedModule(specifier) {
  if (specifier === 'ws' || specifier.startsWith('ws/')) return specifier;
  const withoutPrefix = specifier.startsWith('node:') ? specifier.slice(5) : specifier;
  const base = withoutPrefix.split('/')[0];
  if (BANNED_MODULE_BASES.has(base)) return specifier;
  return null;
}

function toPosix(relativePath) {
  return relativePath.split(path.sep).join('/');
}

/**
 * Scan extension sources for forbidden network, process, dynamic-code,
 * dynamic-import, require and native-module APIs.
 * @param {string} [root]
 * @returns {Promise<{ ok: boolean, errors: string[], files: number }>}
 */
export async function checkBannedApis(root = projectRoot) {
  const resolvedRoot = path.resolve(root);
  const files = await listSourceFiles(resolvedRoot);
  const errors = [];
  const seen = new Set();

  function report(relative, line, rule, message) {
    const key = `${relative}:${line}:${rule}`;
    if (seen.has(key)) return;
    seen.add(key);
    errors.push(`${relative}:${line}: [${rule}] ${message}`);
  }

  for (const file of files) {
    const source = await readFile(file, 'utf8');
    const relative = toPosix(path.relative(resolvedRoot, file));
    const stripped = stripComments(source);
    const masked = maskStringsAndComments(source);

    for (const { specifier, index } of extractSpecifiers(stripped)) {
      const line = lineAt(stripped, index);

      if (bannedModule(specifier)) {
        report(relative, line, 'banned-module', `importing "${specifier}" is forbidden`);
      }

      if (/\.node(?:\?.*)?$/.test(specifier)) {
        report(relative, line, 'native-module', `importing native module "${specifier}" is forbidden`);
      }
    }

    for (const { rule, regex, message } of CODE_RULES) {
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
    const result = await checkBannedApis();
    if (!result.ok) {
      for (const error of result.errors) console.error(`check-banned-apis: ${error}`);
      process.exitCode = 1;
    } else {
      console.log(`check-banned-apis: OK (${result.files} files scanned)`);
    }
  } catch (error) {
    console.error(`check-banned-apis: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
