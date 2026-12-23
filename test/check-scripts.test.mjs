import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { checkZeroDeps } from '../scripts/check-zero-deps.mjs';
import { checkBannedApis } from '../scripts/check-banned-apis.mjs';

const BASE_PACKAGE = {
  name: 'fixture',
  version: '0.0.0',
  type: 'module',
  peerDependencies: {
    react: '>=18.2.0 <20.0.0',
    '@deepseek-ai/cordis': '>=4.2.1 <5.0.0',
  },
};

async function makeFixture(t, files) {
  const root = await mkdtemp(path.join(tmpdir(), 'dsh-access-grants-check-'));
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });
  for (const [relative, content] of Object.entries(files)) {
    const full = path.join(root, relative);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

test('zero-deps accepts a clean fixture with allowed imports', async (t) => {
  const root = await makeFixture(t, {
    'package.json': JSON.stringify({ ...BASE_PACKAGE, dependencies: {} }),
    'src/index.ts': [
      "import { readFile } from 'node:fs/promises';",
      "import path from 'node:path';",
      "import { useState } from 'react';",
      "import { jsx } from 'react/jsx-runtime';",
      "import { Context } from '@deepseek-ai/cordis';",
      "import { helper } from './helper.js';",
      "export { value } from './helper.js';",
      "export async function load(): Promise<string> {",
      '  const lazy = await import(\'./lazy.js\');',
      "  return helper + path.sep + String(useState) + String(jsx) + String(Context) + lazy.value + (await readFile('x', 'utf8'));",
      '}',
      '',
    ].join('\n'),
    'src/helper.ts': 'export const helper = 1;\nexport const value = 2;\n',
  });

  const result = await checkZeroDeps(root);
  assert.equal(result.ok, true, result.errors.join('\n'));
  assert.equal(result.files, 2);
});

test('zero-deps rejects non-empty dependencies and forbidden imports', async (t) => {
  const depsRoot = await makeFixture(t, {
    'package.json': JSON.stringify({
      ...BASE_PACKAGE,
      dependencies: { zod: '^3.0.0' },
    }),
    'src/index.ts': 'export const ok = true;\n',
  });
  const depsResult = await checkZeroDeps(depsRoot);
  assert.equal(depsResult.ok, false);
  assert.match(depsResult.errors.join('\n'), /dependencies/);
  assert.match(depsResult.errors.join('\n'), /zod/);

  const importRoot = await makeFixture(t, {
    'package.json': JSON.stringify(BASE_PACKAGE),
    'src/index.ts': [
      "import { z } from 'zod';",
      "import { thing } from '@deepseek-ai/not-declared';",
      "import { Context } from '@deepseek-ai/cordis';",
      "import { readFile } from 'node:fs/promises';",
      'export const value = [z, thing, Context, readFile];',
      '',
    ].join('\n'),
  });
  const importResult = await checkZeroDeps(importRoot);
  assert.equal(importResult.ok, false);
  const errorText = importResult.errors.join('\n');
  assert.match(errorText, /zod/);
  assert.match(errorText, /@deepseek-ai\/not-declared/);
  assert.doesNotMatch(errorText, /@deepseek-ai\/cordis/);
  assert.doesNotMatch(errorText, /node:fs/);
});

test('banned-apis detects network, process, dynamic code, dynamic import and require', async (t) => {
  const root = await makeFixture(t, {
    'package.json': JSON.stringify(BASE_PACKAGE),
    'src/network.ts': [
      'export async function bad(): Promise<void> {',
      "  await fetch('https://example.com');",
      '  const xhr = new XMLHttpRequest();',
      '  const ws = new WebSocket(\'ws://example.com\');',
      '  navigator.sendBeacon(\'/x\');',
      '  eval(\'1 + 1\');',
      '  const fn = new Function(\'return 1\');',
      '  const other = await import(\'./other.js\');',
      '  const fs = require(\'node:fs\');',
      '  return [xhr, ws, fn, other, fs];',
      '}',
      '',
    ].join('\n'),
    'src/process.ts': [
      "import { execSync } from 'node:child_process';",
      "import { readFile } from 'node:fs/promises';",
      'export const run = (): string => execSync(\'echo hi\').toString() + readFile;',
      '',
    ].join('\n'),
    'src/native.ts': "import addon from './addon.node';\nexport const native = addon;\n",
  });

  const result = await checkBannedApis(root);
  assert.equal(result.ok, false);
  const errorText = result.errors.join('\n');
  assert.match(errorText, /network\.ts:\d+: \[network:fetch\]/);
  assert.match(errorText, /child_process/);
  assert.match(errorText, /\[dynamic-code:eval\]/);
  assert.match(errorText, /\[dynamic-code:Function\]/);
  assert.match(errorText, /\[dynamic-import\]/);
  assert.match(errorText, /\[require\]/);
  assert.match(errorText, /\[native-module\]/);
});

test('banned-apis ignores comments and string literals and accepts clean code', async (t) => {
  const root = await makeFixture(t, {
    'package.json': JSON.stringify(BASE_PACKAGE),
    'src/index.ts': [
      "// fetch('https://example.com') eval('x') require('node:fs') import('node:http')",
      "/* import { execSync } from 'node:child_process'; new Function('x'); */",
      "import { readFile } from 'node:fs/promises';",
      "export const label = 'fetch( eval( require( new Function XMLHttpRequest import(';",
      'export async function load(file: string): Promise<string> {',
      "  return await readFile(file, 'utf8');",
      '}',
      '',
    ].join('\n'),
  });

  const result = await checkBannedApis(root);
  assert.equal(result.ok, true, result.errors.join('\n'));

  const zeroDeps = await checkZeroDeps(root);
  assert.equal(zeroDeps.ok, true, zeroDeps.errors.join('\n'));
});

test('missing src directory is treated as zero files', async (t) => {
  const root = await makeFixture(t, {
    'package.json': JSON.stringify(BASE_PACKAGE),
  });

  const zeroDeps = await checkZeroDeps(root);
  assert.equal(zeroDeps.ok, true);
  assert.equal(zeroDeps.files, 0);

  const banned = await checkBannedApis(root);
  assert.equal(banned.ok, true);
  assert.equal(banned.files, 0);
});
