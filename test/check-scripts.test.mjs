import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { checkZeroDeps } from '../scripts/check-zero-deps.mjs';
import { checkBannedApis } from '../scripts/check-banned-apis.mjs';
import { checkLocale } from '../scripts/check-locale.mjs';
import { checkClientBundle } from '../scripts/check-client-bundle.mjs';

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

test('zero-deps rejects hidden runtime dependency fields and unapproved peer/dev packages', async (t) => {
  const root = await makeFixture(t, {
    'package.json': JSON.stringify({
      ...BASE_PACKAGE,
      optionalDependencies: { 'left-pad': '^1.0.0' },
      bundledDependencies: ['evil'],
      peerDependencies: { ...BASE_PACKAGE.peerDependencies, lodash: '^4.0.0' },
      devDependencies: { typescript: '^6.0.0', 'random-build-tool': '^1.0.0' },
    }),
    'src/index.ts': 'export const ok = true;\n',
  });
  const result = await checkZeroDeps(root);
  assert.equal(result.ok, false);
  const text = result.errors.join('\n');
  assert.match(text, /optionalDependencies/);
  assert.match(text, /left-pad/);
  assert.match(text, /bundledDependencies/);
  assert.match(text, /peerDependencies.*lodash/);
  assert.match(text, /devDependency "random-build-tool"/);
});

test('banned-apis catches template interpolations, property Function calls and node:module', async (t) => {
  const root = await makeFixture(t, {
    'package.json': JSON.stringify(BASE_PACKAGE),
    'src/bad.ts': [
      "import { createRequire } from 'node:module';",
      'export function bad(): unknown {',
      '  const template = `value=${eval(\'1 + 1\')}`;',
      '  const fn = globalThis.Function(\'return 1\');',
      '  return [createRequire, template, fn];',
      '}',
      '',
    ].join('\n'),
  });
  const result = await checkBannedApis(root);
  assert.equal(result.ok, false);
  const text = result.errors.join('\n');
  assert.match(text, /banned-module.*node:module/);
  assert.match(text, /\[dynamic-code:eval\]/);
  assert.match(text, /\[dynamic-code:Function\]/);
});

test('check-locale validates EN/RU parity, placeholders, literal keys and metadata', async (t) => {
  const validFiles = {
    'src/client/locales.ts': [
      'export const en = {',
      "  'a.title': 'Hello {name}',",
      "  'b.ok': 'OK',",
      '};',
      'export const ru = {',
      "  'a.title': 'Привет {name}',",
      "  'b.ok': 'ОК',",
      '};',
      '',
    ].join('\n'),
    'src/client/ui.tsx': "export const label = (t) => t('a.title', { name: 'x' });\n",
    'locale/en.json': JSON.stringify({ meta: { title: 'Title', description: 'Description' } }),
    'locale/ru.json': JSON.stringify({ meta: { title: 'Заголовок', description: 'Описание' } }),
  };
  const validRoot = await makeFixture(t, validFiles);
  const valid = await checkLocale(validRoot);
  assert.equal(valid.ok, true, valid.errors.join('\n'));
  assert.equal(valid.keys, 2);

  const missingKey = await makeFixture(t, {
    ...validFiles,
    'src/client/locales.ts': [
      'export const en = { "a.title": "Hello {name}", "b.ok": "OK" };',
      'export const ru = { "a.title": "Привет {name}" };',
      '',
    ].join('\n'),
  });
  const missingResult = await checkLocale(missingKey);
  assert.equal(missingResult.ok, false);
  assert.match(missingResult.errors.join('\n'), /missing RU translation for key "b.ok"/);

  const placeholderMismatch = await makeFixture(t, {
    ...validFiles,
    'src/client/locales.ts': [
      'export const en = { "a.title": "Hello {name}" };',
      'export const ru = { "a.title": "Привет {other}" };',
      '',
    ].join('\n'),
  });
  assert.match((await checkLocale(placeholderMismatch)).errors.join('\n'), /placeholder mismatch/);

  const missingLiteral = await makeFixture(t, {
    ...validFiles,
    'src/client/ui.tsx': "export const label = (t) => t('missing.key');\n",
  });
  assert.match((await checkLocale(missingLiteral)).errors.join('\n'), /translation key "missing.key" is missing/);

  const badMetadata = await makeFixture(t, {
    ...validFiles,
    'locale/ru.json': JSON.stringify({ meta: { title: '', description: 'x' } }),
  });
  assert.match((await checkLocale(badMetadata)).errors.join('\n'), /meta.title/);

  const missingLocales = await makeFixture(t, { 'package.json': JSON.stringify(BASE_PACKAGE) });
  assert.equal((await checkLocale(missingLocales)).ok, false);
});

test('check-client-bundle validates loader shape, baseline-only requires and banned APIs', async (t) => {
  const validPackage = JSON.stringify({
    name: 'fixture',
    exports: { './client': './lib/client.js' },
    dsh: { client: { platform: 'web' } },
  });
  const validBundle = [
    '// Generated',
    'window.__ModuleLoader__.load({',
    '  id: "dsh-access-grants",',
    '  factory: require => {',
    '    var module = { exports: {} };',
    '    var exports = module.exports;',
    '    const React = require("react");',
    '    const jsx = require("react/jsx-runtime");',
    '    const dom = require("react-dom");',
    '    return module.exports;',
    '  },',
    '});',
    '',
  ].join('\n');
  const validRoot = await makeFixture(t, {
    'package.json': validPackage,
    'lib/client.js': validBundle,
  });
  const valid = await checkClientBundle(validRoot);
  assert.equal(valid.ok, true, valid.errors.join('\n'));
  assert.deepEqual(valid.requires, ['react', 'react-dom', 'react/jsx-runtime']);

  const thirdParty = await makeFixture(t, {
    'package.json': validPackage,
    'lib/client.js': validBundle.replace('require("react-dom")', 'require("lodash")'),
  });
  assert.match((await checkClientBundle(thirdParty)).errors.join('\n'), /third-party or non-baseline require "lodash"/);

  const baselineExternal = await makeFixture(t, {
    'package.json': JSON.stringify({
      ...JSON.parse(validPackage),
      dsh: { client: { platform: 'web', external: ['react'] } },
    }),
    'lib/client.js': validBundle,
  });
  assert.match((await checkClientBundle(baselineExternal)).errors.join('\n'), /must not list baseline module "react"/);

  const badLoader = await makeFixture(t, {
    'package.json': validPackage,
    'lib/client.js': 'export default function () {}\n',
  });
  const badLoaderResult = await checkClientBundle(badLoader);
  assert.equal(badLoaderResult.ok, false);
  assert.match(badLoaderResult.errors.join('\n'), /ModuleLoader/);
  assert.match(badLoaderResult.errors.join('\n'), /ES module/);

  const bannedApi = await makeFixture(t, {
    'package.json': validPackage,
    'lib/client.js': validBundle.replace('return module.exports;', 'fetch("/x");\n    return module.exports;'),
  });
  assert.match((await checkClientBundle(bannedApi)).errors.join('\n'), /forbidden browser API \[network:fetch\]/);

  const missingBundle = await makeFixture(t, { 'package.json': validPackage });
  assert.equal((await checkClientBundle(missingBundle)).ok, false);
});

test('real project passes zero-deps, banned-apis and locale gates; SBOM has no runtime components', async () => {
  const projectRoot = path.resolve(import.meta.dirname, '..');
  const zeroDeps = await checkZeroDeps(projectRoot);
  assert.equal(zeroDeps.ok, true, zeroDeps.errors.join('\n'));
  const banned = await checkBannedApis(projectRoot);
  assert.equal(banned.ok, true, banned.errors.join('\n'));
  const locale = await checkLocale(projectRoot);
  assert.equal(locale.ok, true, locale.errors.join('\n'));
  assert.ok(locale.keys >= 200);

  const pkg = JSON.parse(await readFile(path.join(projectRoot, 'package.json'), 'utf8'));
  assert.equal(Object.hasOwn(pkg, 'dependencies'), false);
  const sbom = JSON.parse(await readFile(path.join(projectRoot, 'docs', 'sbom.cdx.json'), 'utf8'));
  assert.equal(sbom.bomFormat, 'CycloneDX');
  assert.equal(sbom.metadata.component.name, 'dsh-access-grants');
  for (const component of sbom.components) {
    assert.ok(['optional', 'excluded'].includes(component.scope), component.name);
    assert.notEqual(component.scope, 'required');
  }
  const rootDependency = sbom.dependencies.find(entry => entry.ref === sbom.metadata.component['bom-ref']);
  assert.notEqual(rootDependency, undefined);
  assert.deepEqual(rootDependency.dependsOn, []);
});
