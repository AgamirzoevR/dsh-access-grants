import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { checkCoreAutonomy } from '../scripts/check-core-autonomy.mjs';

async function makeFixture(t, files) {
  const root = await mkdtemp(path.join(tmpdir(), 'dsh-access-grants-core-'));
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

test('core autonomy check passes on the real src/core directory', async () => {
  const result = await checkCoreAutonomy();
  assert.equal(result.ok, true, result.errors.join('\n'));
  assert.ok(result.files >= 8, `expected core files to be scanned, got ${result.files}`);
});

test('core autonomy accepts pure relative imports and ignores comments/strings', async (t) => {
  const root = await makeFixture(t, {
    'src/core/index.ts': [
      "import { helper } from './helper.ts';",
      "export type { Shape } from './types.ts';",
      'const note = "process.exit(1); fetch(\\"x\\"); require(\\"fs\\")";',
      'const label = `process.fetch(${"require"}) ${1 + 1}`;',
      '// process.env.NODE_ENV Date.now() Math.random()',
      '/* import { readFile } from "node:fs/promises"; */',
      'export const value = helper + note.length + label.length;',
      '',
    ].join('\n'),
    'src/core/helper.ts': 'export const helper = 1;\n',
    'src/core/types.ts': 'export interface Shape { readonly ok: boolean }\n',
  });

  const result = await checkCoreAutonomy(root);
  assert.equal(result.ok, true, result.errors.join('\n'));
  assert.equal(result.files, 3);
});

test('core autonomy rejects Node, DSH, external and outside-core imports', async (t) => {
  const root = await makeFixture(t, {
    'src/core/a.ts': [
      "import { readFile } from 'node:fs/promises';",
      "import { Context } from '@deepseek-ai/cordis';",
      "import { z } from 'zod';",
      "import { outside } from '../host/outside.ts';",
      "export const a = [readFile, Context, z, outside];",
      '',
    ].join('\n'),
    'src/host/outside.ts': 'export const outside = 1;\n',
  });

  const result = await checkCoreAutonomy(root);
  assert.equal(result.ok, false);
  const errors = result.errors.join('\n');
  assert.match(errors, /\[import:node-or-package\].*node:fs\/promises/);
  assert.match(errors, /\[import:node-or-package\].*@deepseek-ai\/cordis/);
  assert.match(errors, /\[import:node-or-package\].*zod/);
  assert.match(errors, /\[import:outside-core\].*\.\.\/host\/outside\.ts/);
});

test('core autonomy rejects non-deterministic globals and dynamic code/imports', async (t) => {
  const root = await makeFixture(t, {
    'src/core/bad.ts': [
      'export function bad(): unknown {',
      '  const env = process.env;',
      '  const now = Date.now();',
      '  const random = Math.random();',
      '  const buffer = Buffer.from("x");',
      '  const perf = performance.now();',
      '  const meta = import.meta.url;',
      '  const tmpl = `value=${process.env.X}`;',
      '  setTimeout(() => undefined, 1);',
      '  fetch("https://example.com");',
      '  require("node:fs");',
      '  const lazy = import("./lazy.ts");',
      '  return [env, now, random, buffer, perf, meta, tmpl, lazy];',
      '}',
      '',
    ].join('\n'),
  });

  const result = await checkCoreAutonomy(root);
  assert.equal(result.ok, false);
  const errors = result.errors.join('\n');
  assert.match(errors, /\[globals:process\]/);
  assert.match(errors, /\[globals:Date\]/);
  assert.match(errors, /\[globals:performance\]/);
  assert.match(errors, /\[globals:import-meta\]/);
  assert.match(errors, /\[globals:Math.random\]/);
  assert.match(errors, /\[globals:Buffer\]/);
  assert.match(errors, /\[globals:timer\]/);
  assert.match(errors, /\[banned:fetch\]/);
  assert.match(errors, /\[banned:require\]/);
  assert.match(errors, /\[banned:dynamic-import\]/);
  assert.ok(errors.includes('src/core/bad.ts:8: [globals:process] process is forbidden in core'));
});

test('core autonomy treats a missing src/core directory as zero files', async (t) => {
  const root = await makeFixture(t, { 'README.md': '# empty\n' });
  const result = await checkCoreAutonomy(root);
  assert.equal(result.ok, true);
  assert.equal(result.files, 0);
  assert.deepEqual(result.errors, []);
});
