import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const projectRoot = path.resolve(import.meta.dirname, '..');

test('SettingsIcon draws a self-contained shield-with-lock glyph for the settings nav', async () => {
  const icon = await readFile(path.join(projectRoot, 'src', 'client', 'ui', 'SettingsIcon.tsx'), 'utf8');
  assert.match(icon, /export function SettingsIcon\(/);
  assert.match(icon, /<svg/);
  assert.match(icon, /viewBox="0 0 16 16"/);
  assert.match(icon, /aria-hidden="true"/);
  assert.match(icon, /focusable="false"/);
  assert.match(icon, /currentColor/);
  assert.match(icon, /\bsize\b/);
  assert.match(icon, /\bactive\b/);
  assert.match(icon, /data-access-grants="settings-icon"/);
  assert.match(icon, /strokeLinejoin="round"/);
  assert.match(icon, /<rect[\s\S]*rx=/);
  assert.doesNotMatch(icon, /from ['"]@deepseek-ai/);
  assert.doesNotMatch(icon, /primitives/);
  assert.doesNotMatch(icon, /setInterval\(|setTimeout\(/);
});

test('client entry registers settings.section.icon for the access-grants section id', async () => {
  const entry = await readFile(path.join(projectRoot, 'src', 'client', 'index.ts'), 'utf8');
  assert.match(entry, /import \{ SettingsIcon \} from '\.\/ui\/SettingsIcon\.tsx'/);
  assert.match(
    entry,
    /registerSlot\(ctx\.slots, \{\s*name: 'settings\.section\.icon',\s*id: 'access-grants',/,
  );
  assert.match(entry, /\}, SettingsIcon\)/);
  assert.match(entry, /name: 'settings\.section',\s*id: 'access-grants'/);
});
