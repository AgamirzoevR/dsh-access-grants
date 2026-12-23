import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { en, ru } from '../src/client/locales.ts';

const projectRoot = path.resolve(import.meta.dirname, '..');

function placeholders(value) {
  return [...value.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map(match => match[1]).sort();
}

test('EN and RU client dictionaries have identical non-empty keys and placeholders', () => {
  const enKeys = Object.keys(en).sort();
  const ruKeys = Object.keys(ru).sort();
  assert.deepEqual(ruKeys, enKeys);
  for (const key of enKeys) {
    assert.equal(typeof en[key], 'string', `EN ${key}`);
    assert.equal(typeof ru[key], 'string', `RU ${key}`);
    assert.ok(en[key].trim().length > 0, `EN ${key} must not be empty`);
    assert.ok(ru[key].trim().length > 0, `RU ${key} must not be empty`);
    assert.deepEqual(
      placeholders(ru[key]),
      placeholders(en[key]),
      `placeholder mismatch for ${key}`,
    );
  }
});

async function codesFrom(relativeFile, typeName) {
  const source = await readFile(path.join(projectRoot, 'src', relativeFile), 'utf8');
  const block = new RegExp(`export type ${typeName}\\s*=([\\s\\S]*?)(?:\\r?\\n\\r?\\n|$)`).exec(source);
  assert.notEqual(block, null, `type ${typeName} not found in ${relativeFile}`);
  return [...block[1].matchAll(/'([^']+)'/g)].map(match => match[1]);
}

test('policy, settings and host error codes are localized in EN and RU', async () => {
  const policyCodes = await codesFrom('core/types.ts', 'PolicyValidationCode');
  const settingsCodes = await codesFrom('core/types.ts', 'SettingsValidationCode');
  const hostPolicyCodes = await codesFrom('host/policy-manager.ts', 'PolicyHostErrorCode');
  const runtimeSource = await readFile(path.join(projectRoot, 'src', 'host', 'runtime.ts'), 'utf8');
  const runtimeCodes = [...runtimeSource.matchAll(/runtimeFailure\(\s*'([^']+)'/g)].map(match => match[1]);
  assert.ok(policyCodes.length > 20);
  assert.ok(settingsCodes.length > 5);
  assert.ok(hostPolicyCodes.length >= 10);
  assert.ok(runtimeCodes.length >= 8);
  for (const code of [...policyCodes, ...settingsCodes, ...hostPolicyCodes, ...runtimeCodes]) {
    const key = `error.${code.toLowerCase()}`;
    assert.equal(typeof en[key], 'string', `missing EN localization for ${code}`);
    assert.equal(typeof ru[key], 'string', `missing RU localization for ${code}`);
  }
});
