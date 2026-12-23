import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { resolveHostConfig } from '../src/host/config.ts';

const root = path.resolve('C:/dsh-access-grants');

function baseInput(overrides = {}) {
  return {
    tenantId: 'acme',
    policyPath: path.join(root, 'policy', 'policy.json'),
    ...overrides,
  };
}

test('resolveHostConfig validates required fields and fills safe defaults', () => {
  const config = resolveHostConfig(baseInput(), {
    cwd: root,
    dshHome: path.join(root, '.dsh-home'),
  });
  assert.equal(config.tenantId, 'acme');
  assert.equal(config.policyPath, path.join(root, 'policy', 'policy.json'));
  assert.equal(config.dataDir, path.join(root, '.dsh-home', 'permission-grants', 'acme'));
  assert.equal(config.locale, 'en');
  assert.equal(config.autoReloadPolicy, true);
  assert.equal(config.policyReloadIntervalMs, 2000);
  assert.equal(config.allowPolicyEdit, true);
  assert.deepEqual(config.workspaceRoots, []);
  assert.equal(config.askGraceMs, 500);
  assert.equal(config.expirySweepIntervalMs, 60000);
});

test('resolveHostConfig rejects missing or invalid tenantId', () => {
  assert.throws(() => resolveHostConfig({ policyPath: baseInput().policyPath }), /tenantId/);
  assert.throws(() => resolveHostConfig(baseInput({ tenantId: '' })), /tenantId/);
  assert.throws(() => resolveHostConfig(baseInput({ tenantId: '../bad' })), /tenantId/);
});

test('resolveHostConfig requires absolute policy and data paths', () => {
  assert.throws(() => resolveHostConfig(baseInput({ policyPath: 'relative/policy.json' })), /policyPath/);
  assert.throws(() => resolveHostConfig(baseInput({ dataDir: 'relative/data' })), /dataDir/);
  assert.throws(() => resolveHostConfig(baseInput({ workspaceRoots: ['relative'] })), /workspaceRoots/);
});

test('resolveHostConfig validates limits, flags and unknown fields', () => {
  assert.throws(() => resolveHostConfig(baseInput({ locale: 'de' })), /locale/);
  assert.throws(() => resolveHostConfig(baseInput({ autoReloadPolicy: 'yes' })), /autoReloadPolicy/);
  assert.throws(() => resolveHostConfig(baseInput({ policyReloadIntervalMs: 10 })), /policyReloadIntervalMs/);
  assert.throws(() => resolveHostConfig(baseInput({ expirySweepIntervalMs: 10 })), /expirySweepIntervalMs/);
  assert.throws(() => resolveHostConfig(baseInput({ askGraceMs: -1 })), /askGraceMs/);
  assert.throws(() => resolveHostConfig(baseInput({ allowPolicyEdit: 1 })), /allowPolicyEdit/);
  assert.throws(() => resolveHostConfig(baseInput({ extra: true })), /unknown/i);
});

test('resolveHostConfig resolves a relative DSH_HOME against the environment cwd', () => {
  const config = resolveHostConfig(baseInput(), {
    cwd: root,
    dshHome: '.custom-dsh',
  });
  assert.equal(config.dataDir, path.join(root, '.custom-dsh', 'permission-grants', 'acme'));
});

test('resolveHostConfig normalizes workspace roots and accepts explicit options', () => {
  const workspace = path.join(root, 'workspace');
  const config = resolveHostConfig(baseInput({
    dataDir: path.join(root, 'data'),
    locale: 'ru',
    autoReloadPolicy: false,
    allowPolicyEdit: false,
    workspaceRoots: [workspace],
    policyReloadIntervalMs: 500,
    askGraceMs: 0,
    expirySweepIntervalMs: 5000,
  }), { cwd: root, dshHome: path.join(root, '.dsh') });
  assert.equal(config.locale, 'ru');
  assert.equal(config.autoReloadPolicy, false);
  assert.equal(config.allowPolicyEdit, false);
  assert.deepEqual(config.workspaceRoots, [workspace]);
  assert.equal(config.policyReloadIntervalMs, 500);
  assert.equal(config.askGraceMs, 0);
  assert.equal(config.expirySweepIntervalMs, 5000);
});
