import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { DEFAULT_TENANT_ID, resolveHostConfig, staticWorkspaceRootsFor } from '../src/host/config.ts';
import { isPathInsideAnyRoot } from '../src/host/policy-manager.ts';

const root = path.resolve('C:/dsh-access-grants');

function baseInput(overrides = {}) {
  return {
    tenantId: 'acme',
    policyPath: path.join(root, 'policy', 'policy.json'),
    ...overrides,
  };
}

test('resolveHostConfig validates explicit fields and fills safe defaults', () => {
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
  assert.equal(config.auditMaxFileBytes, 4 * 1024 * 1024);
  assert.equal(config.auditRetentionSegments, 5);
});

test('resolveHostConfig defaults tenantId, policyPath and dataDir under DSH_HOME', () => {
  const dshHome = path.join(root, 'personal-dsh');
  const config = resolveHostConfig({}, { cwd: root, dshHome });
  assert.equal(DEFAULT_TENANT_ID, 'personal');
  assert.equal(config.tenantId, 'personal');
  assert.equal(config.dshHome, dshHome);
  assert.equal(config.policyPath, path.join(dshHome, 'access-grants', 'policy.json'));
  assert.equal(config.dataDir, path.join(dshHome, 'permission-grants', 'personal'));
});

test('staticWorkspaceRootsFor omits cwd only when it is a strict ancestor of DSH_HOME', () => {
  const home = path.join(root, 'home');
  const dshHome = path.join(home, '.dsh');
  const explicit = path.join(root, 'explicit-workspace');
  const fromHome = resolveHostConfig({ workspaceRoots: [explicit] }, { cwd: home, dshHome });
  assert.deepEqual(staticWorkspaceRootsFor(fromHome, home), [explicit]);
  const fromProject = resolveHostConfig({}, { cwd: explicit, dshHome });
  assert.deepEqual(staticWorkspaceRootsFor(fromProject, explicit), [explicit]);
  const dshHomeEqualsCwd = resolveHostConfig({}, { cwd: dshHome, dshHome });
  assert.deepEqual(staticWorkspaceRootsFor(dshHomeEqualsCwd, dshHome), [dshHome]);
});

test('resolveHostConfig default paths stay outside the workspace', () => {
  const workspace = path.join(root, 'workspace');
  const dshHome = path.join(root, '.dsh-home');
  const config = resolveHostConfig({}, { cwd: workspace, dshHome });
  assert.equal(isPathInsideAnyRoot(config.policyPath, [workspace]), false);
  assert.equal(isPathInsideAnyRoot(config.dataDir, [workspace]), false);
  assert.equal(isPathInsideAnyRoot(config.policyPath, [config.dataDir]), false);
});

test('resolveHostConfig rejects invalid tenantId while allowing omission', () => {
  assert.throws(() => resolveHostConfig(baseInput({ tenantId: '' })), /tenantId/);
  assert.throws(() => resolveHostConfig(baseInput({ tenantId: '../bad' })), /tenantId/);
  assert.throws(() => resolveHostConfig(baseInput({ tenantId: 42 })), /tenantId/);
  const withoutTenant = resolveHostConfig({ policyPath: baseInput().policyPath }, { cwd: root, dshHome: path.join(root, '.dsh') });
  assert.equal(withoutTenant.tenantId, 'personal');
});

test('resolveHostConfig requires absolute policy and data paths when provided', () => {
  assert.throws(() => resolveHostConfig(baseInput({ policyPath: '' })), /policyPath/);
  assert.throws(() => resolveHostConfig(baseInput({ policyPath: 42 })), /policyPath/);
  assert.throws(() => resolveHostConfig(baseInput({ policyPath: 'relative/policy.json' })), /policyPath/);
  assert.throws(() => resolveHostConfig(baseInput({ policyPath: `${baseInput().policyPath}\0bad` })), /policyPath/);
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
  assert.throws(() => resolveHostConfig(baseInput({ auditMaxFileBytes: 65_535 })), /auditMaxFileBytes/);
  assert.throws(() => resolveHostConfig(baseInput({ auditMaxFileBytes: 16 * 1024 * 1024 + 1 })), /auditMaxFileBytes/);
  assert.throws(() => resolveHostConfig(baseInput({ auditMaxFileBytes: 65_536.5 })), /auditMaxFileBytes/);
  assert.throws(() => resolveHostConfig(baseInput({ auditMaxFileBytes: '65536' })), /auditMaxFileBytes/);
  assert.throws(() => resolveHostConfig(baseInput({ auditRetentionSegments: 0 })), /auditRetentionSegments/);
  assert.throws(() => resolveHostConfig(baseInput({ auditRetentionSegments: 101 })), /auditRetentionSegments/);
  assert.throws(() => resolveHostConfig(baseInput({ auditRetentionSegments: 1.5 })), /auditRetentionSegments/);
  assert.throws(() => resolveHostConfig(baseInput({ auditRetentionSegments: '5' })), /auditRetentionSegments/);
  assert.throws(() => resolveHostConfig(baseInput({ extra: true })), /unknown/i);
});

test('resolveHostConfig accepts audit rotation and retention boundary values', () => {
  const env = { cwd: root, dshHome: path.join(root, '.dsh') };
  const minimum = resolveHostConfig(baseInput({ auditMaxFileBytes: 65_536, auditRetentionSegments: 1 }), env);
  assert.equal(minimum.auditMaxFileBytes, 65_536);
  assert.equal(minimum.auditRetentionSegments, 1);
  const maximum = resolveHostConfig(baseInput({ auditMaxFileBytes: 16 * 1024 * 1024, auditRetentionSegments: 100 }), env);
  assert.equal(maximum.auditMaxFileBytes, 16 * 1024 * 1024);
  assert.equal(maximum.auditRetentionSegments, 100);
});

test('resolveHostConfig resolves a relative DSH_HOME against the environment cwd', () => {
  const config = resolveHostConfig(baseInput(), {
    cwd: root,
    dshHome: '.custom-dsh',
  });
  assert.equal(config.dataDir, path.join(root, '.custom-dsh', 'permission-grants', 'acme'));
  const defaults = resolveHostConfig({}, { cwd: root, dshHome: '.custom-dsh' });
  assert.equal(defaults.policyPath, path.join(root, '.custom-dsh', 'access-grants', 'policy.json'));
  assert.equal(defaults.dataDir, path.join(root, '.custom-dsh', 'permission-grants', 'personal'));
});

test('resolveHostConfig keeps explicit tenantId and policyPath overrides with defaults', () => {
  const workspace = path.join(root, 'workspace');
  const config = resolveHostConfig({
    tenantId: 'acme',
    policyPath: path.join(root, 'custom-policy.json'),
    workspaceRoots: [workspace],
  }, { cwd: root, dshHome: path.join(root, '.dsh') });
  assert.equal(config.tenantId, 'acme');
  assert.equal(config.policyPath, path.join(root, 'custom-policy.json'));
  assert.equal(config.dataDir, path.join(root, '.dsh', 'permission-grants', 'acme'));
  assert.deepEqual(config.workspaceRoots, [workspace]);
});

test('resolveHostConfig resolves policyPath default when only tenantId is overridden', () => {
  const dshHome = path.join(root, '.dsh');
  const config = resolveHostConfig({ tenantId: 'acme' }, { cwd: root, dshHome });
  assert.equal(config.tenantId, 'acme');
  assert.equal(config.policyPath, path.join(dshHome, 'access-grants', 'policy.json'));
  assert.equal(config.dataDir, path.join(dshHome, 'permission-grants', 'acme'));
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
