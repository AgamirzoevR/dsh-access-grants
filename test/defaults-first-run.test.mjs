import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import {
  existsSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { resolveHostConfig } from '../src/host/config.ts';
import { PolicyManager, isPathInsideAnyRoot } from '../src/host/policy-manager.ts';
import { TenantStore } from '../src/host/tenant-store.ts';
import { AuditLog } from '../src/host/audit-log.ts';
import { Runtime, auditPolicyEvent } from '../src/host/runtime.ts';

function tempRoot() {
  return realpathSync.native(mkdtempSync(path.join(os.tmpdir(), 'dsh-grants-defaults-')));
}

function header(sessionId, cwd) {
  return { version: 4, id: sessionId, createdAt: 1, cwd, isSeeded: false };
}

function execFor(agent, toolName, args, callId = 'call-1') {
  return {
    name: toolName,
    arguments: args,
    callId,
    agent,
    signal: new AbortController().signal,
  };
}

test('default first run prepares the policy directory, fails closed until save, then enforces the saved policy', async () => {
  const root = tempRoot();
  try {
    const workspace = path.join(root, 'workspace');
    const dshHome = path.join(root, 'dsh-home');
    mkdirSync(path.join(workspace, 'src'), { recursive: true });
    writeFileSync(path.join(workspace, 'src', 'app.ts'), 'export const value = 1;\n', 'utf8');

    const config = resolveHostConfig(
      { workspaceRoots: [workspace], autoReloadPolicy: false },
      { cwd: workspace, dshHome },
    );
    assert.equal(config.tenantId, 'personal');
    assert.equal(config.policyPath, path.join(dshHome, 'access-grants', 'policy.json'));
    assert.equal(config.dataDir, path.join(dshHome, 'permission-grants', 'personal'));
    assert.equal(isPathInsideAnyRoot(config.policyPath, [workspace]), false);
    assert.equal(isPathInsideAnyRoot(config.dataDir, [workspace]), false);

    const audit = new AuditLog({ filePath: path.join(config.dataDir, 'audit.jsonl') });
    const policy = new PolicyManager({
      policyPath: config.policyPath,
      tenantId: config.tenantId,
      workspaceRoots: [workspace],
      allowPolicyEdit: config.allowPolicyEdit,
      autoReload: false,
      onEvent: (event) => auditPolicyEvent(audit, event),
    });
    const prepared = policy.ensureParentDirectory();
    assert.equal(prepared.ok, true);
    assert.equal(existsSync(path.join(dshHome, 'access-grants')), true);
    assert.equal(existsSync(config.policyPath), false);
    const initial = policy.loadInitial();
    assert.equal(initial.ok, false);
    assert.equal(policy.getState().policy, null);

    const store = new TenantStore({ dataDir: config.dataDir, tenantId: config.tenantId });
    assert.equal(store.init().ok, true);

    const headers = new Map();
    const sessionHeader = header('s-default', workspace);
    headers.set(sessionHeader.id, sessionHeader);
    const agent = { id: sessionHeader.id, session: { id: sessionHeader.id, header: sessionHeader } };
    const runtime = new Runtime({
      config,
      policy,
      store,
      audit,
      headerOf: id => headers.get(id),
      hasLiveClient: () => false,
    });
    let nextCalls = 0;
    const next = () => {
      nextCalls += 1;
      return Promise.resolve({ kind: 'allow' });
    };

    const denied = await runtime.preExecute(execFor(agent, 'read', { file_path: 'src/app.ts' }), next);
    assert.equal(denied.kind, 'deny');
    assert.equal(denied.info?.code, 'POLICY_UNAVAILABLE');
    assert.equal(nextCalls, 0);

    const policyText = JSON.stringify({
      version: 1,
      tenantId: 'personal',
      defaultAction: 'deny',
      rules: [
        { id: 'read-src', match: { tools: ['read'], paths: ['src/**'] }, action: 'allow' },
      ],
      sessionProfiles: [],
    }, null, 2);
    const saved = policy.save(policyText);
    assert.equal(saved.ok, true);
    assert.equal(existsSync(config.policyPath), true);
    assert.equal(policy.getState().policy?.tenantId, 'personal');

    const allowed = await runtime.preExecute(execFor(agent, 'read', { file_path: 'src/app.ts' }, 'call-2'), next);
    assert.equal(allowed.kind, 'allow');
    assert.equal(nextCalls, 1);
    assert.equal(existsSync(path.join(config.dataDir, 'audit.jsonl')), true);
    assert.equal(lstatSync(path.join(dshHome, 'access-grants')).isSymbolicLink(), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('default paths under a DSH_HOME inside the workspace stay rejected by workspace protections', () => {
  const root = tempRoot();
  try {
    const workspace = path.join(root, 'workspace');
    mkdirSync(workspace, { recursive: true });
    const config = resolveHostConfig({}, { cwd: workspace, dshHome: workspace });
    assert.equal(isPathInsideAnyRoot(config.policyPath, [workspace]), true);
    assert.equal(isPathInsideAnyRoot(config.dataDir, [workspace]), true);

    const policy = new PolicyManager({
      policyPath: config.policyPath,
      tenantId: config.tenantId,
      workspaceRoots: [workspace],
      allowPolicyEdit: true,
      autoReload: false,
    });
    const prepared = policy.ensureParentDirectory();
    assert.equal(prepared.ok, false);
    assert.equal(prepared.error.code, 'policy.path_in_workspace');
    assert.equal(existsSync(path.join(workspace, 'access-grants')), false);
    const loaded = policy.loadInitial();
    assert.equal(loaded.ok, false);
    assert.equal(policy.getState().error.code, 'policy.path_in_workspace');

    // Launching DSH from an ancestor of DSH_HOME (for example the user home)
    // also overlaps process.cwd(); apply() rejects activation fail closed.
    const parentCwd = root;
    const nestedHome = path.join(root, '.dsh');
    const nestedConfig = resolveHostConfig({}, { cwd: parentCwd, dshHome: nestedHome });
    assert.equal(isPathInsideAnyRoot(nestedConfig.dataDir, [parentCwd]), true);
    assert.equal(isPathInsideAnyRoot(nestedConfig.policyPath, [parentCwd]), true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
