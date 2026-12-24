import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import {
  mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, symlinkSync, chmodSync, statSync, existsSync,
} from 'node:fs';
import { PolicyManager, hashPolicy, canonicalizePolicy, isPathInsideAnyRoot } from '../src/host/policy-manager.ts';

function tempRoot() {
  return mkdtempSync(path.join(os.tmpdir(), 'dsh-grants-policy-'));
}

function policyObject(overrides = {}) {
  return {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      { id: 'read-src', match: { tools: ['read'], paths: ['src/**'] }, action: 'allow' },
      { id: 'shell-ask', match: { tools: ['bash'] }, action: 'ask', grant: {
        ttl: ['15m', 'session'], maxUses: 2, subagents: false,
      } },
    ],
    sessionProfiles: [],
    ...overrides,
  };
}

function writePolicy(dir, name, value) {
  const file = path.join(dir, name);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value, null, 2), 'utf8');
  return file;
}

function managerFor(root, overrides = {}) {
  const workspace = path.join(root, 'workspace');
  mkdirSync(workspace, { recursive: true });
  const policyDir = path.join(root, 'policy');
  mkdirSync(policyDir, { recursive: true });
  const policyPath = path.join(policyDir, 'policy.json');
  const events = [];
  const manager = new PolicyManager({
    policyPath,
    tenantId: 'acme',
    workspaceRoots: [workspace],
    allowPolicyEdit: true,
    autoReload: false,
    now: () => 1000,
    onEvent: (event) => events.push(event),
    ...overrides,
  });
  return { manager, policyPath, workspace, policyDir, events };
}

test('PolicyManager loads valid policy, validates tenant and computes stable hash', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath, events } = managerFor(root);
    writePolicy(path.dirname(policyPath), 'policy.json', policyObject());
    const result = manager.loadInitial();
    assert.equal(result.ok, true);
    const state = manager.getState();
    assert.equal(state.policy.tenantId, 'acme');
    assert.equal(state.policy.defaultAction, 'deny');
    assert.match(state.hash, /^sha256:[0-9a-f]{64}$/);
    assert.equal(state.error, null);
    assert.equal(events.at(-1).kind, 'loaded');
    const again = manager.reload();
    assert.equal(again.ok, true);
    assert.equal(manager.getState().hash, state.hash);
    assert.equal(hashPolicy(state.policy), state.hash);
    // Canonical form is independent of object key insertion order.
    const reordered = JSON.parse(JSON.stringify(state.policy));
    assert.equal(canonicalizePolicy(reordered), canonicalizePolicy(state.policy));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager fails closed when initial policy is missing or invalid', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath, events } = managerFor(root);
    const missing = manager.loadInitial();
    assert.equal(missing.ok, false);
    assert.equal(manager.getState().policy, null);
    assert.equal(manager.getState().error.code, 'policy.read_failed');
    assert.equal(events.at(-1).kind, 'error');

    writePolicy(path.dirname(policyPath), 'policy.json', '{not-json');
    const invalid = manager.reload();
    assert.equal(invalid.ok, false);
    assert.equal(manager.getState().policy, null);
    assert.equal(manager.getState().error.code, 'policy.invalid_json');

    writePolicy(path.dirname(policyPath), 'policy.json', policyObject({ tenantId: 'other' }));
    const mismatch = manager.reload();
    assert.equal(mismatch.ok, false);
    assert.equal(manager.getState().error.code, 'policy.tenant_mismatch');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager reports field validation issues', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath } = managerFor(root);
    const bad = policyObject({ rules: [{ id: 'x', match: { tools: ['read'] }, action: 'allow', extra: 1 }] });
    writePolicy(path.dirname(policyPath), 'policy.json', bad);
    const result = manager.reload();
    assert.equal(result.ok, false);
    assert.equal(manager.getState().error.code, 'policy.unknown_field');
    assert.ok(Array.isArray(manager.getState().error.issues));
    assert.equal(manager.getState().error.issues[0].path, '$.rules[0].extra');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager keeps the last valid policy on reload failure', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath } = managerFor(root);
    writePolicy(path.dirname(policyPath), 'policy.json', policyObject());
    assert.equal(manager.loadInitial().ok, true);
    const oldHash = manager.getState().hash;
    const oldPolicy = manager.getState().policy;
    writePolicy(path.dirname(policyPath), 'policy.json', '{broken');
    const result = manager.reload();
    assert.equal(result.ok, false);
    assert.equal(manager.getState().policy, oldPolicy);
    assert.equal(manager.getState().hash, oldHash);
    assert.equal(manager.getState().error.code, 'policy.invalid_json');
    assert.notEqual(manager.getState().errorAt, null);

    writePolicy(path.dirname(policyPath), 'policy.json', policyObject({ defaultAction: 'allow' }));
    assert.equal(manager.reload().ok, true);
    assert.equal(manager.getState().policy.defaultAction, 'allow');
    assert.equal(manager.getState().error, null);
    assert.notEqual(manager.getState().hash, oldHash);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager rejects policy paths inside workspace, including symlink escapes', () => {
  const root = tempRoot();
  try {
    const workspace = path.join(root, 'workspace');
    mkdirSync(workspace, { recursive: true });
    const inside = path.join(workspace, 'policy.json');
    writePolicy(workspace, 'policy.json', policyObject());
    const manager = new PolicyManager({
      policyPath: inside,
      tenantId: 'acme',
      workspaceRoots: [workspace],
      allowPolicyEdit: true,
      autoReload: false,
    });
    const result = manager.loadInitial();
    assert.equal(result.ok, false);
    assert.equal(manager.getState().error.code, 'policy.path_in_workspace');
    assert.equal(manager.save(JSON.stringify(policyObject())).ok, false);
    assert.equal(manager.getState().error.code, 'policy.path_in_workspace');

    // Symlink from an allowed directory into the workspace is rejected by realpath.
    const outsideDir = path.join(root, 'outside');
    mkdirSync(outsideDir, { recursive: true });
    const link = path.join(outsideDir, 'policy.json');
    try {
      symlinkSync(inside, link, 'file');
    } catch {
      // Windows may forbid unprivileged symlinks; the direct path check still ran.
      return;
    }
    const escape = new PolicyManager({
      policyPath: link,
      tenantId: 'acme',
      workspaceRoots: [workspace],
      allowPolicyEdit: true,
      autoReload: false,
    });
    const escapeResult = escape.loadInitial();
    assert.equal(escapeResult.ok, false);
    assert.equal(escape.getState().error.code, 'policy.symlink');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager save validates atomically and keeps old policy on invalid save', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath } = managerFor(root);
    writePolicy(path.dirname(policyPath), 'policy.json', policyObject());
    assert.equal(manager.loadInitial().ok, true);
    const oldText = readFileSync(policyPath, 'utf8');

    const bad = manager.save(JSON.stringify(policyObject({ defaultAction: 'maybe' })));
    assert.equal(bad.ok, false);
    assert.equal(readFileSync(policyPath, 'utf8'), oldText);
    assert.equal(manager.getState().policy.defaultAction, 'deny');

    const next = policyObject({ defaultAction: 'ask' });
    const saved = manager.save(JSON.stringify(next, null, 2));
    assert.equal(saved.ok, true);
    assert.equal(manager.getState().policy.defaultAction, 'ask');
    assert.equal(JSON.parse(readFileSync(policyPath, 'utf8')).defaultAction, 'ask');
    assert.equal(saved.hash, manager.getState().hash);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager refuses save when editing is disabled or path is malformed', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath } = managerFor(root, { allowPolicyEdit: false });
    writePolicy(path.dirname(policyPath), 'policy.json', policyObject());
    assert.equal(manager.loadInitial().ok, true);
    const denied = manager.save(JSON.stringify(policyObject({ defaultAction: 'allow' })));
    assert.equal(denied.ok, false);
    assert.equal(manager.getState().error.code, 'policy.edit_disabled');
    assert.equal(manager.getState().policy.defaultAction, 'deny');
    assert.equal(manager.save(123).ok, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager watches policy file and reloads automatically', async () => {
  const root = tempRoot();
  try {
    const { manager, policyPath, events } = managerFor(root, {
      autoReload: true,
      reloadIntervalMs: 100,
    });
    writePolicy(path.dirname(policyPath), 'policy.json', policyObject());
    assert.equal(manager.loadInitial().ok, true);
    manager.startWatching();
    try {
      // WatchFile polls mtime/size; write a different length document.
      writePolicy(path.dirname(policyPath), 'policy.json', JSON.stringify(policyObject({ defaultAction: 'allow' }), null, 2));
      const deadline = Date.now() + 3000;
      while (Date.now() < deadline) {
        if (manager.getState().policy?.defaultAction === 'allow') break;
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      assert.equal(manager.getState().policy.defaultAction, 'allow');
      assert.ok(events.filter(event => event.kind === 'loaded').length >= 2);
    } finally {
      manager.stopWatching();
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('isPathInsideAnyRoot detects lexical and nested workspace containment', () => {
  const root = tempRoot();
  try {
    const workspace = path.join(root, 'workspace');
    mkdirSync(workspace, { recursive: true });
    assert.equal(isPathInsideAnyRoot(path.join(workspace, 'state.json'), [workspace]), true);
    assert.equal(isPathInsideAnyRoot(workspace, [workspace]), true);
    assert.equal(isPathInsideAnyRoot(path.join(root, 'other', 'state.json'), [workspace]), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager reports invalid UTF-8 and oversized files without throwing', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath } = managerFor(root);
    mkdirSync(path.dirname(policyPath), { recursive: true });
    writeFileSync(policyPath, Buffer.from([0xff, 0xfe, 0xfd]));
    assert.equal(manager.loadInitial().ok, false);
    assert.equal(manager.getState().error.code, 'policy.invalid_encoding');

    writeFileSync(policyPath, ' '.repeat(262144 * 4 + 1), 'utf8');
    assert.equal(manager.reload().ok, false);
    assert.equal(manager.getState().error.code, 'policy.too_large');

    // A file under the byte cap can still exceed the policy text limit.
    writeFileSync(policyPath, ' '.repeat(262145), 'utf8');
    assert.equal(manager.reload().ok, false);
    assert.equal(manager.getState().error.code, 'policy.too_large');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager rejects hostile policy documents and keeps the last valid policy', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath } = managerFor(root);
    writePolicy(path.dirname(policyPath), 'policy.json', policyObject());
    assert.equal(manager.loadInitial().ok, true);
    const oldHash = manager.getState().hash;
    const oldPolicy = manager.getState().policy;

    const tooManyRules = Array.from({ length: 257 }, (_, index) => ({
      id: `r${index}`,
      match: { tools: ['read'] },
      action: 'allow',
    }));
    writePolicy(path.dirname(policyPath), 'policy.json', policyObject({ rules: tooManyRules }));
    assert.equal(manager.reload().ok, false);
    assert.equal(manager.getState().policy, oldPolicy);
    assert.equal(manager.getState().hash, oldHash);
    assert.ok(manager.getState().error.issues.length > 0);

    writeFileSync(policyPath, '['.repeat(5000) + ']'.repeat(5000), 'utf8');
    assert.equal(manager.reload().ok, false);
    assert.equal(manager.getState().policy, oldPolicy);

    writeFileSync(
      policyPath,
      '{"version":1,"tenantId":"acme","rules":[],"__proto__":{"polluted":true}}\n',
      'utf8',
    );
    assert.equal(manager.reload().ok, false);
    assert.equal(manager.getState().error.code, 'policy.unknown_field');
    assert.equal(manager.getState().policy, oldPolicy);
    assert.equal(Object.prototype.polluted, undefined);

    writeFileSync(policyPath, JSON.stringify(policyObject({ defaultAction: 'ask' })), 'utf8');
    assert.equal(manager.reload().ok, true);
    assert.equal(manager.getState().error, null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager save refuses symlink targets, non-file targets and missing parents', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath, policyDir } = managerFor(root);
    writePolicy(policyDir, 'policy.json', policyObject());
    assert.equal(manager.loadInitial().ok, true);

    if (process.platform !== 'win32') {
      const saved = manager.save(JSON.stringify(policyObject({ defaultAction: 'ask' }), null, 2));
      assert.equal(saved.ok, true);
      assert.equal(statSync(policyPath).mode & 0o777, 0o600);
    }

    // Missing parent directory fails before creating anything.
    const missingRoot = tempRoot();
    try {
      const missing = managerFor(missingRoot);
      writePolicy(missing.policyDir, 'policy.json', policyObject());
      assert.equal(missing.manager.loadInitial().ok, true);
      rmSync(missing.policyDir, { recursive: true, force: true });
      const result = missing.manager.save(JSON.stringify(policyObject()));
      assert.equal(result.ok, false);
      assert.equal(missing.manager.getState().error.code, 'policy.parent_missing');
    } finally {
      rmSync(missingRoot, { recursive: true, force: true });
    }

    // A directory at the policy path is rejected for load and save.
    const dirRoot = tempRoot();
    try {
      const dirCase = managerFor(dirRoot);
      mkdirSync(dirCase.policyPath, { recursive: true });
      assert.equal(dirCase.manager.loadInitial().ok, false);
      assert.equal(dirCase.manager.getState().error.code, 'policy.path_invalid');
      assert.equal(dirCase.manager.save(JSON.stringify(policyObject())).ok, false);
      assert.equal(dirCase.manager.getState().error.code, 'policy.path_invalid');
    } finally {
      rmSync(dirRoot, { recursive: true, force: true });
    }

    // Symlink target must be rejected for save as well as read and never touched.
    const symlinkRoot = tempRoot();
    try {
      const target = path.join(symlinkRoot, 'target.json');
      const linkDir = path.join(symlinkRoot, 'policy');
      mkdirSync(linkDir, { recursive: true });
      writeFileSync(target, JSON.stringify(policyObject({ defaultAction: 'allow' })), 'utf8');
      const link = path.join(linkDir, 'policy.json');
      try {
        symlinkSync(target, link, 'file');
      } catch {
        return;
      }
      const escape = new PolicyManager({
        policyPath: link,
        tenantId: 'acme',
        workspaceRoots: [],
        allowPolicyEdit: true,
        autoReload: false,
      });
      assert.equal(escape.loadInitial().ok, false);
      assert.equal(escape.getState().error.code, 'policy.symlink');
      const saved = escape.save(JSON.stringify(policyObject()));
      assert.equal(saved.ok, false);
      assert.equal(escape.getState().error.code, 'policy.symlink');
      assert.equal(JSON.parse(readFileSync(target, 'utf8')).defaultAction, 'allow');
    } finally {
      rmSync(symlinkRoot, { recursive: true, force: true });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager.ensureParentDirectory creates a missing policy directory safely and allows first save', () => {
  const root = tempRoot();
  try {
    const { manager, policyPath, policyDir } = managerFor(root);
    rmSync(policyDir, { recursive: true, force: true });
    const prepared = manager.ensureParentDirectory();
    assert.equal(prepared.ok, true);
    assert.equal(prepared.created, true);
    const dirInfo = statSync(policyDir);
    assert.equal(dirInfo.isDirectory(), true);
    if (process.platform !== 'win32') {
      assert.equal(dirInfo.mode & 0o777, 0o700);
    }
    // No policy file is created implicitly: first launch remains fail closed.
    const initial = manager.loadInitial();
    assert.equal(initial.ok, false);
    assert.equal(manager.getState().policy, null);
    assert.equal(manager.getState().error.code, 'policy.read_failed');
    // Owner can now save through the normal endpoint.
    const saved = manager.save(JSON.stringify(policyObject(), null, 2));
    assert.equal(saved.ok, true);
    assert.equal(manager.getState().policy.tenantId, 'acme');
    assert.equal(manager.ensureParentDirectory().created, false);
    assert.equal(readFileSync(policyPath, 'utf8').includes('"version": 1'), true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager.ensureParentDirectory never creates a directory inside a workspace', () => {
  const root = tempRoot();
  try {
    const workspace = path.join(root, 'workspace');
    mkdirSync(workspace, { recursive: true });
    const nestedParent = path.join(workspace, 'nested', 'policy');
    const manager = new PolicyManager({
      policyPath: path.join(nestedParent, 'policy.json'),
      tenantId: 'acme',
      workspaceRoots: [workspace],
      allowPolicyEdit: true,
      autoReload: false,
    });
    const result = manager.ensureParentDirectory();
    assert.equal(result.ok, false);
    assert.equal(result.error.code, 'policy.path_in_workspace');
    assert.equal(existsSync(path.join(workspace, 'nested')), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager.ensureParentDirectory rejects symlinked or non-directory parents', () => {
  const root = tempRoot();
  try {
    const target = path.join(root, 'real-policy');
    mkdirSync(target, { recursive: true });
    const linkDir = path.join(root, 'linked-policy');
    try {
      symlinkSync(target, linkDir, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      // Windows without symlink/junction permission: still check the non-directory case below.
    }
    if (existsSync(linkDir)) {
      const linked = new PolicyManager({
        policyPath: path.join(linkDir, 'policy.json'),
        tenantId: 'acme',
        workspaceRoots: [],
        allowPolicyEdit: true,
        autoReload: false,
      });
      const result = linked.ensureParentDirectory();
      assert.equal(result.ok, false);
      assert.equal(result.error.code, 'policy.symlink');
    }

    const fileParent = path.join(root, 'not-a-dir');
    writeFileSync(fileParent, 'x', 'utf8');
    const blocked = new PolicyManager({
      policyPath: path.join(fileParent, 'policy.json'),
      tenantId: 'acme',
      workspaceRoots: [],
      allowPolicyEdit: true,
      autoReload: false,
    });
    const result = blocked.ensureParentDirectory();
    assert.equal(result.ok, false);
    assert.equal(result.error.code, 'policy.path_invalid');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager load and save reject a symlinked policy parent directory outside workspaces', () => {
  const root = tempRoot();
  try {
    const realDir = path.join(root, 'real-policy');
    const linkDir = path.join(root, 'policy-link');
    mkdirSync(realDir, { recursive: true });
    const realPolicy = path.join(realDir, 'policy.json');
    writeFileSync(realPolicy, JSON.stringify(policyObject(), null, 2), 'utf8');
    try {
      symlinkSync(realDir, linkDir, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      return;
    }
    const manager = new PolicyManager({
      policyPath: path.join(linkDir, 'policy.json'),
      tenantId: 'acme',
      workspaceRoots: [],
      allowPolicyEdit: true,
      autoReload: false,
    });
    const loaded = manager.loadInitial();
    assert.equal(loaded.ok, false);
    assert.equal(manager.getState().error.code, 'policy.symlink');
    const saved = manager.save(JSON.stringify(policyObject({ defaultAction: 'ask' })));
    assert.equal(saved.ok, false);
    assert.equal(manager.getState().error.code, 'policy.symlink');
    assert.equal(JSON.parse(readFileSync(realPolicy, 'utf8')).defaultAction, 'deny');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager.ensureParentDirectory rejects a symlinked policy directory that resolves into a workspace', () => {
  const root = tempRoot();
  try {
    const workspace = path.join(root, 'workspace');
    const outside = path.join(root, 'outside');
    mkdirSync(workspace, { recursive: true });
    mkdirSync(outside, { recursive: true });
    const linkDir = path.join(outside, 'policy-link');
    try {
      symlinkSync(workspace, linkDir, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      return;
    }
    const manager = new PolicyManager({
      policyPath: path.join(linkDir, 'policy.json'),
      tenantId: 'acme',
      workspaceRoots: [workspace],
      allowPolicyEdit: true,
      autoReload: false,
    });
    const result = manager.ensureParentDirectory();
    assert.equal(result.ok, false);
    assert.equal(result.error.code, 'policy.path_in_workspace');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PolicyManager rejects a symlinked policy directory that resolves into a workspace', () => {
  const root = tempRoot();
  try {
    const workspace = path.join(root, 'workspace');
    const outside = path.join(root, 'outside');
    mkdirSync(workspace, { recursive: true });
    mkdirSync(outside, { recursive: true });
    writePolicy(workspace, 'policy.json', policyObject());
    const linkDir = path.join(outside, 'policy-link');
    try {
      symlinkSync(workspace, linkDir, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      return;
    }
    const manager = new PolicyManager({
      policyPath: path.join(linkDir, 'policy.json'),
      tenantId: 'acme',
      workspaceRoots: [workspace],
      allowPolicyEdit: true,
      autoReload: false,
    });
    const loaded = manager.loadInitial();
    assert.equal(loaded.ok, false);
    assert.equal(manager.getState().error.code, 'policy.path_in_workspace');
    const saved = manager.save(JSON.stringify(policyObject()));
    assert.equal(saved.ok, false);
    assert.equal(manager.getState().error.code, 'policy.path_in_workspace');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
