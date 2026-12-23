import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import {
  mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, statSync, existsSync, symlinkSync, lstatSync,
} from 'node:fs';
import { TenantStore } from '../src/host/tenant-store.ts';

function tempRoot() {
  return mkdtempSync(path.join(os.tmpdir(), 'dsh-grants-store-'));
}

function grant(overrides = {}) {
  return {
    id: 'g-1',
    tenantId: 'acme',
    sessionId: 's-1',
    ruleId: 'edit-ask',
    policyHash: 'sha256:' + 'a'.repeat(64),
    scope: 'call',
    capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    ttl: '15m',
    issuedAt: 1000,
    expiresAt: 1000 + 15 * 60 * 1000,
    maxUses: 2,
    usesUsed: 0,
    source: 'approval',
    issuedBy: 'owner',
    revoked: false,
    ...overrides,
  };
}

function makeStore(root, now = () => 1000) {
  const dataDir = path.join(root, 'data');
  const store = new TenantStore({ dataDir, tenantId: 'acme', now });
  return { store, dataDir };
}

test('TenantStore persists grants and settings atomically and reloads them', () => {
  const root = tempRoot();
  try {
    const { store, dataDir } = makeStore(root);
    assert.deepEqual(store.init(), { ok: true });
    assert.equal(store.getError(), null);
    const added = store.addGrant('s-1', grant());
    assert.equal(added.ok, true);
    assert.deepEqual(store.getGrants('s-1'), [grant()]);
    const settings = store.setSettings('s-1', { sessionId: 's-1', profileId: 'readonly' });
    assert.equal(settings.ok, true);
    assert.deepEqual(store.getSettings('s-1'), { sessionId: 's-1', profileId: 'readonly' });
    const stateFile = path.join(dataDir, 'state.json');
    assert.equal(existsSync(stateFile), true);
    const raw = JSON.parse(readFileSync(stateFile, 'utf8'));
    assert.equal(raw.version, 1);
    assert.equal(raw.tenantId, 'acme');
    assert.equal(raw.sessions[0].grants[0].id, 'g-1');
    assert.equal(raw.sessions[0].settings.profileId, 'readonly');
    if (process.platform !== 'win32') {
      assert.equal(statSync(stateFile).mode & 0o777, 0o600);
    }

    const reopened = new TenantStore({ dataDir, tenantId: 'acme', now: () => 2000 });
    assert.deepEqual(reopened.init(), { ok: true });
    assert.deepEqual(reopened.getGrants('s-1'), [grant()]);
    assert.deepEqual(reopened.getSettings('s-1'), { sessionId: 's-1', profileId: 'readonly' });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore consumes uses and revokes atomically with immutable grants', () => {
  const root = tempRoot();
  try {
    const { store } = makeStore(root);
    assert.equal(store.init().ok, true);
    assert.equal(store.addGrant('s-1', grant({ maxUses: 2 })).ok, true);
    const first = store.consumeGrantUse('g-1', 1001);
    assert.equal(first.ok, true);
    assert.equal(first.grant.usesUsed, 1);
    assert.equal(store.getGrants('s-1')[0].usesUsed, 1);
    const second = store.consumeGrantUse('g-1', 1002);
    assert.equal(second.ok, true);
    assert.equal(second.grant.usesUsed, 2);
    const exhausted = store.consumeGrantUse('g-1', 1003);
    assert.equal(exhausted.ok, false);
    assert.equal(exhausted.code, 'exhausted');
    const expired = store.consumeGrantUse('g-1', 1000 + 15 * 60 * 1000);
    assert.equal(expired.ok, false);
    assert.equal(expired.code, 'expired');

    const revoked = store.revokeGrant('s-1', 'g-1', 1004, 'test');
    assert.equal(revoked.ok, true);
    assert.equal(revoked.grant.revoked, true);
    assert.equal(revoked.grant.revokedAt, 1004);
    assert.equal(revoked.grant.revokeReason, 'test');
    const again = store.revokeGrant('s-1', 'g-1', 1005, 'again');
    assert.equal(again.ok, true);
    assert.equal(again.grant.revokedAt, 1004);
    const missing = store.revokeGrant('s-1', 'missing', 1006);
    assert.equal(missing.ok, false);
    assert.equal(missing.code, 'grant_not_found');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore cleans expired and exhausted grants and revokes all session grants', () => {
  const root = tempRoot();
  try {
    const { store } = makeStore(root);
    assert.equal(store.init().ok, true);
    store.addGrant('s-1', grant({ id: 'g-exp', ttl: '500ms', expiresAt: 1500 }));
    store.addGrant('s-1', grant({ id: 'g-session', ttl: 'session', expiresAt: null }));
    store.addGrant('s-1', grant({ id: 'g-exhausted', maxUses: 1, usesUsed: 1 }));
    store.addGrant('s-1', grant({ id: 'g-active', ttl: '1h', issuedAt: 0, expiresAt: 3600000 }));
    store.addGrant('s-2', grant({ id: 'g-other', sessionId: 's-2' }));

    const cleanup = store.cleanupExpired(1600);
    assert.equal(cleanup.ok, true);
    assert.deepEqual(cleanup.removed.map(g => g.id).sort(), ['g-exhausted', 'g-exp']);
    assert.deepEqual(store.getGrants('s-1').map(g => g.id).sort(), ['g-active', 'g-session']);
    assert.equal(store.getGrants('s-2').length, 1);

    const all = store.revokeAll('s-1', 2000, 'revoke_all');
    assert.equal(all.ok, true);
    assert.equal(all.grants.length, 2);
    assert.ok(store.getGrants('s-1').every(g => g.revoked && g.revokedAt === 2000));
    assert.equal(store.getGrants('s-2')[0].revoked, false);
    const none = store.revokeAll('s-1', 2001);
    assert.equal(none.ok, true);
    assert.equal(none.grants.length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore rejects malformed grants and clears settings', () => {
  const root = tempRoot();
  try {
    const { store } = makeStore(root);
    assert.equal(store.init().ok, true);
    const badTenant = store.addGrant('s-1', grant({ tenantId: 'other' }));
    assert.equal(badTenant.ok, false);
    assert.equal(badTenant.code, 'grant_invalid');
    const badSession = store.addGrant('s-1', grant({ sessionId: 's-2' }));
    assert.equal(badSession.ok, false);
    const badShape = store.addGrant('s-1', { ...grant(), extra: true });
    assert.equal(badShape.ok, false);
    assert.equal(store.addGrant('s-1', grant()).ok, true);
    assert.equal(store.addGrant('s-1', grant()).ok, false);
    assert.equal(store.setSettings('s-1', { sessionId: 's-1', tightenings: [] }).ok, true);
    assert.equal(store.setSettings('s-1', null).ok, true);
    assert.equal(store.getSettings('s-1'), undefined);
    assert.equal(store.setSettings('s-1', { sessionId: 's-2' }).ok, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore fails closed on a corrupt state file and refuses mutations', () => {
  const root = tempRoot();
  try {
    const { dataDir, store } = makeStore(root);
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(path.join(dataDir, 'state.json'), '{"version":1,"tenantId":"acme"', 'utf8');
    const init = store.init();
    assert.equal(init.ok, false);
    assert.equal(init.code, 'storage_corrupt');
    assert.match(store.getError().code, /storage_corrupt/);
    assert.throws(() => store.getGrants('s-1'), /storage/i);
    const mutation = store.addGrant('s-1', grant());
    assert.equal(mutation.ok, false);
    assert.equal(mutation.code, 'storage_corrupt');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore rejects foreign tenant state and malformed grant records on load', () => {
  const root = tempRoot();
  try {
    const dataDir = path.join(root, 'data');
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(path.join(dataDir, 'state.json'), JSON.stringify({
      version: 1,
      tenantId: 'other',
      metadata: { createdAt: 1, updatedAt: 1 },
      sessions: [],
    }), 'utf8');
    const foreign = new TenantStore({ dataDir, tenantId: 'acme', now: () => 10 });
    const initForeign = foreign.init();
    assert.equal(initForeign.ok, false);
    assert.equal(initForeign.code, 'storage_corrupt');

    writeFileSync(path.join(dataDir, 'state.json'), JSON.stringify({
      version: 1,
      tenantId: 'acme',
      metadata: { createdAt: 1, updatedAt: 1 },
      sessions: [{ sessionId: 's-1', grants: [{ ...grant(), extra: true }] }],
    }), 'utf8');
    const corrupt = new TenantStore({ dataDir, tenantId: 'acme', now: () => 10 });
    const initCorrupt = corrupt.init();
    assert.equal(initCorrupt.ok, false);
    assert.equal(initCorrupt.code, 'storage_corrupt');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore enforces restrictive permissions on POSIX', () => {
  if (process.platform === 'win32') return;
  const root = tempRoot();
  try {
    const { store, dataDir } = makeStore(root);
    assert.equal(store.init().ok, true);
    assert.equal(store.addGrant('s-1', grant()).ok, true);
    assert.equal(statSync(dataDir).mode & 0o777, 0o700);
    assert.equal(statSync(path.join(dataDir, 'state.json')).mode & 0o777, 0o600);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore fails closed on symlinked state files and data directories', () => {
  const root = tempRoot();
  try {
    const dataDir = path.join(root, 'data');
    mkdirSync(dataDir, { recursive: true });
    const target = path.join(root, 'target.json');
    writeFileSync(target, JSON.stringify({
      version: 1,
      tenantId: 'acme',
      metadata: { createdAt: 1, updatedAt: 1 },
      sessions: [],
    }), 'utf8');
    const stateLink = path.join(dataDir, 'state.json');
    try {
      symlinkSync(target, stateLink, 'file');
    } catch {
      // Windows without symlink privileges: test directory junction below if possible.
    }
    if (existsSync(stateLink) && lstatSync(stateLink).isSymbolicLink()) {
      const linked = new TenantStore({ dataDir, tenantId: 'acme', now: () => 10 });
      const init = linked.init();
      assert.equal(init.ok, false);
      assert.equal(init.code, 'storage_corrupt');
      assert.match(linked.getError().message, /symlink|regular/i);
    }

    const realData = path.join(root, 'real-data');
    mkdirSync(realData, { recursive: true });
    const dataLink = path.join(root, 'data-link');
    try {
      symlinkSync(realData, dataLink, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      return;
    }
    if (!lstatSync(dataLink).isSymbolicLink()) return;
    const linkedDir = new TenantStore({ dataDir: dataLink, tenantId: 'acme', now: () => 10 });
    const dirInit = linkedDir.init();
    assert.equal(dirInit.ok, false);
    assert.equal(dirInit.code, 'storage_corrupt');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore refuses to overwrite a state file replaced by a symlink', () => {
  const root = tempRoot();
  try {
    const { store, dataDir } = makeStore(root);
    assert.equal(store.init().ok, true);
    assert.equal(store.addGrant('s-1', grant()).ok, true);
    const statePath = path.join(dataDir, 'state.json');
    const target = path.join(root, 'outside.json');
    writeFileSync(target, '{"outside":true}\n', 'utf8');
    rmSync(statePath, { force: true });
    try {
      symlinkSync(target, statePath, 'file');
    } catch {
      return;
    }
    const mutation = store.addGrant('s-1', grant({ id: 'g-2' }));
    assert.equal(mutation.ok, false);
    assert.notEqual(store.getError(), null);
    assert.equal(readFileSync(target, 'utf8'), '{"outside":true}\n');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('TenantStore rejects invalid UTF-8, oversized and hostile state files without throwing', () => {
  const root = tempRoot();
  try {
    const dataDir = path.join(root, 'data');
    mkdirSync(dataDir, { recursive: true });
    const statePath = path.join(dataDir, 'state.json');
    const openStore = () => new TenantStore({ dataDir, tenantId: 'acme', now: () => 10 });

    writeFileSync(statePath, Buffer.from([0xff, 0xfe, 0xfd]));
    const invalidUtf8 = openStore().init();
    assert.equal(invalidUtf8.ok, false);
    assert.equal(invalidUtf8.code, 'storage_corrupt');

    writeFileSync(statePath, ' '.repeat(8 * 1024 * 1024 + 1), 'utf8');
    const oversized = openStore().init();
    assert.equal(oversized.ok, false);
    assert.equal(oversized.code, 'storage_corrupt');

    const sessions = Array.from({ length: 10_001 }, (_, index) => ({ sessionId: `s${index}`, grants: [] }));
    writeFileSync(statePath, JSON.stringify({
      version: 1,
      tenantId: 'acme',
      metadata: { createdAt: 1, updatedAt: 1 },
      sessions,
    }), 'utf8');
    const tooManySessions = openStore().init();
    assert.equal(tooManySessions.ok, false);
    assert.equal(tooManySessions.code, 'storage_corrupt');

    writeFileSync(statePath, `{"version":1,"tenantId":"acme","metadata":{"createdAt":1,"updatedAt":1},"sessions":[],"extra":${'['.repeat(2000)}${']'.repeat(2000)}}`, 'utf8');
    const hostile = openStore().init();
    assert.equal(hostile.ok, false);
    assert.equal(hostile.code, 'storage_corrupt');

    writeFileSync(statePath, '['.repeat(50000) + ']'.repeat(50000), 'utf8');
    const deep = openStore().init();
    assert.equal(deep.ok, false);
    assert.equal(deep.code, 'storage_corrupt');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
