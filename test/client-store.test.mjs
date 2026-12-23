import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  AccessGrantsClient,
  ClientRemoteError,
  createSessionListSource,
  normalizeSessionOptions,
} from '../src/client/store.ts';

function grant(overrides = {}) {
  return {
    id: 'g-1',
    tenantId: 'acme',
    sessionId: 's-1',
    ruleId: 'edit-ask',
    policyHash: 'sha256:x',
    scope: 'call',
    capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    ttl: '15m',
    issuedAt: 1_000,
    expiresAt: 901_000,
    maxUses: 2,
    usesUsed: 0,
    source: 'approval',
    issuedBy: 'owner',
    revoked: false,
    status: 'active',
    remainingUses: 2,
    ...overrides,
  };
}

function snapshot(overrides = {}) {
  return {
    plugin: 'dsh-access-grants',
    tenantId: 'acme',
    locale: 'en',
    policy: {
      ok: true,
      hash: 'sha256:x',
      loadedAt: 1_000,
      text: '{}',
      policy: { version: 1, tenantId: 'acme', defaultAction: 'deny', rules: [], sessionProfiles: [] },
      error: null,
      errorAt: null,
    },
    grants: [grant()],
    settings: null,
    errors: { policy: null, storage: null, audit: null },
    ...overrides,
  };
}

function clientWith(remote) {
  return new AccessGrantsClient({
    get: name => name === 'remote.accessGrants' ? remote : undefined,
  });
}

test('normalizeSessionOptions projects the DSH SessionListState byId shape', () => {
  const byId = {
    's-main': {
      id: 's-main',
      title: 'Main task',
      displayTitle: 'Main task',
      retainedBy: { mainView: 2 },
      blank: false,
    },
    's-other': {
      id: 's-other',
      displayTitle: 'Other task',
      retainedBy: {},
      blank: false,
    },
    's-id-only': {
      retainedBy: {},
    },
    's-blank': {
      id: 's-blank',
      title: 'Fallback title',
      displayTitle: '',
      retainedBy: { mainView: 0 },
      blank: true,
    },
  };
  const options = normalizeSessionOptions(byId);
  assert.equal(options[0].id, 's-main');
  assert.equal(options[0].isMain, true);
  assert.deepEqual(options.map(option => option.id).sort(), ['s-blank', 's-id-only', 's-main', 's-other']);
  assert.equal(options.find(option => option.id === 's-blank')?.title, 'Fallback title');
  assert.equal(options.find(option => option.id === 's-id-only')?.title, 's-id-only');
  assert.equal(options.find(option => option.id === 's-other')?.isMain, false);
  assert.deepEqual(normalizeSessionOptions(null), []);
  assert.deepEqual(normalizeSessionOptions({ 'broken': 42 }), []);
});

test('createSessionListSource reads the lazy sessions.list store and falls back safely', () => {
  let rawState = {
    ids: ['s-1'],
    byId: {
      's-1': { id: 's-1', displayTitle: 'Visible session', retainedBy: { mainView: 1 } },
    },
  };
  let listener = null;
  const list = {
    getSnapshot: () => rawState,
    subscribe: (next) => {
      listener = next;
      return () => { listener = null; };
    },
  };
  let serviceAvailable = true;
  const ctx = {
    get: (name) => {
      if (name !== 'sessions' || !serviceAvailable) return undefined;
      return { list };
    },
  };
  const source = createSessionListSource(ctx);
  const before = source.getSnapshot();
  assert.deepEqual(before.map(option => option.id), ['s-1']);
  let notified = 0;
  const dispose = source.subscribe(() => { notified += 1; });
  assert.equal(typeof listener, 'function');
  rawState = {
    ids: ['s-1', 's-2'],
    byId: {
      ...rawState.byId,
      's-2': { id: 's-2', displayTitle: 'Second session', retainedBy: {} },
    },
  };
  listener();
  assert.equal(notified, 1);
  assert.deepEqual(source.getSnapshot().map(option => option.id), ['s-1', 's-2']);
  dispose();
  assert.equal(listener, null);

  // Missing service yields a stable empty read-only list instead of throwing.
  serviceAvailable = false;
  const missing = createSessionListSource(ctx);
  assert.deepEqual(missing.getSnapshot(), []);
  const noopDispose = missing.subscribe(() => {});
  assert.equal(typeof noopDispose, 'function');
  noopDispose();
});

test('createSessionListSource attaches when the sessions service mounts later', async () => {
  let available = false;
  let listListener = null;
  const list = {
    getSnapshot: () => ({
      byId: { 's-late': { id: 's-late', displayTitle: 'Late session', retainedBy: {} } },
    }),
    subscribe: (listener) => {
      listListener = listener;
      return () => { listListener = null; };
    },
  };
  const ctx = {
    get: (name) => name === 'sessions' && available ? { list } : undefined,
  };
  const source = createSessionListSource(ctx);
  let notified = 0;
  const dispose = source.subscribe(() => { notified += 1; });
  assert.deepEqual(source.getSnapshot(), []);
  available = true;
  await new Promise(resolve => setTimeout(resolve, 400));
  assert.deepEqual(source.getSnapshot().map(option => option.id), ['s-late']);
  assert.ok(notified >= 1);
  assert.equal(typeof listListener, 'function');
  dispose();
  assert.equal(listListener, null);
});

test('AccessGrantsClient rejects malformed responses and remote failures fail closed', async () => {
  const malformed = [
    { ...snapshot(), plugin: 'other-plugin' },
    { ...snapshot(), locale: 'de' },
    { ...snapshot(), grants: [{ id: 'g-1' }] },
    { ...snapshot(), grants: [grant({ remainingUses: 'many' })] },
    { ...snapshot(), settings: { sessionId: 's-1', tightenings: [{ ruleId: 'r', action: 'weaken' }] } },
    { ...snapshot(), errors: { policy: null, storage: { code: 'x', message: 1 }, audit: null } },
  ];
  for (const payload of malformed) {
    const client = clientWith({ snapshot: async () => ({ ok: true, value: payload }) });
    await assert.rejects(
      () => client.fetchSnapshot('s-1'),
      error => error instanceof ClientRemoteError && error.code === 'invalid_response',
    );
  }

  const denied = clientWith({
    snapshot: async () => ({ ok: false, error: { code: 'remote-access/denied', message: 'owner only' } }),
  });
  await assert.rejects(
    () => denied.fetchSnapshot('s-1'),
    error => error instanceof ClientRemoteError && error.code === 'remote-access/denied' && error.message === 'owner only',
  );

  const badPolicy = clientWith({ getPolicy: async () => ({ ok: true, value: { ok: true } }) });
  await assert.rejects(
    () => badPolicy.fetchPolicy(),
    error => error instanceof ClientRemoteError && error.code === 'invalid_response',
  );

  const policyView = snapshot().policy;
  const goodPolicy = clientWith({ getPolicy: async () => ({ ok: true, value: policyView }) });
  assert.deepEqual(await goodPolicy.fetchPolicy(), policyView);
});

test('refreshSession keeps the last snapshot on errors and queues refreshes requested while inflight', async () => {
  let resolvers = [];
  let calls = 0;
  const remote = {
    snapshot: () => {
      calls += 1;
      return new Promise(resolve => { resolvers.push(resolve); });
    },
  };
  const client = clientWith(remote);
  const source = client.sessionSource('s-1');
  const first = client.refreshSession('s-1');
  const second = client.refreshSession('s-1');
  assert.equal(calls, 1);
  resolvers[0]({ ok: true, value: snapshot({ grants: [grant()] }) });
  await Promise.all([first, second]);
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(calls, 2);
  resolvers[1]({ ok: true, value: snapshot({ grants: [] }) });
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(source.getSnapshot().loading, false);
  assert.equal(source.getSnapshot().snapshot.grants.length, 0);

  // A failed refresh exposes the error but keeps the last successful snapshot.
  resolvers = [];
  let response = { ok: true, value: snapshot({ grants: [grant()] }) };
  remote.snapshot = async () => response;
  await client.refreshSession('s-1');
  assert.equal(source.getSnapshot().snapshot.grants.length, 1);
  response = { ok: false, error: { code: 'storage_corrupt', message: 'corrupt state' } };
  await client.refreshSession('s-1');
  assert.equal(source.getSnapshot().error.code, 'storage_corrupt');
  assert.equal(source.getSnapshot().snapshot.grants.length, 1);
});
