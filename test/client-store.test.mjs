import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createSessionListSource,
  normalizeSessionOptions,
} from '../src/client/store.ts';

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
