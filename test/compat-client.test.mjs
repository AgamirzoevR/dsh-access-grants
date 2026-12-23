import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  mountClientRemote,
  registerLocaleDictionaries,
  registerSlot,
  resolveUiLocale,
} from '../src/compat/client.ts';
import { selectAccessGrantsApproval } from '../src/client/approval-select.ts';
import { ACCESS_GRANTS_APPROVAL_ID, ACCESS_GRANTS_APPROVAL_KIND } from '../src/shared/approval.ts';

test('client contract: active locale detection handles both version snapshots and malformed services', () => {
  assert.equal(resolveUiLocale({ getLocale: () => ({ active: 'ru' }) }), 'ru');
  assert.equal(resolveUiLocale({ getLocale: () => ({ active: 'ru-RU' }) }), 'ru');
  assert.equal(resolveUiLocale({ getLocale: () => ({ active: 'en' }) }), 'en');
  assert.equal(resolveUiLocale({ getLocale: () => ({ active: 'zh' }) }), 'en');
  assert.equal(resolveUiLocale({ getLocale: () => ({ active: 42 }) }), 'en');
  assert.equal(resolveUiLocale({ getLocale: () => { throw new Error('boom'); } }), 'en');
  assert.equal(resolveUiLocale({}), 'en');
  assert.equal(resolveUiLocale(undefined), 'en');
});

test('client contract: locale registration uses the shared map form and disposes both locales', () => {
  const calls = [];
  const locale = {
    register(namespace, localeOrDicts, dict) {
      calls.push({ namespace, localeOrDicts, dict });
      return () => { calls.push({ disposed: namespace }); };
    },
  };
  const dispose = registerLocaleDictionaries(locale, 'accessGrants', { en: { a: 'A' }, ru: { a: 'А' } });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].namespace, 'accessGrants');
  assert.deepEqual(calls[0].localeOrDicts, { en: { a: 'A' }, ru: { a: 'А' } });
  assert.equal(calls[0].dict, undefined);
  dispose();
  assert.deepEqual(calls.at(-1), { disposed: 'accessGrants' });
});

test('client contract: locale registration falls back to per-locale calls for older overloads', () => {
  const calls = [];
  const locale = {
    register(namespace, localeOrDicts, dict) {
      calls.push({ namespace, localeOrDicts, dict });
      if (typeof localeOrDicts === 'object') {
        throw new TypeError('single-locale overload only');
      }
      return () => { calls.push({ disposed: localeOrDicts }); };
    },
  };
  const dispose = registerLocaleDictionaries(locale, 'accessGrants', { en: { a: 'A' }, ru: { a: 'А' } });
  assert.equal(calls.length, 3);
  assert.equal(calls[1].localeOrDicts, 'en');
  assert.deepEqual(calls[1].dict, { a: 'A' });
  assert.equal(calls[2].localeOrDicts, 'ru');
  assert.deepEqual(calls[2].dict, { a: 'А' });
  dispose();
  assert.deepEqual(calls.slice(-2).map(call => call.disposed).sort(), ['en', 'ru']);
  assert.throws(
    () => registerLocaleDictionaries({}, 'ns', { en: { a: 'A' } }),
    error => error.code === 'locale_unavailable',
  );
});

test('client contract: slot registration uses inject when present and direct register otherwise', () => {
  const events = [];
  const slotsWithInject = {
    inject(name, callback) {
      events.push(['inject', name]);
      return callback();
    },
    register(options, component) {
      events.push(['register', options.name, options.id, component]);
      return () => { events.push(['dispose', options.id]); };
    },
  };
  const dispose = registerSlot(slotsWithInject, { name: 'settings.section', id: 'access-grants' }, 'Component');
  assert.deepEqual(events.slice(0, 2), [
    ['inject', 'settings.section'],
    ['register', 'settings.section', 'access-grants', 'Component'],
  ]);
  dispose();
  assert.deepEqual(events.at(-1), ['dispose', 'access-grants']);

  const direct = [];
  const slotsWithoutInject = {
    register(options) {
      direct.push(options.name);
      return () => {};
    },
  };
  registerSlot(slotsWithoutInject, { name: 'conversation.composer', priority: -100 }, 'Card');
  assert.deepEqual(direct, ['conversation.composer']);
  assert.throws(() => registerSlot({}, { name: 'x' }, null), error => error.code === 'slots_unavailable');
  assert.throws(() => registerSlot(undefined, { name: 'x' }, null), error => error.code === 'slots_unavailable');
});

test('client contract: remote contribution mounting validates both version disposer shapes', async () => {
  const contribution = { package: 'dsh-access-grants', descriptors: [] };
  const calls = [];
  const syncDisposer = await mountClientRemote({
    $mount(input) {
      calls.push(input);
      return () => { calls.push('disposed'); };
    },
  }, contribution);
  assert.equal(calls[0], contribution);
  await syncDisposer();
  assert.equal(calls[1], 'disposed');

  const asyncDisposer = await mountClientRemote({
    async $mount() {
      return async () => { throw new Error('teardown error'); };
    },
  }, contribution);
  await asyncDisposer();

  await assert.rejects(
    () => mountClientRemote({}, contribution),
    error => error.code === 'remote_unavailable',
  );
  await assert.rejects(
    () => mountClientRemote({ $mount: async () => undefined }, contribution),
    error => error.code === 'remote_unavailable',
  );
  await assert.rejects(
    () => mountClientRemote({ $mount: async () => { throw new Error('mount boom'); } }, contribution),
    error => error.code === 'remote_unavailable' && /mount boom/.test(error.message),
  );
});

test('client contract: approval selector accepts structural PendingQuestion carriers from both versions', () => {
  const metadata = {
    version: 1,
    kind: ACCESS_GRANTS_APPROVAL_KIND,
    tool: 'edit',
    effect: 'write',
    paths: ['src/app.ts'],
    ruleId: 'edit-ask',
    options: [
      { kind: 'deny', label: 'Deny' },
      { kind: 'once', label: 'Allow once' },
    ],
  };
  const questions = [{
    id: ACCESS_GRANTS_APPROVAL_ID,
    question: 'Allow edit?',
    options: metadata.options.map(option => ({ label: option.label })),
    accessGrantsApproval: metadata,
  }];
  // 0.2.2 and 0.3.0 both expose these methods on a class instance; one
  // version may bind methods as arrow fields while the other uses prototype
  // methods, so the selector must only rely on the structural shape.
  class PrototypeCarrier {
    kind = 'question';
    key = 'question:s-1:call-1';
    sessionId = 's-1';
    dismissal = 'cancel';
    questions = questions;
    snapshot() { return { closed: false, channel: 'waterfall', state: 'open' }; }
    subscribe() { return () => {}; }
    async answer() {}
    async dismiss() {}
  }
  class FieldCarrier {
    kind = 'question';
    key = 'question:s-1:call-2';
    sessionId = 's-1';
    dismissal = 'cancel';
    questions = questions;
    snapshot = () => ({ closed: false, channel: 'rpc', state: 'open' });
    subscribe = () => () => {};
    answer = async () => {};
    dismiss = async () => {};
  }
  const first = new PrototypeCarrier();
  const second = new FieldCarrier();
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: first }), first);
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: second }), second);
});
