import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  askBlockingQuestion,
  guardDenialString,
  hasLiveOwnerClient,
} from '../src/compat/dsh.ts';

test('askBlockingQuestion keeps a cross-version blocking request without wait or timeout', async () => {
  let seen;
  const service = {
    async ask(request) {
      seen = request;
      return { answers: [{ id: 'q', selected: ['ok'] }] };
    },
  };
  const signal = new AbortController().signal;
  const answer = await askBlockingQuestion(service, {
    agent: { id: 'a', session: { id: 'a', header: { version: 4, id: 'a', createdAt: 1, isSeeded: false } } },
    questions: [{ id: 'q', question: 'Q?' }],
    signal,
  });
  assert.deepEqual(answer, { answers: [{ id: 'q', selected: ['ok'] }] });
  assert.equal(Object.hasOwn(seen, 'wait'), false);
  assert.equal(Object.hasOwn(seen, 'timeoutMs'), false);
  assert.equal(seen.signal, signal);
  assert.equal(seen.questions[0].intent, undefined);
});

test('hasLiveOwnerClient feature-detects the gateway method and fails closed', () => {
  assert.equal(hasLiveOwnerClient(undefined), false);
  assert.equal(hasLiveOwnerClient({}), false);
  assert.equal(hasLiveOwnerClient({ hasLiveClient: () => true }), true);
  assert.equal(hasLiveOwnerClient({ hasLiveClient: () => false }), false);
  assert.equal(hasLiveOwnerClient({ hasLiveClient: () => { throw new Error('boom'); } }), false);
});

test('guardDenialString always returns a plain string or undefined for 0.2.2 compatibility', () => {
  assert.equal(guardDenialString(undefined), undefined);
  assert.equal(guardDenialString('denied'), 'denied');
  assert.equal(guardDenialString({ reason: 'denied with object' }), 'denied with object');
  assert.equal(guardDenialString({} ), 'Access grants denied');
});
