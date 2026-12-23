import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  askBlockingQuestion,
  classifyUserQuestionError,
  createColdHeaderLookup,
  createColdHeaderLookupFromContext,
  guardDenialString,
  hasLiveOwnerClient,
} from '../src/compat/dsh.ts';

const agent = {
  id: 'a-1',
  session: {
    id: 'a-1',
    header: { version: 4, id: 'a-1', createdAt: 1, isSeeded: false },
  },
};

function header(id, overrides = {}) {
  return { version: 4, id, createdAt: 1, isSeeded: false, ...overrides };
}

function codedError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

test('host contract: guard denials normalize both 0.2.2 strings and 0.3.0 ToolGuardDenial objects', () => {
  const versions = [
    { name: '0.2.2-rc.1', denial: { allowed: 'denied by 0.2.2', result: 'denied by 0.2.2' } },
    { name: '0.3.0-rc.4', denial: { allowed: { reason: 'denied by 0.3.0', info: { code: 'X' } }, result: 'denied by 0.3.0' } },
  ];
  for (const version of versions) {
    const normalized = guardDenialString(version.denial.allowed);
    assert.equal(typeof normalized, 'string', version.name);
    assert.equal(normalized, version.denial.result, version.name);
  }
  assert.equal(guardDenialString(undefined), undefined);
  assert.equal(guardDenialString({}), 'Access grants denied');
  assert.equal(guardDenialString({ reason: '' }), 'Access grants denied');
});

test('host contract: blocking userQuestions requests carry only shared fields on both versions', async () => {
  const seen = [];
  const service = {
    async ask(request) {
      seen.push(request);
      return { answers: [{ id: 'q', selected: ['ok'] }] };
    },
  };
  const question = {
    id: 'access-grants:approval',
    question: 'Allow?',
    options: [{ label: 'Deny' }, { label: 'Allow once' }],
    accessGrantsApproval: { version: 1 },
  };
  const first = await askBlockingQuestion(service, {
    agent,
    questions: [question],
    signal: new AbortController().signal,
    // Extra version-specific fields must never leak through the adapter.
    wait: { callId: 'call-1' },
    timeoutMs: 5000,
  });
  assert.deepEqual(first.answers, [{ id: 'q', selected: ['ok'] }]);
  assert.equal(seen.length, 1);
  assert.deepEqual(Object.keys(seen[0]).sort(), ['agent', 'questions', 'signal']);
  assert.equal(seen[0].questions[0].accessGrantsApproval.version, 1);
  assert.equal(Object.hasOwn(seen[0], 'wait'), false);
  assert.equal(Object.hasOwn(seen[0], 'timeoutMs'), false);
  assert.equal(Object.hasOwn(seen[0], 'timeout'), false);

  await askBlockingQuestion({ ask: async request => ({ answers: [{ id: request.questions[0].id, selected: [] }] }) }, {
    agent,
    questions: [{ id: 'q', question: 'No signal?' }],
  });
});

test('host contract: missing userQuestions answerer fails closed with NO_PROVIDER', async () => {
  await assert.rejects(
    () => askBlockingQuestion(undefined, { agent, questions: [{ id: 'q', question: 'Q?' }] }),
    error => error.code === 'NO_PROVIDER',
  );
  await assert.rejects(
    () => askBlockingQuestion({}, { agent, questions: [{ id: 'q', question: 'Q?' }] }),
    error => error.code === 'NO_PROVIDER',
  );
});

test('host contract: userQuestion failure codes from both versions map to fail-closed host codes', () => {
  const shared = [
    ['NO_PROVIDER', 'APPROVAL_UNAVAILABLE'],
    ['CALLER_NOT_LIVE', 'APPROVAL_UNAVAILABLE'],
    ['DELEGATED_CALLER', 'DELEGATED_CALLER'],
    ['ASK_ABORTED', 'APPROVAL_ABORTED'],
    ['ASK_CANCELLED', 'APPROVAL_ABORTED'],
  ];
  for (const [input, expected] of shared) {
    assert.equal(
      classifyUserQuestionError(codedError(input), { graceExpired: false, signalAborted: false }),
      expected,
      input,
    );
  }
  // 0.3.0-specific wrappers/timeouts must still deny as aborted/failed.
  assert.equal(
    classifyUserQuestionError(codedError('ASK_TIMED_OUT'), { graceExpired: false, signalAborted: false }),
    'APPROVAL_ABORTED',
  );
  assert.equal(
    classifyUserQuestionError(codedError('PROVIDER_ERROR'), { graceExpired: false, signalAborted: false }),
    'APPROVAL_FAILED',
  );
  assert.equal(
    classifyUserQuestionError(new Error('plain'), { graceExpired: false, signalAborted: true }),
    'APPROVAL_ABORTED',
  );
  assert.equal(
    classifyUserQuestionError(codedError('NO_PROVIDER'), { graceExpired: true, signalAborted: true }),
    'APPROVAL_ABORTED',
  );
  assert.equal(
    classifyUserQuestionError(undefined, { graceExpired: false, signalAborted: false }),
    'APPROVAL_FAILED',
  );
});

test('host contract: owner client detection is structural and fail-closed', () => {
  assert.equal(hasLiveOwnerClient(undefined), false);
  assert.equal(hasLiveOwnerClient(null), false);
  assert.equal(hasLiveOwnerClient({ hasLiveClient: () => true }), true);
  assert.equal(hasLiveOwnerClient({ hasLiveClient: () => false }), false);
  assert.equal(hasLiveOwnerClient({ hasLiveClient: () => 1 }), false);
  assert.equal(hasLiveOwnerClient({ hasLiveClient: () => { throw new Error('boom'); } }), false);
});

test('host contract: cold header lookup uses sessionData.open on 0.3.0', async () => {
  const calls = [];
  const lookup = createColdHeaderLookup({
    sessionData: {
      async open(id, options) {
        calls.push({ id, options });
        return { header: header(id, { parentSession: 'root-1' }), events: [] };
      },
    },
  });
  const result = await lookup('child-1');
  assert.deepEqual(result, header('child-1', { parentSession: 'root-1' }));
  assert.deepEqual(calls, [{ id: 'child-1', options: { mode: 'read' } }]);
});

test('host contract: cold header lookup falls back to sessionPersistence.stat on 0.2.2', async () => {
  const calls = [];
  const lookup = createColdHeaderLookup({
    sessionPersistence: {
      async stat(id) {
        calls.push(id);
        return { header: header(id, { origin: 'subagent', parentSession: 'root-1' }) };
      },
    },
  });
  const result = await lookup('child-2');
  assert.equal(result.id, 'child-2');
  assert.equal(result.parentSession, 'root-1');
  assert.deepEqual(calls, ['child-2']);
});

test('host contract: context cold lookup resolves version service names inside compat', async () => {
  const requested = [];
  const lookup = createColdHeaderLookupFromContext((name) => {
    requested.push(name);
    if (name === 'sessionPersistence') {
      return { stat: async id => ({ header: header(id) }) };
    }
    if (name === 'sessionData') return undefined;
    throw new Error(`unexpected service ${name}`);
  });
  const result = await lookup('child-context');
  assert.equal(result.id, 'child-context');
  assert.deepEqual(requested, ['sessionData', 'sessionPersistence']);
  const missing = createColdHeaderLookupFromContext(() => { throw new Error('service unavailable'); });
  assert.equal(await missing('child-context'), undefined);
});

test('host contract: cold header lookup prefers sessionData, fails closed on errors and empty responses', async () => {
  let persistenceCalled = false;
  const preferOpen = createColdHeaderLookup({
    sessionData: { open: async id => ({ header: header(id) }) },
    sessionPersistence: { stat: async () => { persistenceCalled = true; return undefined; } },
  });
  assert.equal((await preferOpen('s-1')).id, 's-1');
  assert.equal(persistenceCalled, false);

  const unavailable = createColdHeaderLookup({});
  assert.equal(await unavailable('s-1'), undefined);
  assert.equal(await unavailable(''), undefined);

  const failing = createColdHeaderLookup({
    sessionData: { open: async () => { throw codedError('SESSION_DATA_CORRUPT'); } },
    sessionPersistence: { stat: async () => { throw new Error('io'); } },
  });
  assert.equal(await failing('s-1'), undefined);

  const malformed = createColdHeaderLookup({
    sessionPersistence: { stat: async () => ({ header: null }) },
  });
  assert.equal(await malformed('s-1'), undefined);
  const wrongShape = createColdHeaderLookup({ sessionData: { open: async () => 'nope' } });
  assert.equal(await wrongShape('s-1'), undefined);
});
