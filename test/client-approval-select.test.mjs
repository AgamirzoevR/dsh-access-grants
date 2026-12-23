import { test } from 'node:test';
import assert from 'node:assert/strict';
import { selectAccessGrantsApproval } from '../src/client/approval-select.ts';
import {
  ACCESS_GRANTS_APPROVAL_ID,
  ACCESS_GRANTS_APPROVAL_KIND,
} from '../src/shared/approval.ts';

function pending(overrides = {}) {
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
      { kind: 'ttl', ttl: '15m', label: 'Allow for 15 min' },
    ],
  };
  return {
    kind: 'question',
    key: 'question:1',
    sessionId: 's-1',
    questions: [{
      id: ACCESS_GRANTS_APPROVAL_ID,
      question: 'Allow edit to run?',
      options: metadata.options.map(option => ({ label: option.label })),
      accessGrantsApproval: metadata,
    }],
    dismissal: 'cancel',
    snapshot: () => ({ closed: false, channel: 'waterfall', state: 'open' }),
    subscribe: () => () => {},
    answer: async () => {},
    dismiss: async () => {},
    ...overrides,
  };
}

test('approval selector accepts only our marked single question', () => {
  const marked = pending();
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: marked }), marked);
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: undefined }), null);
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: { kind: 'question', questions: [] } }), null);
});

test('approval selector declines foreign, unmarked, malformed or non-question interactions', () => {
  const marked = pending();
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: pending({ kind: 'approval' }) }), null);
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: pending({ kind: undefined }) }), null);
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: pending({ questions: [marked.questions[0], marked.questions[0]] }) }), null);
  assert.equal(selectAccessGrantsApproval({ pendingInteraction: pending({ questions: [{ id: 'other', options: [] }] }) }), null);
  assert.equal(selectAccessGrantsApproval({
    pendingInteraction: pending({
      questions: [{
        ...marked.questions[0],
        options: [{ label: 'Changed' }, ...marked.questions[0].options.slice(1)],
      }],
    }),
  }), null);
  assert.equal(selectAccessGrantsApproval({
    pendingInteraction: pending({
      questions: [{
        ...marked.questions[0],
        accessGrantsApproval: { ...marked.questions[0].accessGrantsApproval, kind: 'other' },
      }],
    }),
  }), null);
});
