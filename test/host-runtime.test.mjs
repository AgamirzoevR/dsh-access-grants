import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, chmodSync } from 'node:fs';
import { PolicyManager } from '../src/host/policy-manager.ts';
import { TenantStore } from '../src/host/tenant-store.ts';
import { AuditLog } from '../src/host/audit-log.ts';
import { Runtime, auditPolicyEvent } from '../src/host/runtime.ts';
import { resolveHostConfig } from '../src/host/config.ts';

function tempRoot() {
  return mkdtempSync(path.join(os.tmpdir(), 'dsh-grants-runtime-'));
}

function policyObject(overrides = {}) {
  return {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      { id: 'read-src', match: { tools: ['read'], paths: ['src/**'] }, action: 'allow' },
      {
        id: 'edit-ask',
        match: { tools: ['edit', 'write'], paths: ['src/**'] },
        action: 'ask',
        grant: { ttl: ['200ms', '15m', 'session'], maxTtl: '1h', maxUses: 2, subagents: true, scopes: ['call', 'rule'] },
      },
      { id: 'secrets-deny', match: { paths: ['**/.env'] }, action: 'deny' },
      {
        id: 'shell-ask',
        match: { tools: ['bash'] },
        action: 'ask',
        grant: { ttl: ['15m'], maxUses: 1, subagents: false, agents: ['main'] },
      },
      { id: 'mcp-echo', match: { tools: ['mcp.echo'] }, action: 'allow' },
    ],
    sessionProfiles: [
      { id: 'strict', rules: [{ ruleId: 'read-src', action: 'ask' }] },
    ],
    ...overrides,
  };
}

function header(sessionId, overrides = {}) {
  return {
    version: 4,
    id: sessionId,
    createdAt: 1,
    cwd: 'C:/workspace',
    isSeeded: false,
    ...overrides,
  };
}

function agentFor(sessionId, headerOverrides = {}) {
  const sessionHeader = header(sessionId, headerOverrides);
  return {
    id: sessionId,
    session: { id: sessionId, header: sessionHeader },
  };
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

function setup(overrides = {}) {
  const root = tempRoot();
  const workspace = path.join(root, 'workspace');
  const policyDir = path.join(root, 'policy');
  const dataDir = path.join(root, 'data');
  mkdirSync(workspace, { recursive: true });
  mkdirSync(policyDir, { recursive: true });
  const policyPath = path.join(policyDir, 'policy.json');
  let clock = overrides.clock ?? 1_000;
  const now = () => clock;
  const setClock = (value) => { clock = value; };
  const audit = new AuditLog({ filePath: path.join(dataDir, 'audit.jsonl'), now });
  const basePolicy = overrides.policy ?? policyObject();
  if (overrides.policyText !== undefined) {
    writeFileSync(policyPath, overrides.policyText, 'utf8');
  } else {
    writeFileSync(policyPath, JSON.stringify(basePolicy, null, 2), 'utf8');
  }
  const policy = new PolicyManager({
    policyPath,
    tenantId: 'acme',
    workspaceRoots: [workspace],
    allowPolicyEdit: overrides.allowPolicyEdit ?? true,
    autoReload: false,
    now,
    onEvent: (event) => auditPolicyEvent(audit, event),
  });
  if (overrides.skipPolicyLoad !== true) policy.loadInitial();
  const store = new TenantStore({ dataDir, tenantId: 'acme', now });
  if (overrides.skipStoreInit !== true) store.init();
  const headers = new Map();
  const config = resolveHostConfig({
    tenantId: 'acme',
    policyPath,
    dataDir,
    locale: overrides.locale ?? 'en',
    workspaceRoots: [workspace],
    askGraceMs: overrides.askGraceMs ?? 1000,
    expirySweepIntervalMs: 60000,
  }, { cwd: root, dshHome: path.join(root, 'dsh-home') });
  let answerer = overrides.answerer;
  let liveClient = overrides.liveClient ?? false;
  const calledNext = [];
  const runtime = new Runtime({
    config,
    policy,
    store,
    audit,
    now,
    headerOf: (sessionId) => headers.get(sessionId) ?? (overrides.headers?.[sessionId] ?? undefined),
    hasLiveClient: () => liveClient,
    askQuestions: () => answerer,
    ...overrides.runtimeOptions,
  });
  const next = () => {
    calledNext.push(true);
    return Promise.resolve({ kind: 'allow' });
  };
  const addHeader = (sessionHeader) => headers.set(sessionHeader.id, sessionHeader);
  const cleanup = () => {
    policy.dispose();
    rmSync(root, { recursive: true, force: true });
  };
  return {
    root, workspace, policyDir, policyPath, dataDir, policy, store, audit, runtime, now, setClock,
    next, calledNext, addHeader, cleanup,
    setAnswerer: (value) => { answerer = value; },
    setLiveClient: (value) => { liveClient = value; },
  };
}

function answerWith(selector) {
  return {
    async ask(request) {
      const question = request.questions[0];
      const label = typeof selector === 'function' ? selector(question) : selector;
      return { answers: [{ id: question.id, selected: [label] }] };
    },
  };
}

function labelByText(question, text) {
  const option = question.options.find(item => item.label.includes(text));
  assert.notEqual(option, undefined, `no option containing "${text}" in ${JSON.stringify(question.options)}`);
  return option.label;
}

function grantFromStore(store, sessionId) {
  return store.getGrants(sessionId)[0];
}

test('pre-execute allow rule delegates to next and guard accepts without consuming', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    const exec = execFor(agent, 'read', { file_path: 'src/app.ts' });
    const decision = await env.runtime.preExecute(exec, env.next);
    assert.equal(decision.kind, 'allow');
    assert.equal(env.calledNext.length, 1);
    assert.equal(env.runtime.guard(exec), undefined);
    assert.equal(env.store.getGrants('s-1').length, 0);
    const entries = env.audit.readRecent(50).entries;
    assert.ok(entries.some(entry => entry.type === 'decision' && entry.action === 'allow' && entry.reasonCode === 'rule_allow'));
  } finally {
    env.cleanup();
  }
});

test('pre-execute deny rules, deny-invariants, missing identity and unknown tools fail closed', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    const denied = await env.runtime.preExecute(execFor(agent, 'read', { file_path: 'src/.env' }), env.next);
    assert.equal(denied.kind, 'deny');
    assert.equal(env.calledNext.length, 0);
    assert.equal(denied.info?.code, 'ACCESS_GRANTS_DENIED');
    assert.match(denied.reason, /rule_deny|ACCESS_GRANTS_DENIED/);

    const noAgent = await env.runtime.preExecute(execFor(undefined, 'read', { file_path: 'src/a.ts' }), env.next);
    assert.equal(noAgent.kind, 'deny');
    assert.equal(noAgent.info?.code, 'IDENTITY_UNAVAILABLE');

    const unknown = await env.runtime.preExecute(execFor(agent, 'mcp.other', {}), env.next);
    assert.equal(unknown.kind, 'deny');
    assert.equal(unknown.info?.code, 'ACCESS_GRANTS_DENIED');

    const guardDenied = env.runtime.guard(execFor(agent, 'read', { file_path: 'src/.env' }));
    assert.equal(typeof guardDenied, 'string');
    assert.match(guardDenied, /ACCESS_GRANTS_DENIED/);

    const badHeaderAgent = {
      id: 's-bad-header',
      session: {
        id: 's-bad-header',
        header: { version: 4, id: 's-bad-header', createdAt: 1, isSeeded: 'no', cwd: 'C:/workspace' },
      },
    };
    const badHeader = await env.runtime.preExecute(execFor(badHeaderAgent, 'read', { file_path: 'src/a.ts' }), env.next);
    assert.equal(badHeader.kind, 'deny');
    assert.equal(badHeader.info?.code, 'IDENTITY_UNAVAILABLE');
  } finally {
    env.cleanup();
  }
});

test('ask approval creates a bounded call grant that guard consumes atomically', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    let seenQuestion;
    env.setAnswerer(answerWith(question => {
      seenQuestion = question;
      return labelByText(question, 'Allow for 15 minutes');
    }));
    const exec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'call-1');
    const decision = await env.runtime.preExecute(exec, env.next);
    assert.equal(decision.kind, 'allow');
    assert.equal(env.calledNext.length, 1);
    assert.equal(seenQuestion.options.length, 5);
    assert.ok(seenQuestion.options.some(option => option.label === 'Deny'));
    assert.ok(seenQuestion.options.some(option => option.label === 'Allow once'));
    assert.ok(seenQuestion.options.some(option => option.label.includes('200 ms')));
    assert.ok(seenQuestion.options.some(option => option.label.includes('15 minutes')));
    assert.ok(seenQuestion.options.some(option => option.label.includes('end of session')));
    assert.equal(seenQuestion.intent, undefined);

    const grant = grantFromStore(env.store, 's-1');
    assert.equal(grant.ruleId, 'edit-ask');
    assert.equal(grant.ttl, '15m');
    assert.equal(grant.scope, 'call');
    assert.equal(grant.maxUses, 2);
    assert.equal(grant.usesUsed, 0);
    assert.equal(grant.source, 'approval');
    assert.equal(grant.policyHash, env.policy.getState().hash);
    assert.deepEqual(grant.capability, { tool: 'edit', effect: 'write', paths: ['src/app.ts'] });

    assert.equal(env.runtime.guard(exec), undefined);
    assert.equal(grantFromStore(env.store, 's-1').usesUsed, 1);

    // Second call within TTL and uses reuses the grant without asking.
    env.setAnswerer(undefined);
    const second = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'call-2');
    assert.equal((await env.runtime.preExecute(second, env.next)).kind, 'allow');
    assert.equal(env.runtime.guard(second), undefined);
    assert.equal(grantFromStore(env.store, 's-1').usesUsed, 2);

    // Third call exhausts the grant and goes back to the card.
    let asked = false;
    env.setAnswerer(answerWith(question => {
      asked = true;
      return labelByText(question, 'Deny');
    }));
    const third = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'call-3'), env.next);
    assert.equal(asked, true);
    assert.equal(third.kind, 'deny');
    assert.equal(third.info?.code, 'APPROVAL_DENIED');
    const entries = env.audit.readRecent(200).entries;
    assert.ok(entries.some(entry => entry.type === 'grant_issued'));
    assert.ok(entries.some(entry => entry.type === 'grant_used' && entry.remainingUses === 1));
    assert.ok(entries.some(entry => entry.type === 'approval'));
  } finally {
    env.cleanup();
  }
});

test('one-time approval is valid only for the approved call and never creates a grant', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer(answerWith(question => labelByText(question, 'Allow once')));
    const exec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'call-once');
    assert.equal((await env.runtime.preExecute(exec, env.next)).kind, 'allow');
    assert.equal(env.store.getGrants('s-1').length, 0);
    assert.equal(env.runtime.guard(exec), undefined);
    // Marker is single-use; repeating guard without a new pre-execute fails.
    const again = env.runtime.guard(exec);
    assert.equal(typeof again, 'string');
    assert.match(again, /APPROVAL_NOT_COMPLETED/);
    // Another call asks again.
    let asked = 0;
    env.setAnswerer(answerWith(question => {
      asked += 1;
      return labelByText(question, 'Deny');
    }));
    const denied = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'call-other'), env.next);
    assert.equal(asked, 1);
    assert.equal(denied.kind, 'deny');
  } finally {
    env.cleanup();
  }
});

test('approval deny, invalid answer, provider error, subagent and no answerer all fail closed', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);

    env.setAnswerer(answerWith(question => labelByText(question, 'Deny')));
    const denied = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'c1'), env.next);
    assert.equal(denied.kind, 'deny');
    assert.equal(denied.info?.code, 'APPROVAL_DENIED');
    assert.equal(env.store.getGrants('s-1').length, 0);

    env.setAnswerer({
      async ask(request) {
        return { answers: [{ id: request.questions[0].id, selected: ['Not an option'] }] };
      },
    });
    const invalid = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'c2'), env.next);
    assert.equal(invalid.kind, 'deny');
    assert.equal(invalid.info?.code, 'APPROVAL_INVALID_ANSWER');

    env.setAnswerer({
      async ask() {
        const error = new Error('no answerer');
        error.code = 'NO_PROVIDER';
        throw error;
      },
    });
    const providerError = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'c3'), env.next);
    assert.equal(providerError.kind, 'deny');
    assert.equal(providerError.info?.code, 'APPROVAL_UNAVAILABLE');
    const providerAudit = env.audit.readRecent(100).entries.filter(entry => entry.type === 'decision');
    assert.ok(providerAudit.some(entry => entry.action === 'deny' && entry.code === 'APPROVAL_UNAVAILABLE'));

    env.setAnswerer(undefined);
    const unavailable = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'c4'), env.next);
    assert.equal(unavailable.kind, 'deny');
    assert.equal(unavailable.info?.code, 'APPROVAL_UNAVAILABLE');

    const child = agentFor('s-child', { origin: 'subagent', parentSession: 's-1' });
    env.addHeader(child.session.header);
    let called = false;
    env.setAnswerer({
      async ask() {
        called = true;
        throw new Error('must not be called');
      },
    });
    const childDenied = await env.runtime.preExecute(execFor(child, 'edit', { file_path: 'src/app.ts' }, 'c5'), env.next);
    assert.equal(called, false);
    assert.equal(childDenied.kind, 'deny');
    assert.equal(childDenied.info?.code, 'DELEGATED_CALLER');
  } finally {
    env.cleanup();
  }
});

test('approval question carries plugin metadata with offered options and safe default', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    let captured
    env.setAnswerer({
      async ask(request) {
        captured = request.questions[0];
        return { answers: [{ id: captured.id, selected: [labelByText(captured, 'Allow once')] }] };
      },
    });
    const decision = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'meta-1'), env.next);
    assert.equal(decision.kind, 'allow');
    assert.equal(captured.id, 'access-grants:approval');
    assert.deepEqual(captured.accessGrantsApproval, {
      version: 1,
      kind: 'access-grants-approval',
      tool: 'edit',
      effect: 'write',
      paths: ['src/app.ts'],
      ruleId: 'edit-ask',
      options: [
        { kind: 'deny', label: 'Deny' },
        { kind: 'once', label: 'Allow once' },
        { kind: 'ttl', ttl: '200ms', label: 'Allow for 200 ms' },
        { kind: 'ttl', ttl: '15m', label: 'Allow for 15 minutes' },
        { kind: 'ttl', ttl: 'session', label: 'Allow until end of session' },
      ],
    });
    assert.deepEqual(captured.options.map(option => option.label), captured.accessGrantsApproval.options.map(option => option.label));

    // The rule bounds are the only source of grant options; defaultAction ask has none.
    const noGrantAgent = agentFor('s-2');
    env.addHeader(noGrantAgent.session.header);
    env.policy.save(JSON.stringify({ ...policyObject(), defaultAction: 'ask' }, null, 2));
    env.policy.reload('reload');
    let noGrantQuestion
    env.setAnswerer({
      async ask(request) {
        noGrantQuestion = request.questions[0];
        return { answers: [{ id: noGrantQuestion.id, selected: [labelByText(noGrantQuestion, 'Deny')] }] };
      },
    });
    const noGrantDecision = await env.runtime.preExecute(
      execFor(noGrantAgent, 'read', { file_path: 'other/notes.ts' }, 'meta-2'),
      env.next,
    );
    assert.equal(noGrantDecision.kind, 'deny');
    assert.equal(noGrantQuestion.accessGrantsApproval.ruleId, null);
    assert.deepEqual(noGrantQuestion.accessGrantsApproval.options.map(option => option.kind), ['deny', 'once']);
  } finally {
    env.cleanup();
  }
});

test('ASK_CANCELLED from the approval card maps to fail-closed APPROVAL_ABORTED', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer({
      async ask() {
        const error = new Error('cancelled');
        error.code = 'ASK_CANCELLED';
        throw error;
      },
    });
    const decision = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'cancel-1'), env.next);
    assert.equal(decision.kind, 'deny');
    assert.equal(decision.info?.code, 'APPROVAL_ABORTED');
    assert.equal(env.store.getGrants('s-1').length, 0);
  } finally {
    env.cleanup();
  }
});

test('askGraceMs 0 without a live owner client denies ask immediately', async () => {
  const env = setup({ askGraceMs: 0, liveClient: false });
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer({
      ask() {
        return new Promise(() => {});
      },
    });
    const started = Date.now();
    const decision = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'zero'), env.next);
    const elapsed = Date.now() - started;
    assert.equal(decision.kind, 'deny');
    assert.equal(decision.info?.code, 'APPROVAL_ABORTED');
    assert.ok(elapsed < 200, `expected immediate fail-closed deny, took ${elapsed}ms`);
    const decisions = env.audit.readRecent(50).entries.filter(entry => entry.type === 'decision' && entry.phase === 'pre-execute');
    assert.ok(decisions.some(entry => entry.action === 'deny' && entry.code === 'APPROVAL_ABORTED'));
  } finally {
    env.cleanup();
  }
});

test('next() failure after allow is audited as deny rather than leaving an allow record', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    const failingNext = async () => { throw new Error('downstream failed') };
    const decision = await env.runtime.preExecute(execFor(agent, 'read', { file_path: 'src/a.ts' }, 'next-fail'), failingNext);
    assert.equal(decision.kind, 'deny');
    assert.equal(decision.info?.code, 'ACCESS_GRANTS_INTERNAL');
    const decisions = env.audit.readRecent(50).entries.filter(entry => entry.type === 'decision');
    const last = decisions.at(-1);
    assert.equal(last.action, 'deny');
    assert.equal(last.code, 'ACCESS_GRANTS_INTERNAL');
  } finally {
    env.cleanup();
  }
});

test('headless without owner client and without answerer denies ask quickly', async () => {
  const env = setup({ askGraceMs: 25, liveClient: false });
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer({
      ask(request) {
        return new Promise((_resolve, reject) => {
          request.signal?.addEventListener('abort', () => {
            const error = new Error('aborted');
            error.code = 'ASK_ABORTED';
            reject(error);
          }, { once: true });
        });
      },
    });
    const started = Date.now();
    const decision = await env.runtime.preExecute(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'slow'), env.next);
    const elapsed = Date.now() - started;
    assert.equal(decision.kind, 'deny');
    assert.ok(elapsed < 800, `expected quick fail-closed deny, took ${elapsed}ms`);
    assert.equal(decision.info?.code, 'APPROVAL_ABORTED');
  } finally {
    env.cleanup();
  }
});

test('grants expire by wall clock, cleanup removes them and guard rechecks after expiry', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer(answerWith(question => labelByText(question, '200 ms')));
    const exec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'ttl-1');
    assert.equal((await env.runtime.preExecute(exec, env.next)).kind, 'allow');
    const grant = grantFromStore(env.store, 's-1');
    assert.equal(grant.ttl, '200ms');
    assert.equal(grant.expiresAt, 1200);
    assert.equal(env.runtime.guard(exec), undefined);

    env.setClock(1200);
    env.setAnswerer(answerWith(question => labelByText(question, 'Deny')));
    const expiredCall = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'ttl-2');
    const denied = await env.runtime.preExecute(expiredCall, env.next);
    assert.equal(denied.kind, 'deny');
    assert.equal(denied.info?.code, 'APPROVAL_DENIED');

    const guardExpired = env.runtime.guard(execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'ttl-3'));
    assert.equal(typeof guardExpired, 'string');

    const cleanup = env.runtime.cleanupExpired();
    assert.equal(cleanup.ok, true);
    assert.equal(cleanup.removed.length, 1);
    assert.equal(env.store.getGrants('s-1').length, 0);
    const entries = env.audit.readRecent(200).entries;
    assert.ok(entries.some(entry => entry.type === 'grant_expired' && entry.grantId === grant.id));
  } finally {
    env.cleanup();
  }
});

test('grants survive a restart on the same store and remain scoped to their session', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer(answerWith(question => labelByText(question, 'end of session')));
    const exec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'persist-1');
    assert.equal((await env.runtime.preExecute(exec, env.next)).kind, 'allow');
    const grant = grantFromStore(env.store, 's-1');
    assert.equal(grant.ttl, 'session');
    assert.equal(grant.expiresAt, null);

    const store2 = new TenantStore({ dataDir: env.dataDir, tenantId: 'acme', now: () => 5000 });
    assert.equal(store2.init().ok, true);
    const audit2 = new AuditLog({ filePath: path.join(env.dataDir, 'audit.jsonl'), now: () => 5000 });
    const runtime2 = new Runtime({
      config: resolveHostConfig({
        tenantId: 'acme', policyPath: env.policyPath, dataDir: env.dataDir, workspaceRoots: [env.workspace],
      }, { cwd: env.root, dshHome: path.join(env.root, 'dsh-home') }),
      policy: env.policy,
      store: store2,
      audit: audit2,
      now: () => 5000,
      headerOf: () => agent.session.header,
      hasLiveClient: () => false,
      askQuestions: () => undefined,
    });
    const resumedExec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'persist-2');
    const decision = await runtime2.preExecute(resumedExec, env.next);
    assert.equal(decision.kind, 'allow');
    assert.equal(runtime2.guard(resumedExec), undefined);
    assert.equal(store2.getGrants('s-1')[0].usesUsed, 1);

    // A fork (no subagent origin) is a clean sheet.
    const fork = agentFor('s-fork', { parentSession: 's-1' });
    env.addHeader(fork.session.header);
    const forkDecision = await runtime2.preExecute(execFor(fork, 'edit', { file_path: 'src/app.ts' }, 'persist-3'), env.next);
    assert.equal(forkDecision.kind, 'deny');
    assert.equal(forkDecision.info?.code, 'APPROVAL_UNAVAILABLE');
  } finally {
    env.cleanup();
  }
});

test('subagents inherit parent grants only when the rule permits and cannot extend or ask', async () => {
  const env = setup();
  try {
    const rootAgent = agentFor('s-root');
    const childAgent = agentFor('s-child', { origin: 'subagent', parentSession: 's-root' });
    env.addHeader(rootAgent.session.header);
    env.addHeader(childAgent.session.header);

    env.setAnswerer(answerWith(question => labelByText(question, 'Allow for 15 minutes')));
    const rootExec = execFor(rootAgent, 'edit', { file_path: 'src/shared.ts' }, 'sub-root');
    assert.equal((await env.runtime.preExecute(rootExec, env.next)).kind, 'allow');
    assert.equal(env.runtime.guard(rootExec), undefined);

    const childExec = execFor(childAgent, 'edit', { file_path: 'src/shared.ts' }, 'sub-child');
    assert.equal((await env.runtime.preExecute(childExec, env.next)).kind, 'allow');
    assert.equal(env.runtime.guard(childExec), undefined);
    assert.equal(grantFromStore(env.store, 's-root').usesUsed, 2);

    // Narrowing/rejection: a grant on src/shared.ts does not cover src/other.ts.
    env.setAnswerer(undefined);
    const widened = await env.runtime.preExecute(
      execFor(childAgent, 'edit', { file_path: 'src/other.ts' }, 'sub-wide'),
      env.next,
    );
    assert.equal(widened.kind, 'deny');
    assert.equal(widened.info?.code, 'DELEGATED_CALLER');

    // shell-ask forbids subagents; even with a root grant, the child cannot ask.
  } finally {
    env.cleanup();
  }
});

test('subagent inheritance is denied when rule.grant.subagents is false', async () => {
  const env = setup();
  try {
    const rootAgent = agentFor('s-root');
    const childAgent = agentFor('s-child', { origin: 'subagent', parentSession: 's-root' });
    env.addHeader(rootAgent.session.header);
    env.addHeader(childAgent.session.header);
    const issued = env.runtime.issueGrant({
      sessionId: 's-root',
      ruleId: 'shell-ask',
      ttl: '15m',
      capability: { tool: 'bash', effect: 'execute', paths: [] },
    });
    assert.equal(issued.ok, true);
    // The parent grant is still active; the child must still not inherit it.
    env.setAnswerer(undefined);
    const childExec = await env.runtime.preExecute(execFor(childAgent, 'bash', { command: 'echo hi' }, 'bash-child'), env.next);
    assert.equal(childExec.kind, 'deny');
    assert.equal(childExec.info?.code, 'DELEGATED_CALLER');
    assert.equal(env.store.getGrants('s-root')[0].usesUsed, 0);
    // The root still uses the grant normally.
    const rootExec = execFor(rootAgent, 'bash', { command: 'echo hi' }, 'bash-root');
    assert.equal((await env.runtime.preExecute(rootExec, env.next)).kind, 'allow');
    assert.equal(env.runtime.guard(rootExec), undefined);
    assert.equal(env.store.getGrants('s-root')[0].usesUsed, 1);
  } finally {
    env.cleanup();
  }
});

test('admin grant lifecycle: issue, revoke, revoke all, validation and audit', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    const bad = env.runtime.issueGrant({ sessionId: 's-1', ruleId: 'read-src', ttl: '15m', capability: { tool: 'read', effect: 'read', paths: ['src/a.ts'] } });
    assert.equal(bad.ok, false);
    const badScope = env.runtime.issueGrant({ sessionId: 's-1', ruleId: 'edit-ask', ttl: '15m', capability: { tool: 'edit', effect: 'write', paths: [] } });
    assert.equal(badScope.ok, false);
    const badTtl = env.runtime.issueGrant({ sessionId: 's-1', ruleId: 'edit-ask', ttl: '30m', capability: { tool: 'edit', effect: 'write', paths: ['src/a.ts'] } });
    assert.equal(badTtl.ok, false);
    const issued = env.runtime.issueGrant({
      sessionId: 's-1',
      ruleId: 'edit-ask',
      ttl: '15m',
      scope: 'rule',
      maxUses: 1,
      capability: { tool: 'edit', effect: 'write', paths: ['src/a.ts'] },
    });
    assert.equal(issued.ok, true);
    const grant = issued.grant;
    assert.equal(grant.source, 'admin');
    assert.equal(grant.issuedBy, 'owner');
    assert.equal(grant.scope, 'rule');
    assert.equal(grant.maxUses, 1);
    assert.equal(grant.usesUsed, 0);

    // Rule-scoped grant covers another path matched by the rule.
    env.setAnswerer(undefined);
    const call = execFor(agent, 'edit', { file_path: 'src/other.ts' }, 'admin-use');
    assert.equal((await env.runtime.preExecute(call, env.next)).kind, 'allow');
    assert.equal(env.runtime.guard(call), undefined);

    const revoked = env.runtime.revokeGrant({ sessionId: 's-1', grantId: grant.id, reason: 'test' });
    assert.equal(revoked.ok, true);
    assert.equal(revoked.grant.revoked, true);
    const missing = env.runtime.revokeGrant({ sessionId: 's-1', grantId: 'missing' });
    assert.equal(missing.ok, false);
    const badWire = env.runtime.revokeGrant({ sessionId: 's-1', grantId: 'x', extra: true });
    assert.equal(badWire.ok, false);

    env.runtime.issueGrant({ sessionId: 's-1', ruleId: 'edit-ask', ttl: 'session', capability: { tool: 'edit', effect: 'write', paths: ['src/a.ts'] } });
    env.runtime.issueGrant({ sessionId: 's-1', ruleId: 'edit-ask', ttl: '15m', capability: { tool: 'edit', effect: 'write', paths: ['src/b.ts'] } });
    const all = env.runtime.revokeAll({ sessionId: 's-1', reason: 'cleanup' });
    assert.equal(all.ok, true);
    assert.equal(all.grants.length, 2);
    assert.ok(env.store.getGrants('s-1').every(item => item.revoked));
    assert.ok(env.audit.readRecent(200).entries.some(entry => entry.type === 'grant_revoked'));
  } finally {
    env.cleanup();
  }
});

test('session settings tighten within policy, fail closed on invalid settings and inherit to subagents', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    const child = agentFor('s-child', { origin: 'subagent', parentSession: 's-1' });
    env.addHeader(agent.session.header);
    env.addHeader(child.session.header);
    const invalid = env.runtime.setSessionSettings({ sessionId: 's-1', settings: { profileId: 'missing' } });
    assert.equal(invalid.ok, false);
    const loosening = env.runtime.setSessionSettings({
      sessionId: 's-1',
      settings: { tightenings: [{ ruleId: 'read-src', action: 'deny' }, { ruleId: 'edit-ask', action: 'allow' }] },
    });
    assert.equal(loosening.ok, false);
    const set = env.runtime.setSessionSettings({ sessionId: 's-1', settings: { profileId: 'strict' } });
    assert.equal(set.ok, true);
    assert.equal(set.settings.profileId, 'strict');
    assert.deepEqual(env.store.getSettings('s-1'), { sessionId: 's-1', profileId: 'strict' });

    env.setAnswerer(answerWith(question => labelByText(question, 'Deny')));
    const readRoot = await env.runtime.preExecute(execFor(agent, 'read', { file_path: 'src/a.ts' }, 'set-1'), env.next);
    assert.equal(readRoot.kind, 'deny');
    const readChild = await env.runtime.preExecute(execFor(child, 'read', { file_path: 'src/a.ts' }, 'set-2'), env.next);
    assert.equal(readChild.kind, 'deny');
    assert.equal(readChild.info?.code, 'DELEGATED_CALLER');

    const cleared = env.runtime.setSessionSettings({ sessionId: 's-1', settings: null });
    assert.equal(cleared.ok, true);
    assert.equal(env.store.getSettings('s-1'), undefined);
    const allowed = await env.runtime.preExecute(execFor(agent, 'read', { file_path: 'src/a.ts' }, 'set-3'), env.next);
    assert.equal(allowed.kind, 'allow');
  } finally {
    env.cleanup();
  }
});

test('policy reload failure keeps the last valid policy and runtime fails closed when policy path is in the session workspace', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    writeFileSync(env.policyPath, '{broken', 'utf8');
    assert.equal(env.policy.reload().ok, false);
    assert.equal(env.policy.getState().error.code, 'policy.invalid_json');
    assert.equal((await env.runtime.preExecute(execFor(agent, 'read', { file_path: 'src/a.ts' }), env.next)).kind, 'allow');

    const inWorkspace = setup();
    try {
      const insideAgent = agentFor('s-inside', { cwd: inWorkspace.policyDir });
      inWorkspace.addHeader(insideAgent.session.header);
      const denied = await inWorkspace.runtime.preExecute(execFor(insideAgent, 'read', { file_path: 'src/a.ts' }), inWorkspace.next);
      assert.equal(denied.kind, 'deny');
      assert.equal(denied.info?.code, 'POLICY_IN_WORKSPACE');
    } finally {
      inWorkspace.cleanup();
    }
  } finally {
    env.cleanup();
  }
});

test('audit write failure and corrupt storage never turn into allow', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    // Replace audit with one whose path is a directory so appends fail.
    const auditDir = path.join(env.root, 'audit-dir');
    mkdirSync(auditDir);
    const brokenAudit = new AuditLog({ filePath: auditDir });
    const brokenRuntime = new Runtime({
      config: resolveHostConfig({
        tenantId: 'acme', policyPath: env.policyPath, dataDir: env.dataDir, workspaceRoots: [env.workspace],
      }, { cwd: env.root, dshHome: path.join(env.root, 'dsh-home') }),
      policy: env.policy,
      store: env.store,
      audit: brokenAudit,
      now: env.now,
      headerOf: () => agent.session.header,
      hasLiveClient: () => false,
      askQuestions: () => answerWith(q => labelByText(q, 'Allow once')),
    });
    const denied = await brokenRuntime.preExecute(execFor(agent, 'read', { file_path: 'src/a.ts' }), env.next);
    assert.equal(denied.kind, 'deny');
    assert.equal(denied.info?.code, 'AUDIT_WRITE_FAILED');
    assert.notEqual(brokenAudit.lastError(), null);
    assert.notEqual(brokenRuntime.snapshot('s-1').errors.audit, null);
  } finally {
    env.cleanup();
  }

  const corrupt = setup({ skipStoreInit: true });
  try {
    mkdirSync(corrupt.dataDir, { recursive: true });
    writeFileSync(path.join(corrupt.dataDir, 'state.json'), '{bad', 'utf8');
    assert.equal(corrupt.store.init().ok, false);
    const agent = agentFor('s-1');
    corrupt.addHeader(agent.session.header);
    const denied = await corrupt.runtime.preExecute(execFor(agent, 'read', { file_path: 'src/a.ts' }), corrupt.next);
    assert.equal(denied.kind, 'deny');
    assert.equal(denied.info?.code, 'STORAGE_CORRUPT');
    assert.equal(corrupt.runtime.snapshot('s-1').errors.storage.code, 'storage_corrupt');
  } finally {
    corrupt.cleanup();
  }
});

test('cold parent headers resolve subagent lineage in pre-execute and cache for guard', async () => {
  const rootHeader = header('s-root');
  const childHeader = header('s-child', { origin: 'subagent', parentSession: 's-root' });
  const headers = new Map([['s-child', childHeader]]);
  const coldHeaders = new Map([['s-root', rootHeader]]);
  const coldCalls = [];
  const env = setup({
    runtimeOptions: {
      headerOf: (sessionId) => headers.get(sessionId),
      coldHeaderOf: async (sessionId) => {
        coldCalls.push(sessionId);
        return coldHeaders.get(sessionId);
      },
      rememberHeader: (value) => { headers.set(value.id, value); },
      hasLiveClient: () => false,
      askQuestions: () => undefined,
    },
  });
  try {
    const issued = env.runtime.issueGrant({
      sessionId: 's-root',
      ruleId: 'edit-ask',
      ttl: '15m',
      capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    });
    assert.equal(issued.ok, true);
    const childAgent = agentFor('s-child', { origin: 'subagent', parentSession: 's-root' });
    const exec = execFor(childAgent, 'edit', { file_path: 'src/app.ts' }, 'cold-1');
    const decision = await env.runtime.preExecute(exec, env.next);
    assert.equal(decision.kind, 'allow');
    assert.deepEqual(coldCalls, ['s-root']);
    assert.equal(headers.has('s-root'), true);
    assert.equal(env.runtime.guard(exec), undefined);
    assert.equal(env.store.getGrants('s-root')[0].usesUsed, 1);
  } finally {
    env.cleanup();
  }
});

test('pre-execute refreshes the clock after an asynchronous cold-header lookup', async () => {
  const rootHeader = header('s-root');
  const childHeader = header('s-child', { origin: 'subagent', parentSession: 's-root' });
  const headers = new Map([['s-child', childHeader]]);
  let clockShift = null;
  const env = setup({
    runtimeOptions: {
      headerOf: (sessionId) => headers.get(sessionId),
      coldHeaderOf: async (sessionId) => {
        if (clockShift) clockShift();
        return sessionId === 's-root' ? rootHeader : undefined;
      },
      rememberHeader: (value) => { headers.set(value.id, value); },
      hasLiveClient: () => false,
      askQuestions: () => undefined,
    },
  });
  try {
    const issued = env.runtime.issueGrant({
      sessionId: 's-root',
      ruleId: 'edit-ask',
      ttl: '200ms',
      capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    });
    assert.equal(issued.ok, true);
    clockShift = () => { env.setClock(1200); };
    const childAgent = agentFor('s-child', { origin: 'subagent', parentSession: 's-root' });
    const exec = execFor(childAgent, 'edit', { file_path: 'src/app.ts' }, 'cold-clock');
    const decision = await env.runtime.preExecute(exec, env.next);
    assert.equal(decision.kind, 'deny');
    assert.equal(decision.info?.code, 'DELEGATED_CALLER');
    assert.equal(env.store.getGrants('s-root')[0].usesUsed, 0);
  } finally {
    env.cleanup();
  }
});

test('snapshot exposes policy, session grants with status, settings and errors; audit is readable', () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.runtime.issueGrant({
      sessionId: 's-1',
      ruleId: 'edit-ask',
      ttl: '15m',
      capability: { tool: 'edit', effect: 'write', paths: ['src/a.ts'] },
    });
    env.runtime.setSessionSettings({ sessionId: 's-1', settings: { profileId: 'strict' } });
    const snap = env.runtime.snapshot('s-1');
    assert.equal(snap.plugin, 'dsh-access-grants');
    assert.equal(snap.tenantId, 'acme');
    assert.equal(snap.policy.ok, true);
    assert.equal(snap.policy.hash, env.policy.getState().hash);
    assert.equal(snap.policy.error, null);
    assert.equal(snap.grants.length, 1);
    assert.equal(snap.grants[0].status, 'active');
    assert.equal(snap.grants[0].remainingUses, 2);
    assert.equal(snap.settings.profileId, 'strict');
    assert.equal(snap.errors.policy, null);
    assert.equal(snap.errors.storage, null);
    const audit = env.runtime.listAudit(10);
    assert.equal(audit.ok, true);
    assert.ok(audit.entries.length > 0);
    assert.equal(env.runtime.listAudit(0).ok, false);
    // Policy save validation via runtime returns manager result and audits.
    const validText = JSON.stringify(policyObject({ defaultAction: 'deny' }));
    assert.equal(env.runtime.validatePolicy(validText).ok, true);
    const invalidValidation = env.runtime.validatePolicy('{broken');
    assert.equal(invalidValidation.ok, false);
    assert.equal(invalidValidation.error.code, 'policy.invalid_json');
    const saved = env.runtime.savePolicy(validText);
    assert.equal(saved.ok, true);
    assert.equal(env.runtime.reloadPolicy().ok, true);
  } finally {
    env.cleanup();
  }
});

test('approval abort race: a late allow answer after grace expiry is rejected', async () => {
  const env = setup({ askGraceMs: 25, liveClient: false });
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer({
      ask(request) {
        return new Promise(resolve => {
          setTimeout(() => resolve({
            answers: [{ id: request.questions[0].id, selected: ['Allow once'] }],
          }), 80);
        });
      },
    });
    const exec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'race-grace');
    const decision = await env.runtime.preExecute(exec, env.next);
    assert.equal(decision.kind, 'deny');
    assert.equal(decision.info?.code, 'APPROVAL_ABORTED');
    assert.equal(env.calledNext.length, 0);
    assert.equal(env.store.getGrants('s-1').length, 0);
    assert.equal(typeof env.runtime.guard(exec), 'string');
    const decisions = env.audit.readRecent(100).entries.filter(entry => entry.type === 'decision');
    assert.ok(decisions.some(entry => entry.action === 'deny' && entry.code === 'APPROVAL_ABORTED'));
  } finally {
    env.cleanup();
  }
});

test('approval abort race: a late allow answer after the tool call is cancelled is rejected', async () => {
  const env = setup({ liveClient: true });
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer({
      ask(request) {
        return new Promise(resolve => {
          setTimeout(() => resolve({
            answers: [{ id: request.questions[0].id, selected: ['Allow once'] }],
          }), 70);
        });
      },
    });
    const controller = new AbortController();
    const exec = { ...execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'race-abort'), signal: controller.signal };
    setTimeout(() => { controller.abort(); }, 10);
    const decision = await env.runtime.preExecute(exec, env.next);
    assert.equal(decision.kind, 'deny');
    assert.equal(decision.info?.code, 'APPROVAL_ABORTED');
    assert.equal(env.calledNext.length, 0);
    assert.equal(env.store.getGrants('s-1').length, 0);
    assert.equal(typeof env.runtime.guard(exec), 'string');
  } finally {
    env.cleanup();
  }
});

test('approval rejects TTL choices when the policy changes while waiting for a human', async () => {
  let env;
  env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer({
      async ask(request) {
        const question = request.questions[0];
        const label = question.options.find(option => option.label.includes('15 minutes')).label;
        const base = policyObject();
        const saved = env.policy.save(JSON.stringify({
          ...base,
          rules: base.rules.filter(rule => rule.id !== 'edit-ask'),
        }, null, 2));
        assert.equal(saved.ok, true);
        return { answers: [{ id: question.id, selected: [label] }] };
      },
    });
    const decision = await env.runtime.preExecute(
      execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'policy-race'),
      env.next,
    );
    assert.equal(decision.kind, 'deny');
    assert.equal(decision.info?.code, 'APPROVAL_INVALID_OPTION');
    assert.equal(env.store.getGrants('s-1').length, 0);
    assert.equal(env.calledNext.length, 0);
  } finally {
    env.cleanup();
  }
});

test('approval rejects custom, multi-select, empty and foreign-question answers', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    const variants = [
      request => ({ answers: [{ id: request.questions[0].id, selected: ['Allow once'], custom: 'free text' }] }),
      request => ({ answers: [{ id: request.questions[0].id, selected: ['Deny', 'Allow once'] }] }),
      () => ({ answers: [] }),
      () => ({ answers: [{ id: 'unrelated-question', selected: ['Allow once'] }] }),
    ];
    for (const [index, makeAnswer] of variants.entries()) {
      env.setAnswerer({ async ask(request) { return makeAnswer(request); } });
      const decision = await env.runtime.preExecute(
        execFor(agent, 'edit', { file_path: 'src/app.ts' }, `malformed-${index}`),
        env.next,
      );
      assert.equal(decision.kind, 'deny', `variant ${index}`);
      assert.equal(decision.info?.code, 'APPROVAL_INVALID_ANSWER', `variant ${index}`);
    }
    assert.equal(env.store.getGrants('s-1').length, 0);
    assert.equal(env.calledNext.length, 0);
  } finally {
    env.cleanup();
  }
});

test('parallel calls cannot overspend a shared grant', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    const issued = env.runtime.issueGrant({
      sessionId: 's-1',
      ruleId: 'edit-ask',
      ttl: '15m',
      maxUses: 2,
      capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    });
    assert.equal(issued.ok, true);
    const execs = Array.from({ length: 8 }, (_, index) =>
      execFor(agent, 'edit', { file_path: 'src/app.ts' }, `parallel-${index}`));
    const decisions = await Promise.all(execs.map(exec => env.runtime.preExecute(exec, env.next)));
    assert.ok(decisions.every(decision => decision.kind === 'allow'));
    const guards = execs.map(exec => env.runtime.guard(exec));
    assert.equal(guards.filter(result => result === undefined).length, 2);
    assert.equal(guards.filter(result => typeof result === 'string').length, 6);
    assert.equal(env.store.getGrants('s-1')[0].usesUsed, 2);
    const usedEntries = env.audit.readRecent(500).entries.filter(entry => entry.type === 'grant_used');
    assert.equal(usedEntries.length, 2);
  } finally {
    env.cleanup();
  }
});

test('guard rechecks TTL expiry and revocation between pre-execute and execution', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    const ttlGrant = env.runtime.issueGrant({
      sessionId: 's-1',
      ruleId: 'edit-ask',
      ttl: '200ms',
      maxUses: 2,
      capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    });
    assert.equal(ttlGrant.ok, true);
    const ttlExec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'ttl-race');
    assert.equal((await env.runtime.preExecute(ttlExec, env.next)).kind, 'allow');
    env.setClock(1200);
    assert.equal(typeof env.runtime.guard(ttlExec), 'string');
    assert.equal(env.store.getGrants('s-1')[0].usesUsed, 0);

    env.setClock(2000);
    const revokeGrant = env.runtime.issueGrant({
      sessionId: 's-1',
      ruleId: 'edit-ask',
      ttl: '15m',
      maxUses: 2,
      capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    });
    assert.equal(revokeGrant.ok, true);
    const revokeExec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'revoke-race');
    assert.equal((await env.runtime.preExecute(revokeExec, env.next)).kind, 'allow');
    const revoked = env.runtime.revokeGrant({
      sessionId: 's-1',
      grantId: revokeGrant.grant.id,
      reason: 'race',
    });
    assert.equal(revoked.ok, true);
    assert.equal(typeof env.runtime.guard(revokeExec), 'string');
    assert.equal(env.store.getGrants('s-1').find(grant => grant.id === revokeGrant.grant.id).usesUsed, 0);
  } finally {
    env.cleanup();
  }
});

test('one-time approval marker is consumed exactly once by guard', async () => {
  const env = setup();
  try {
    const agent = agentFor('s-1');
    env.addHeader(agent.session.header);
    env.setAnswerer(answerWith(question => labelByText(question, 'Allow once')));
    const exec = execFor(agent, 'edit', { file_path: 'src/app.ts' }, 'once-race');
    assert.equal((await env.runtime.preExecute(exec, env.next)).kind, 'allow');
    const first = env.runtime.guard(exec);
    const second = env.runtime.guard(exec);
    assert.equal(first, undefined);
    assert.equal(typeof second, 'string');
    assert.match(second, /APPROVAL_NOT_COMPLETED/);
  } finally {
    env.cleanup();
  }
});

test('invalid header cwd, overlapping state dir and side/rewind origins fail closed', async () => {
  const env = setup();
  try {
    const relativeAgent = agentFor('s-rel', { cwd: 'relative/path' });
    env.addHeader(relativeAgent.session.header);
    const relative = await env.runtime.preExecute(
      execFor(relativeAgent, 'read', { file_path: 'src/a.ts' }, 'rel-cwd'),
      env.next,
    );
    assert.equal(relative.kind, 'deny');
    assert.equal(relative.info?.code, 'IDENTITY_UNAVAILABLE');

    const backslashAgent = agentFor('s-backslash', { cwd: '\\relative-drive-path' });
    env.addHeader(backslashAgent.session.header);
    const backslash = await env.runtime.preExecute(
      execFor(backslashAgent, 'read', { file_path: 'src/a.ts' }, 'backslash-cwd'),
      env.next,
    );
    assert.equal(backslash.kind, 'deny');
    assert.equal(backslash.info?.code, 'IDENTITY_UNAVAILABLE');

    const overlapping = agentFor('s-overlap', { cwd: env.dataDir });
    env.addHeader(overlapping.session.header);
    const overlap = await env.runtime.preExecute(
      execFor(overlapping, 'read', { file_path: 'src/a.ts' }, 'overlap'),
      env.next,
    );
    assert.equal(overlap.kind, 'deny');
    assert.equal(overlap.info?.code, 'STATE_IN_WORKSPACE');

    const rootAgent = agentFor('s-root');
    const sideAgent = agentFor('s-side', { origin: 'side', parentSession: 's-root' });
    env.addHeader(rootAgent.session.header);
    env.addHeader(sideAgent.session.header);
    const issued = env.runtime.issueGrant({
      sessionId: 's-root',
      ruleId: 'edit-ask',
      ttl: '15m',
      capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    });
    assert.equal(issued.ok, true);
    env.setAnswerer(undefined);
    const side = await env.runtime.preExecute(
      execFor(sideAgent, 'edit', { file_path: 'src/app.ts' }, 'side-1'),
      env.next,
    );
    assert.equal(side.kind, 'deny');
    assert.equal(side.info?.code, 'APPROVAL_UNAVAILABLE');
  } finally {
    env.cleanup();
  }
});
