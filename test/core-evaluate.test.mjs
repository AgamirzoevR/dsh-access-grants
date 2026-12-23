import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, validatePolicy, validateSessionSettings } from '../src/core/index.ts';

const TTL_15M = 15 * 60 * 1000;
const ISSUED_AT = 1000;
const NOW = ISSUED_AT + 1000;

const MAIN = { role: 'main', sessionId: 'root' };
const MAIN_LINEAGE = [{ sessionId: 'root' }];
const SUB = { role: 'subagent', sessionId: 'child' };
const SUB_LINEAGE = [
  { sessionId: 'child', origin: 'subagent', parentSession: 'root' },
  { sessionId: 'root' },
];

const GRANT_BOUNDS = {
  ttl: ['15m', '1h', 'session'],
  maxTtl: '8h',
  maxUses: 10,
  subagents: true,
  scopes: ['call', 'rule'],
};

const ALLOW_READ = {
  id: 'read-allow',
  match: { tools: ['read'], effects: ['read'], paths: ['src/**'] },
  action: 'allow',
};

const EDIT_ASK = {
  id: 'edit-ask',
  match: { tools: ['edit', 'write'], effects: ['write'], paths: ['src/**'] },
  action: 'ask',
  grant: GRANT_BOUNDS,
};

const DENY_ENV = {
  id: 'deny-env',
  match: { paths: ['**/.env'] },
  action: 'deny',
};

function makePolicy(rules, overrides = {}) {
  const result = validatePolicy({
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules,
    sessionProfiles: [],
    ...overrides,
  });
  assert.equal(result.ok, true, result.ok ? '' : JSON.stringify(result.errors, null, 2));
  return result.policy;
}

function makeGrant(overrides = {}) {
  const base = {
    id: 'g-1',
    tenantId: 'acme',
    sessionId: 'root',
    ruleId: 'edit-ask',
    policyHash: 'sha256:h1',
    scope: 'call',
    capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    ttl: '15m',
    issuedAt: ISSUED_AT,
    expiresAt: ISSUED_AT + TTL_15M,
    maxUses: 10,
    usesUsed: 0,
    source: 'approval',
    issuedBy: 'owner',
    revoked: false,
  };
  return { ...base, ...overrides };
}

function call(tool, effect, paths, agent = MAIN, lineage = MAIN_LINEAGE) {
  return { capability: { tool, effect, paths }, agent, lineage };
}

function evalCall(policy, request, grants = [], settings = undefined, now = NOW) {
  return evaluate(policy, request, grants, settings, now);
}

test('basic allow, default deny and explicit defaultAction', () => {
  const policy = makePolicy([ALLOW_READ]);

  const allowed = evalCall(policy, call('read', 'read', ['src/app.ts']));
  assert.equal(allowed.action, 'allow');
  assert.equal(allowed.source, 'rule');
  assert.equal(allowed.reason.code, 'rule_allow');
  assert.equal(allowed.ruleId, 'read-allow');
  assert.deepEqual(allowed.matchedRules, [
    { ruleId: 'read-allow', policyAction: 'allow', effectiveAction: 'allow', path: 'src/app.ts' },
  ]);
  assert.match(allowed.explanation, /read-allow/);

  const denied = evalCall(policy, call('read', 'read', ['docs/readme.md']));
  assert.equal(denied.action, 'deny');
  assert.equal(denied.source, 'default');
  assert.equal(denied.reason.code, 'default_deny');
  assert.equal(denied.ruleId, undefined);
  assert.deepEqual(denied.matchedRules, []);
  assert.match(denied.explanation, /default/i);

  const defaultAllow = makePolicy([], { defaultAction: 'allow' });
  const allowedByDefault = evalCall(defaultAllow, call('read', 'read', ['docs/readme.md']));
  assert.equal(allowedByDefault.action, 'allow');
  assert.equal(allowedByDefault.source, 'default');
  assert.equal(allowedByDefault.reason.code, 'default_allow');

  const defaultAsk = makePolicy([], { defaultAction: 'ask' });
  const askedByDefault = evalCall(defaultAsk, call('read', 'read', ['docs/a']));
  assert.equal(askedByDefault.action, 'ask');
  assert.equal(askedByDefault.source, 'default');
  assert.equal(askedByDefault.reason.code, 'default_ask');

  const allowOverridesDefault = makePolicy([ALLOW_READ], { defaultAction: 'deny' });
  assert.equal(evalCall(allowOverridesDefault, call('read', 'read', ['src/a.ts'])).action, 'allow');

  const askOverridesDefault = makePolicy([
    { id: 'ask-read', match: { tools: ['read'] }, action: 'ask' },
  ], { defaultAction: 'deny' });
  const askDecision = evalCall(askOverridesDefault, call('read', 'read', ['docs/a']));
  assert.equal(askDecision.action, 'ask');
  assert.equal(askDecision.source, 'rule');
  assert.equal(askDecision.reason.code, 'rule_ask');
  assert.equal(askDecision.ruleId, 'ask-read');
});

test('precedence deny > ask > allow is independent of rule order', () => {
  const rules = [
    { id: 'z-deny', match: { tools: ['read'] }, action: 'deny' },
    { id: 'a-deny', match: { tools: ['read'] }, action: 'deny' },
    { id: 'ask-read', match: { tools: ['read'] }, action: 'ask' },
    { id: 'allow-read', match: { tools: ['read'] }, action: 'allow' },
  ];
  const first = makePolicy(rules);
  const second = makePolicy([...rules].reverse());
  const request = call('read', 'read', ['src/a.ts']);

  const d1 = evalCall(first, request);
  const d2 = evalCall(second, request);
  assert.equal(d1.action, 'deny');
  assert.equal(d2.action, 'deny');
  assert.equal(d1.ruleId, 'a-deny');
  assert.equal(d2.ruleId, 'a-deny');
  assert.deepEqual(d1.matchedRules.map(item => item.ruleId), ['a-deny', 'allow-read', 'ask-read', 'z-deny']);
  assert.deepEqual(d1.matchedRules, d2.matchedRules);

  const askPolicy = makePolicy([
    { id: 'ask-read', match: { tools: ['read'] }, action: 'ask' },
    { id: 'allow-read', match: { tools: ['read'] }, action: 'allow' },
  ]);
  const asked = evalCall(askPolicy, request);
  assert.equal(asked.action, 'ask');
  assert.equal(asked.ruleId, 'ask-read');

  const allowPolicy = makePolicy([{ id: 'allow-read', match: { tools: ['read'] }, action: 'allow' }]);
  assert.equal(evalCall(allowPolicy, request).action, 'allow');
});

test('path selectors match each path separately and fail closed for uncovered paths', () => {
  const policy = makePolicy([ALLOW_READ, DENY_ENV, EDIT_ASK]);

  const envDenied = evalCall(policy, call('edit', 'write', ['src/a.ts', '.env']));
  assert.equal(envDenied.action, 'deny');
  assert.equal(envDenied.reason.code, 'rule_deny');
  assert.equal(envDenied.ruleId, 'deny-env');
  assert.equal(envDenied.matchedRules.some(item => item.ruleId === 'deny-env' && item.path === '.env'), true);

  const absoluteEnv = evalCall(policy, call('edit', 'write', ['src/a.ts', '/repo/.env']));
  assert.equal(absoluteEnv.action, 'deny');

  const uncovered = evalCall(policy, call('read', 'read', ['src/a.ts', 'docs/a.md']));
  assert.equal(uncovered.action, 'deny');
  assert.equal(uncovered.source, 'default');
  assert.equal(uncovered.reason.code, 'default_deny');
  assert.equal(uncovered.matchedRules.some(item => item.ruleId === 'read-allow' && item.path === 'src/a.ts'), true);

  const bothAllowed = evalCall(policy, call('read', 'read', ['src/a.ts', 'src/b.ts']));
  assert.equal(bothAllowed.action, 'allow');
  assert.equal(bothAllowed.ruleId, 'read-allow');
  assert.equal(bothAllowed.matchedRules.length, 2);

  const normalized = evalCall(policy, call('read', 'read', ['./src\\feature\\../a.ts']));
  assert.equal(normalized.action, 'allow');
  assert.equal(normalized.matchedRules[0].path, 'src/a.ts');

  const noPathsWithPathRule = evalCall(policy, call('read', 'read', []));
  assert.equal(noPathsWithPathRule.action, 'deny');
  assert.equal(noPathsWithPathRule.source, 'default');

  const baseRule = makePolicy([{ id: 'read-base', match: { tools: ['read'] }, action: 'allow' }]);
  const noPathsBase = evalCall(baseRule, call('read', 'read', []));
  assert.equal(noPathsBase.action, 'allow');
  assert.equal(noPathsBase.ruleId, 'read-base');
  assert.deepEqual(noPathsBase.matchedRules, [{ ruleId: 'read-base', policyAction: 'allow', effectiveAction: 'allow' }]);

  const allowAndAsk = makePolicy([
    { id: 'allow-read', match: { paths: ['src/**'] }, action: 'allow' },
    { id: 'ask-src', match: { paths: ['src/**'] }, action: 'ask' },
  ]);
  assert.equal(evalCall(allowAndAsk, call('read', 'read', ['src/a.ts'])).action, 'ask');
});

test('tools, effects, unknown effects and agents selectors', () => {
  const policy = makePolicy([
    { id: 'read-effect', match: { effects: ['read'] }, action: 'allow' },
    { id: 'mystery', match: { tools: ['mystery'] }, action: 'allow' },
    { id: 'main-only', match: { tools: ['edit'], agents: ['main'] }, action: 'allow' },
    { id: 'reviewer', match: { tools: ['review'], agents: ['preset:reviewer'] }, action: 'allow' },
  ]);

  assert.equal(evalCall(policy, call('any-tool', 'read', ['lib/a.ts'])).action, 'allow');
  assert.equal(evalCall(policy, call('any-tool', 'write', ['lib/a.ts'])).action, 'deny');
  assert.equal(evalCall(policy, call('any-tool', 'unknown', ['lib/a.ts'])).action, 'deny');
  assert.equal(evalCall(policy, call('mystery', 'unknown', ['lib/a.ts'])).action, 'allow');

  assert.equal(evalCall(policy, call('edit', 'write', ['src/a.ts'], MAIN, MAIN_LINEAGE)).action, 'allow');
  assert.equal(evalCall(policy, call('edit', 'write', ['src/a.ts'], SUB, SUB_LINEAGE)).action, 'deny');
  const unknownAgent = { role: 'unknown', sessionId: 'x' };
  assert.equal(evalCall(policy, call('edit', 'write', ['src/a.ts'], unknownAgent, [{ sessionId: 'x' }])).action, 'deny');

  const reviewerMain = { role: 'main', sessionId: 'root', preset: 'reviewer' };
  assert.equal(evalCall(policy, call('review', 'execute', ['src/a.ts'], reviewerMain, MAIN_LINEAGE)).action, 'allow');
  const reviewerSub = { role: 'subagent', sessionId: 'child', preset: 'reviewer' };
  assert.equal(evalCall(policy, call('review', 'execute', ['src/a.ts'], reviewerSub, SUB_LINEAGE)).action, 'allow');
  const otherPreset = { role: 'main', sessionId: 'root', preset: 'other' };
  assert.equal(evalCall(policy, call('review', 'execute', ['src/a.ts'], otherPreset, MAIN_LINEAGE)).action, 'deny');

  const globalAllow = makePolicy([{ id: 'global', match: { tools: ['read'] }, action: 'allow' }]);
  const unknownGlobal = evalCall(globalAllow, call('read', 'read', ['src/a.ts'], unknownAgent, [{ sessionId: 'x' }]));
  assert.equal(unknownGlobal.action, 'allow');
  assert.equal(unknownGlobal.ruleId, 'global');
});

test('unknown tool effect requires an explicit tool-name rule and never falls back to allow/ask', () => {
  const pathOnly = makePolicy([
    { id: 'path-allow', match: { paths: ['src/**'] }, action: 'allow' },
    { id: 'agents-allow', match: { agents: ['main'] }, action: 'allow' },
  ]);
  const unknownCall = call('mystery', 'unknown', ['src/a.ts']);
  const denied = evalCall(pathOnly, unknownCall);
  assert.equal(denied.action, 'deny');
  assert.equal(denied.source, 'default');
  assert.equal(denied.reason.code, 'default_deny');
  assert.deepEqual(denied.matchedRules, []);

  const defaultAllow = makePolicy([], { defaultAction: 'allow' });
  const defaultAllowDecision = evalCall(defaultAllow, unknownCall);
  assert.equal(defaultAllowDecision.action, 'deny');
  assert.equal(defaultAllowDecision.source, 'default');
  assert.equal(defaultAllowDecision.reason.code, 'default_deny');

  const defaultAsk = makePolicy([], { defaultAction: 'ask' });
  assert.equal(evalCall(defaultAsk, unknownCall).action, 'deny');
  assert.equal(evalCall(defaultAsk, unknownCall).reason.code, 'default_deny');

  const explicit = makePolicy([
    { id: 'mystery-allow', match: { tools: ['mystery'] }, action: 'allow' },
  ]);
  const allowed = evalCall(explicit, unknownCall);
  assert.equal(allowed.action, 'allow');
  assert.equal(allowed.source, 'rule');
  assert.equal(allowed.ruleId, 'mystery-allow');

  const explicitAsk = makePolicy([
    {
      id: 'mystery-ask',
      match: { tools: ['mystery'] },
      action: 'ask',
      grant: { ttl: ['15m'], maxUses: 1, subagents: false },
    },
  ]);
  assert.equal(evalCall(explicitAsk, call('mystery', 'unknown', [])).action, 'ask');
  const grant = makeGrant({
    id: 'g-mystery',
    ruleId: 'mystery-ask',
    capability: { tool: 'mystery', effect: 'unknown', paths: [] },
    maxUses: 1,
  });
  const granted = evalCall(explicitAsk, call('mystery', 'unknown', []), [grant]);
  assert.equal(granted.action, 'allow');
  assert.equal(granted.source, 'grant');

  const denyStillApplies = makePolicy([
    { id: 'deny-env', match: { paths: ['**/.env'] }, action: 'deny' },
    { id: 'mystery-allow', match: { tools: ['mystery'] }, action: 'allow' },
  ]);
  const deniedByPath = evalCall(denyStillApplies, call('mystery', 'unknown', ['.env']));
  assert.equal(deniedByPath.action, 'deny');
  assert.equal(deniedByPath.source, 'rule');
  assert.equal(deniedByPath.ruleId, 'deny-env');

  const partialPaths = makePolicy([
    {
      id: 'mystery-src',
      match: { tools: ['mystery'], paths: ['src/**'] },
      action: 'allow',
    },
  ], { defaultAction: 'allow' });
  assert.equal(evalCall(partialPaths, call('mystery', 'unknown', ['src/a.ts'])).action, 'allow');
  assert.equal(evalCall(partialPaths, call('mystery', 'unknown', ['docs/a.md'])).action, 'deny');
  assert.equal(evalCall(partialPaths, call('mystery', 'unknown', ['src/a.ts', 'docs/a.md'])).action, 'deny');
});

test('session profiles and tightenings can only strengthen policy decisions', () => {
  const policy = makePolicy([
    ALLOW_READ,
    EDIT_ASK,
    { id: 'ask-any', match: { tools: ['bash'] }, action: 'ask', grant: { ttl: ['15m'], maxUses: 1, subagents: false } },
  ], {
    defaultAction: 'allow',
    sessionProfiles: [
      {
        id: 'readonly',
        title: { en: 'Read only', ru: 'Только чтение' },
        defaultAction: 'deny',
        rules: [{ ruleId: 'read-allow', action: 'ask' }],
      },
      {
        id: 'strict-read',
        rules: [{ ruleId: 'read-allow', action: 'deny' }],
      },
    ],
  });

  const profileAsk = evalCall(policy, call('read', 'read', ['src/a.ts']), [], {
    sessionId: 'root',
    profileId: 'readonly',
  });
  assert.equal(profileAsk.action, 'ask');
  assert.equal(profileAsk.source, 'rule');
  assert.equal(profileAsk.ruleId, 'read-allow');
  assert.deepEqual(profileAsk.matchedRules, [
    { ruleId: 'read-allow', policyAction: 'allow', effectiveAction: 'ask', path: 'src/a.ts' },
  ]);

  const profileDeny = evalCall(policy, call('read', 'read', ['src/a.ts']), [], {
    sessionId: 'root',
    profileId: 'strict-read',
  });
  assert.equal(profileDeny.action, 'deny');
  assert.equal(profileDeny.ruleId, 'read-allow');

  const profileDefaultDeny = evalCall(policy, call('unknown-tool', 'read', []), [], {
    sessionId: 'root',
    profileId: 'readonly',
  });
  assert.equal(profileDefaultDeny.action, 'deny');
  assert.equal(profileDefaultDeny.source, 'default');
  assert.equal(profileDefaultDeny.reason.code, 'default_deny');

  const noProfile = evalCall(policy, call('unknown-tool', 'read', []));
  assert.equal(noProfile.action, 'allow');
  assert.equal(noProfile.source, 'default');

  const tightenedAsk = evalCall(policy, call('bash', 'execute', []), [], {
    sessionId: 'root',
    tightenings: [{ ruleId: 'ask-any', action: 'deny' }],
  });
  assert.equal(tightenedAsk.action, 'deny');
  assert.equal(tightenedAsk.ruleId, 'ask-any');

  const profileAndSession = evalCall(policy, call('read', 'read', ['src/a.ts']), [], {
    sessionId: 'root',
    profileId: 'readonly',
    tightenings: [{ ruleId: 'read-allow', action: 'deny' }],
  });
  assert.equal(profileAndSession.action, 'deny');

  const profileDenySessionAsk = evalCall(policy, call('read', 'read', ['src/a.ts']), [], {
    sessionId: 'root',
    profileId: 'strict-read',
    tightenings: [{ ruleId: 'read-allow', action: 'ask' }],
  });
  assert.equal(profileDenySessionAsk.action, 'deny');
});

test('invalid session settings fail closed with precise issues', () => {
  const policy = makePolicy([
    ALLOW_READ,
    EDIT_ASK,
    { id: 'ask-any', match: { tools: ['bash'] }, action: 'ask', grant: { ttl: ['15m'], maxUses: 1, subagents: false } },
  ], {
    sessionProfiles: [{ id: 'readonly', rules: [{ ruleId: 'read-allow', action: 'ask' }] }],
  });

  const ok = validateSessionSettings(policy, undefined);
  assert.deepEqual(ok, []);
  assert.deepEqual(validateSessionSettings(policy, { sessionId: 'root', profileId: 'readonly' }), []);

  const cases = [
    [null, 'settings.not_object', '$'],
    [{ sessionId: 'root', extra: 1 }, 'settings.unknown_field', '$.extra'],
    [{}, 'settings.missing_field', '$.sessionId'],
    [{ sessionId: '' }, 'settings.session_invalid', '$.sessionId'],
    [{ sessionId: 'root', profileId: 'missing' }, 'settings.profile_unknown', '$.profileId'],
    [{ sessionId: 'root', tightenings: 'nope' }, 'settings.invalid_type', '$.tightenings'],
    [{ sessionId: 'root', tightenings: [null] }, 'settings.invalid_type', '$.tightenings[0]'],
    [{ sessionId: 'root', tightenings: [{ ruleId: 'missing', action: 'deny' }] }, 'settings.rule_unknown', '$.tightenings[0].ruleId'],
    [{ sessionId: 'root', tightenings: [{ ruleId: 'Bad Id', action: 'deny' }] }, 'settings.rule_id_invalid', '$.tightenings[0].ruleId'],
    [{ sessionId: 'root', tightenings: [{ ruleId: 'ask-any', action: 'deny' }, { ruleId: 'ask-any', action: 'deny' }] }, 'settings.rule_duplicate', '$.tightenings[1].ruleId'],
    [{ sessionId: 'root', tightenings: [{ ruleId: 'ask-any', action: 'allow' }] }, 'settings.tightening_loosen', '$.tightenings[0].action'],
    [{ sessionId: 'root', tightenings: [{ ruleId: 'ask-any', action: 'permit' }] }, 'action.invalid', '$.tightenings[0].action'],
    [{ sessionId: 'root', tightenings: Array.from({ length: 257 }, () => ({ ruleId: 'ask-any', action: 'deny' })) }, 'settings.too_many_items', '$.tightenings'],
  ];
  for (const [settings, code, path] of cases) {
    const issues = validateSessionSettings(policy, settings);
    assert.ok(issues.some(issue => issue.code === code && issue.path === path), `${code} at ${path}: ${JSON.stringify(issues)}`);
  }

  const invalidSettings = evalCall(policy, call('read', 'read', ['src/a.ts']), [], { sessionId: 'root', profileId: 'nope' });
  assert.equal(invalidSettings.action, 'deny');
  assert.equal(invalidSettings.source, 'error');
  assert.equal(invalidSettings.reason.code, 'error_session_settings_invalid');
  assert.ok(invalidSettings.issues?.some(issue => issue.code === 'settings.profile_unknown'));

  const foreignSettings = evalCall(policy, call('read', 'read', ['src/a.ts']), [], { sessionId: 'other' });
  assert.equal(foreignSettings.action, 'deny');
  assert.equal(foreignSettings.reason.code, 'error_session_settings_invalid');
  assert.ok(foreignSettings.issues?.some(issue => issue.code === 'settings.session_mismatch'));

  const loosening = evalCall(policy, call('bash', 'execute', []), [], {
    sessionId: 'root',
    tightenings: [{ ruleId: 'ask-any', action: 'allow' }],
  });
  assert.equal(loosening.action, 'deny');
  assert.equal(loosening.reason.code, 'error_session_settings_invalid');
});

test('grants replace ask only when active, covered and within current rule bounds', () => {
  const policy = makePolicy([ALLOW_READ, EDIT_ASK, DENY_ENV]);
  const request = call('edit', 'write', ['src/app.ts']);

  const noGrant = evalCall(policy, request);
  assert.equal(noGrant.action, 'ask');
  assert.equal(noGrant.source, 'rule');
  assert.equal(noGrant.ruleId, 'edit-ask');
  assert.equal(noGrant.reason.code, 'rule_ask');

  const grant = makeGrant();
  const granted = evalCall(policy, request, [grant]);
  assert.equal(granted.action, 'allow');
  assert.equal(granted.source, 'grant');
  assert.equal(granted.reason.code, 'grant_allow');
  assert.equal(granted.grantId, 'g-1');
  assert.equal(granted.ruleId, 'edit-ask');
  assert.match(granted.explanation, /g-1/);
  assert.match(granted.explanation, /edit-ask/);

  assert.equal(evalCall(policy, request, [grant], undefined, ISSUED_AT + TTL_15M - 1).action, 'allow');
  assert.equal(evalCall(policy, request, [grant], undefined, ISSUED_AT + TTL_15M).action, 'ask');
  assert.equal(evalCall(policy, request, [grant], undefined, ISSUED_AT - 1).action, 'ask');
  assert.equal(evalCall(policy, request, [makeGrant({ revoked: true, revokedAt: NOW })]).action, 'ask');
  assert.equal(evalCall(policy, request, [makeGrant({ usesUsed: 10 })]).action, 'ask');
  assert.equal(evalCall(policy, request, [makeGrant({ expiresAt: ISSUED_AT + TTL_15M + 1 })]).action, 'ask');
  assert.equal(evalCall(policy, request, [makeGrant({ tenantId: 'other' })]).action, 'ask');
  assert.equal(evalCall(policy, request, [makeGrant({ ruleId: 'missing-rule' })]).action, 'ask');
  assert.equal(evalCall(policy, request, [null, 5, 'bad', grant]).action, 'allow');

  const sessionGrant = makeGrant({ ttl: 'session', expiresAt: null });
  assert.equal(evalCall(policy, request, [sessionGrant], undefined, ISSUED_AT + 10 ** 12).action, 'allow');

  const otherPath = call('edit', 'write', ['src/other.ts']);
  assert.equal(evalCall(policy, otherPath, [grant]).action, 'ask');

  const otherTool = call('write', 'write', ['src/app.ts']);
  assert.equal(evalCall(policy, otherTool, [grant]).action, 'ask');

  const twoPathSnapshot = makeGrant({ capability: { tool: 'edit', effect: 'write', paths: ['src/a.ts', 'src/b.ts'] } });
  assert.equal(evalCall(policy, call('edit', 'write', ['src/a.ts']), [twoPathSnapshot]).action, 'allow');
  assert.equal(evalCall(policy, call('edit', 'write', ['src/c.ts']), [twoPathSnapshot]).action, 'ask');

  const ruleScope = makeGrant({ scope: 'rule' });
  assert.equal(evalCall(policy, call('edit', 'write', ['src/other.ts']), [ruleScope]).action, 'allow');
  assert.equal(evalCall(policy, call('write', 'write', ['src/other.ts']), [ruleScope]).action, 'allow');

  const callOnlyPolicy = makePolicy([
    { ...EDIT_ASK, grant: { ...GRANT_BOUNDS, scopes: ['call'] } },
  ]);
  assert.equal(evalCall(callOnlyPolicy, call('edit', 'write', ['src/other.ts']), [ruleScope]).action, 'ask');

  const deterministic = evalCall(policy, request, [makeGrant({ id: 'g-b' }), makeGrant({ id: 'g-a' })]);
  assert.equal(deterministic.action, 'allow');
  assert.equal(deterministic.grantId, 'g-a');
  const deterministicReverse = evalCall(policy, request, [makeGrant({ id: 'g-a' }), makeGrant({ id: 'g-b' })]);
  assert.equal(deterministicReverse.grantId, 'g-a');
});

test('grants never override deny, allow, default ask or tightened asks', () => {
  const policy = makePolicy([EDIT_ASK, DENY_ENV], { defaultAction: 'deny' });
  const denyRequest = call('edit', 'write', ['.env']);
  const denyGrant = makeGrant({ capability: { tool: 'edit', effect: 'write', paths: ['.env'] } });
  const denied = evalCall(policy, denyRequest, [denyGrant]);
  assert.equal(denied.action, 'deny');
  assert.equal(denied.source, 'rule');
  assert.equal(denied.ruleId, 'deny-env');

  const defaultAskPolicy = makePolicy([], { defaultAction: 'ask' });
  const defaultAsk = evalCall(defaultAskPolicy, call('edit', 'write', ['src/app.ts']), [makeGrant({ ruleId: 'ghost' })]);
  assert.equal(defaultAsk.action, 'ask');
  assert.equal(defaultAsk.source, 'default');

  const allowPolicy = makePolicy([ALLOW_READ]);
  const allowGrant = makeGrant({ ruleId: 'read-allow', capability: { tool: 'read', effect: 'read', paths: ['src/app.ts'] } });
  const allowed = evalCall(allowPolicy, call('read', 'read', ['src/app.ts']), [allowGrant]);
  assert.equal(allowed.action, 'allow');
  assert.equal(allowed.source, 'rule');

  const profilePolicy = makePolicy([ALLOW_READ, EDIT_ASK], {
    sessionProfiles: [{ id: 'readonly', rules: [{ ruleId: 'read-allow', action: 'ask' }] }],
  });
  const tightenedAsk = evalCall(
    profilePolicy,
    call('read', 'read', ['src/app.ts']),
    [allowGrant],
    { sessionId: 'root', profileId: 'readonly' },
  );
  assert.equal(tightenedAsk.action, 'ask');
  assert.equal(tightenedAsk.source, 'rule');

  const tightenedDeny = evalCall(
    policy,
    call('edit', 'write', ['src/app.ts']),
    [makeGrant()],
    { sessionId: 'root', tightenings: [{ ruleId: 'edit-ask', action: 'deny' }] },
  );
  assert.equal(tightenedDeny.action, 'deny');
  assert.equal(tightenedDeny.source, 'rule');
});

test('grants are re-evaluated against the current policy', () => {
  const grant = makeGrant();

  const sameRuleDifferentHash = makePolicy([EDIT_ASK]);
  assert.equal(evalCall(sameRuleDifferentHash, call('edit', 'write', ['src/app.ts']), [grant]).action, 'allow');

  const narrowedUses = makePolicy([{ ...EDIT_ASK, grant: { ...GRANT_BOUNDS, maxUses: 5 } }]);
  assert.equal(evalCall(narrowedUses, call('edit', 'write', ['src/app.ts']), [makeGrant({ maxUses: 10 })]).action, 'ask');

  const narrowedTtl = makePolicy([{ ...EDIT_ASK, grant: { ...GRANT_BOUNDS, ttl: ['15m'] } }]);
  assert.equal(evalCall(narrowedTtl, call('edit', 'write', ['src/app.ts']), [makeGrant()]).action, 'allow');
  const hourGrant = makeGrant({ ttl: '1h', expiresAt: ISSUED_AT + 60 * 60 * 1000 });
  assert.equal(evalCall(narrowedTtl, call('edit', 'write', ['src/app.ts']), [hourGrant]).action, 'ask');

  const denyRule = makePolicy([{ ...EDIT_ASK, action: 'deny', grant: undefined }]);
  assert.equal(evalCall(denyRule, call('edit', 'write', ['src/app.ts']), [grant]).action, 'deny');

  const removedRule = makePolicy([], { defaultAction: 'ask' });
  const removed = evalCall(removedRule, call('edit', 'write', ['src/app.ts']), [grant]);
  assert.equal(removed.action, 'ask');
  assert.equal(removed.source, 'default');

  const callOnly = makePolicy([{ ...EDIT_ASK, grant: { ...GRANT_BOUNDS, scopes: ['call'] } }]);
  const ruleGrant = makeGrant({ scope: 'rule' });
  assert.equal(evalCall(callOnly, call('edit', 'write', ['src/other.ts']), [ruleGrant]).action, 'ask');
});

test('subagent grants inherit dynamically with agent and subagent restrictions', () => {
  const openRule = {
    id: 'open-edit',
    match: { tools: ['edit'], effects: ['write'], paths: ['src/**'] },
    action: 'ask',
    grant: GRANT_BOUNDS,
  };
  const openPolicy = makePolicy([openRule]);
  const rootGrant = makeGrant({ ruleId: 'open-edit', capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] } });
  const subRequest = call('edit', 'write', ['src/app.ts'], SUB, SUB_LINEAGE);

  const inherited = evalCall(openPolicy, subRequest, [rootGrant]);
  assert.equal(inherited.action, 'allow');
  assert.equal(inherited.source, 'grant');

  const noSubagents = makePolicy([{ ...openRule, grant: { ...GRANT_BOUNDS, subagents: false } }]);
  assert.equal(evalCall(noSubagents, subRequest, [rootGrant]).action, 'ask');

  const mainOnlyAgents = makePolicy([{ ...openRule, grant: { ...GRANT_BOUNDS, agents: ['main'] } }]);
  assert.equal(evalCall(mainOnlyAgents, call('edit', 'write', ['src/app.ts']), [rootGrant]).action, 'allow');
  assert.equal(evalCall(mainOnlyAgents, subRequest, [rootGrant]).action, 'ask');

  const subagentAgents = makePolicy([{ ...openRule, grant: { ...GRANT_BOUNDS, agents: ['subagent'] } }]);
  assert.equal(evalCall(subagentAgents, call('edit', 'write', ['src/app.ts']), [rootGrant]).action, 'ask');
  assert.equal(evalCall(subagentAgents, subRequest, [rootGrant]).action, 'allow');

  const revoked = makeGrant({
    ruleId: 'open-edit',
    capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    revoked: true,
    revokedAt: NOW,
  });
  assert.equal(evalCall(openPolicy, subRequest, [revoked]).action, 'ask');

  const nestedRequest = call(
    'edit',
    'write',
    ['src/app.ts'],
    { role: 'subagent', sessionId: 'grand' },
    [
      { sessionId: 'grand', origin: 'subagent', parentSession: 'child' },
      { sessionId: 'child', origin: 'subagent', parentSession: 'root' },
      { sessionId: 'root' },
    ],
  );
  assert.equal(evalCall(openPolicy, nestedRequest, [rootGrant]).action, 'allow');

  const unknownAgent = { role: 'unknown', sessionId: 'x' };
  assert.equal(evalCall(openPolicy, call('edit', 'write', ['src/app.ts'], unknownAgent, [{ sessionId: 'x' }]), [rootGrant]).action, 'ask');

  const invalidLineage = evalCall(openPolicy, call(
    'edit',
    'write',
    ['src/app.ts'],
    SUB,
    [{ sessionId: 'child', origin: 'subagent', parentSession: 'missing' }],
  ), [rootGrant]);
  assert.equal(invalidLineage.action, 'deny');
  assert.equal(invalidLineage.source, 'error');
  assert.equal(invalidLineage.reason.code, 'error_lineage_invalid');
});

test('ordinary forks, side sessions and foreign sessions do not inherit grants', () => {
  const policy = makePolicy([EDIT_ASK]);
  const grant = makeGrant();

  const fork = { role: 'main', sessionId: 'fork' };
  const forkRequest = call('edit', 'write', ['src/app.ts'], fork, [
    { sessionId: 'fork', parentSession: 'root' },
    { sessionId: 'root' },
  ]);
  const forkDecision = evalCall(policy, forkRequest, [grant]);
  assert.equal(forkDecision.action, 'ask');
  assert.equal(forkDecision.source, 'rule');

  const side = { role: 'main', sessionId: 'side' };
  const sideDecision = evalCall(policy, call('edit', 'write', ['src/app.ts'], side, [
    { sessionId: 'side', origin: 'side', parentSession: 'root' },
    { sessionId: 'root' },
  ]), [grant]);
  assert.equal(sideDecision.action, 'ask');

  const subOfFork = { role: 'subagent', sessionId: 'child2' };
  const subOfForkDecision = evalCall(policy, call('edit', 'write', ['src/app.ts'], subOfFork, [
    { sessionId: 'child2', origin: 'subagent', parentSession: 'fork' },
    { sessionId: 'fork', parentSession: 'root' },
    { sessionId: 'root' },
  ]), [grant]);
  assert.equal(subOfForkDecision.action, 'ask');

  const ownGrant = makeGrant({ id: 'g-fork', sessionId: 'fork' });
  assert.equal(evalCall(policy, forkRequest, [ownGrant]).action, 'allow');

  const foreignGrant = makeGrant({ id: 'g-foreign', sessionId: 'other' });
  assert.equal(evalCall(policy, call('edit', 'write', ['src/app.ts']), [foreignGrant]).action, 'ask');
});

test('invalid policies, requests, grants and clock fail closed', () => {
  const policy = makePolicy([ALLOW_READ]);
  const request = call('read', 'read', ['src/app.ts']);

  const invalidPolicy = evalCall({ version: 2 }, request);
  assert.equal(invalidPolicy.action, 'deny');
  assert.equal(invalidPolicy.source, 'error');
  assert.equal(invalidPolicy.reason.code, 'error_policy_invalid');
  assert.ok((invalidPolicy.issues?.length ?? 0) > 0);

  const requestCases = [
    [null, 'error_request_invalid'],
    [call('', 'read', []), 'error_request_invalid'],
    [call('read', 'bogus', []), 'error_request_invalid'],
    [call('read', 'read', ['../escape']), 'error_request_invalid'],
    [call('read', 'read', 'src/a.ts'), 'error_request_invalid'],
    [call('read', 'read', [], { role: 'admin', sessionId: 'root' }, MAIN_LINEAGE), 'error_request_invalid'],
    [call('read', 'read', [], { role: 'main', sessionId: '' }, []), 'error_request_invalid'],
    [{ capability: request.capability, agent: MAIN, lineage: 'nope' }, 'error_request_invalid'],
    [{ capability: request.capability, agent: MAIN, lineage: MAIN_LINEAGE, extra: true }, 'error_request_invalid'],
    [{ capability: request.capability, agent: { ...MAIN, origin: 'subagent' }, lineage: MAIN_LINEAGE }, 'error_request_invalid'],
    [{ capability: { ...request.capability, extra: true }, agent: MAIN, lineage: MAIN_LINEAGE }, 'error_request_invalid'],
    [{ capability: request.capability, agent: MAIN, lineage: [{ sessionId: 'root', extra: true }] }, 'error_request_invalid'],
  ];
  for (const [badRequest, code] of requestCases) {
    const result = evalCall(policy, badRequest);
    assert.equal(result.action, 'deny', JSON.stringify(badRequest));
    assert.equal(result.source, 'error');
    assert.equal(result.reason.code, code, JSON.stringify(badRequest));
  }

  const badGrants = evaluate(policy, request, 'not-array', undefined, NOW);
  assert.equal(badGrants.action, 'deny');
  assert.equal(badGrants.reason.code, 'error_grants_invalid');

  for (const badNow of [Number.NaN, Number.POSITIVE_INFINITY, 'now']) {
    const result = evaluate(policy, request, [], undefined, badNow);
    assert.equal(result.action, 'deny');
    assert.equal(result.reason.code, 'error_request_invalid');
  }
});

test('evaluate is deterministic and survives randomized valid inputs', () => {
  const policy = makePolicy([
    ALLOW_READ,
    DENY_ENV,
    EDIT_ASK,
    { id: 'shell-ask', match: { tools: ['bash', 'pwsh'] }, action: 'ask', grant: { ttl: ['15m'], maxUses: 2, subagents: false, agents: ['main'] } },
  ]);

  let state = 0xdeadbeef;
  const random = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
  const tools = ['read', 'edit', 'write', 'bash', 'mystery'];
  const effects = ['read', 'write', 'execute', 'unknown'];
  const paths = ['src/a.ts', 'src/b.ts', '.env', 'docs/a.md', '/repo/.env', ''];
  const agents = [
    [MAIN, MAIN_LINEAGE],
    [SUB, SUB_LINEAGE],
    [{ role: 'main', sessionId: 'fork', parentSession: 'root' }, [{ sessionId: 'fork', parentSession: 'root' }, { sessionId: 'root' }]],
  ];
  const grants = [
    makeGrant(),
    makeGrant({ id: 'g-2', sessionId: 'root', capability: { tool: 'edit', effect: 'write', paths: ['src/b.ts'] } }),
    makeGrant({ id: 'g-3', ruleId: 'shell-ask', capability: { tool: 'bash', effect: 'execute', paths: [] }, maxUses: 2 }),
    makeGrant({ id: 'g-4', revoked: true, revokedAt: NOW }),
  ];

  const started = performance.now();
  for (let iteration = 0; iteration < 300; iteration += 1) {
    const tool = tools[Math.floor(random() * tools.length)];
    const effect = effects[Math.floor(random() * effects.length)];
    const pathCount = Math.floor(random() * 3);
    const chosenPaths = Array.from({ length: pathCount }, () => paths[Math.floor(random() * paths.length)]);
    const [agent, lineage] = agents[Math.floor(random() * agents.length)];
    const selectedGrants = random() < 0.5 ? grants : [];
    const decision = evaluate(policy, call(tool, effect, chosenPaths, agent, lineage), selectedGrants, undefined, NOW);
    assert.ok(['allow', 'ask', 'deny'].includes(decision.action));
    assert.ok(['rule', 'grant', 'default', 'error'].includes(decision.source));
    assert.equal(typeof decision.explanation, 'string');
    assert.ok(decision.explanation.length > 0);
    if (decision.source === 'grant') {
      assert.equal(decision.action, 'allow');
      assert.equal(typeof decision.grantId, 'string');
    }
  }
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 3000, `evaluator fuzz took ${elapsed.toFixed(1)}ms`);

  const decisionA = evalCall(policy, call('edit', 'write', ['src/a.ts']), [makeGrant()]);
  const decisionB = evalCall(policy, call('edit', 'write', ['src/a.ts']), [makeGrant()]);
  assert.deepEqual(decisionA, decisionB);
});

test('evaluate fails closed on randomized hostile inputs without throwing', () => {
  const policy = makePolicy([ALLOW_READ, EDIT_ASK, DENY_ENV, {
    id: 'shell-ask',
    match: { tools: ['bash'] },
    action: 'ask',
    grant: { ttl: ['15m'], maxUses: 2, subagents: false },
  }]);
  let state = 0xbadf00d;
  const random = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
  const atoms = [
    null, true, false, 0, -1, Number.NaN, Number.POSITIVE_INFINITY, '', 'x', 'read', 'edit',
    'main', 'subagent', 'unknown', 'src/a.ts', '../escape', '\u0000', [], {},
  ];
  function randomValue(depth) {
    if (depth <= 0 || random() < 0.5) return atoms[Math.floor(random() * atoms.length)];
    if (random() < 0.5) {
      return Array.from({ length: Math.floor(random() * 4) }, () => randomValue(depth - 1));
    }
    const object = {};
    for (const key of ['capability', 'agent', 'lineage', 'role', 'sessionId', 'tool', 'effect', 'paths', 'origin', 'parentSession', 'id', 'tenantId', 'ruleId', 'scope', 'ttl', 'issuedAt', 'expiresAt', 'maxUses', 'usesUsed', 'source', 'issuedBy', 'revoked', 'extra']) {
      if (random() < 0.35) object[key] = randomValue(depth - 1);
    }
    return object;
  }

  const started = performance.now();
  for (let iteration = 0; iteration < 400; iteration += 1) {
    const request = randomValue(3);
    const grants = random() < 0.5 ? [randomValue(3), randomValue(2)] : randomValue(2);
    const settings = random() < 0.5 ? randomValue(2) : undefined;
    const now = random() < 0.8 ? NOW : randomValue(1);
    const decision = evaluate(policy, request, grants, settings, now);
    assert.ok(['allow', 'ask', 'deny'].includes(decision.action));
    assert.ok(['rule', 'grant', 'default', 'error'].includes(decision.source));
    assert.equal(typeof decision.explanation, 'string');
    assert.ok(decision.explanation.length > 0);
    if (decision.action === 'allow') {
      assert.notEqual(decision.source, 'error');
    }
  }
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 3000, `hostile evaluator fuzz took ${elapsed.toFixed(1)}ms`);
});
