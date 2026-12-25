import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildGrantIssueRequest,
  defaultGrantIssueDraft,
  grantMaxUsesLimit,
  grantRuleChoices,
  grantScopeChoices,
  grantTtlChoices,
  grantableRules,
  normalizeCapabilityPaths,
} from '../src/client/grant-form.ts';
import { GRANT_LIMITS, checkGrantAgainstRule, validateGrantShape } from '../src/core/index.ts';

function policy() {
  return {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      { id: 'allow-read', match: { tools: ['read'], paths: ['src/**'] }, action: 'allow' },
      {
        id: 'edit-ask',
        match: { tools: ['edit'], effects: ['write'], paths: ['src/**'], agents: ['main'] },
        action: 'ask',
        grant: {
          ttl: ['15m', '1h', 'session'],
          maxTtl: '1h',
          maxUses: 5,
          subagents: false,
          scopes: ['call', 'rule'],
        },
      },
      {
        id: 'exec-ask',
        match: { tools: ['bash', 'run_code'] },
        action: 'ask',
        grant: { ttl: ['session'], maxUses: 1, subagents: false, scopes: ['rule'] },
      },
      { id: 'deny-secrets', match: { paths: ['**/.env'] }, action: 'deny' },
      { id: 'ask-no-grant', match: { tools: ['glob'] }, action: 'ask' },
    ],
    sessionProfiles: [],
  };
}

test('grantableRules keeps only ask rules with grant bounds in policy order', () => {
  const rules = policy().rules;
  assert.deepEqual(grantableRules({ rules }).map(rule => rule.id), ['edit-ask', 'exec-ask']);
  assert.deepEqual(grantableRules(null), []);
  assert.deepEqual(grantableRules(undefined), []);
  assert.deepEqual(grantableRules({ rules: [] }), []);
  const original = rules.map(rule => rule.id);
  grantableRules({ rules });
  assert.deepEqual(rules.map(rule => rule.id), original);
});

test('grant rule choices stay strictly within rule.grant bounds', () => {
  const [, editAsk, execAsk] = policy().rules;
  assert.deepEqual(grantTtlChoices(editAsk), ['15m', '1h', 'session']);
  assert.deepEqual(grantScopeChoices(editAsk), ['call', 'rule']);
  assert.equal(grantMaxUsesLimit(editAsk), 5);
  assert.deepEqual(grantTtlChoices(execAsk), ['session']);
  assert.deepEqual(grantScopeChoices(execAsk), ['rule']);
  assert.equal(grantMaxUsesLimit(execAsk), 1);

  const choices = grantRuleChoices(editAsk);
  assert.notEqual(choices, null);
  assert.deepEqual(choices.ttl, ['15m', '1h', 'session']);
  assert.deepEqual(choices.scopes, ['call', 'rule']);
  assert.equal(choices.maxUses, 5);
  assert.equal(choices.defaultTtl, '15m');
  assert.equal(choices.defaultScope, 'call');
  assert.equal(grantRuleChoices(policy().rules[0]), null);
  assert.equal(grantRuleChoices(policy().rules[4]), null);

  // Invalid/duplicate bound entries are ignored fail closed.
  const weird = {
    id: 'weird',
    action: 'ask',
    match: { tools: ['edit'] },
    grant: {
      ttl: ['bogus', '1h', '1h', 'session'],
      maxUses: 2,
      subagents: false,
      scopes: ['call', 'invalid', 'call'],
    },
  };
  assert.deepEqual(grantTtlChoices(weird), ['1h', 'session']);
  assert.deepEqual(grantScopeChoices(weird), ['call']);
  assert.equal(grantMaxUsesLimit({ ...weird, grant: { ...weird.grant, maxUses: 0 } }), 0);
  assert.equal(grantMaxUsesLimit({ ...weird, grant: { ...weird.grant, maxUses: GRANT_LIMITS.maxUses + 1 } }), 0);
  assert.equal(grantRuleChoices(weird).defaultTtl, '1h');
  assert.equal(grantRuleChoices(weird).defaultScope, 'call');
});

test('defaultGrantIssueDraft chooses the safest allowed defaults', () => {
  const [, editAsk, execAsk] = policy().rules;
  const editDraft = defaultGrantIssueDraft(editAsk);
  assert.deepEqual(editDraft, {
    ruleId: 'edit-ask',
    ttl: '15m',
    scope: 'call',
    maxUses: '5',
    tool: 'edit',
    effect: 'write',
    pathsText: '',
  });

  const execDraft = defaultGrantIssueDraft(execAsk);
  assert.deepEqual(execDraft, {
    ruleId: 'exec-ask',
    ttl: 'session',
    scope: 'rule',
    maxUses: '1',
    tool: '',
    effect: 'read',
    pathsText: '',
  });

  // The shortest allowed TTL wins over "session"; scope falls back to the first allowed one.
  const custom = {
    id: 'custom',
    action: 'ask',
    match: { tools: ['edit'], effects: ['execute'] },
    grant: { ttl: ['session', '1h', '15m'], maxUses: 3, subagents: false, scopes: ['rule', 'call'] },
  };
  const draft = defaultGrantIssueDraft(custom);
  assert.equal(draft.ttl, '15m');
  assert.equal(draft.scope, 'call');
  assert.equal(draft.effect, 'execute');
  assert.equal(draft.tool, 'edit');
  assert.equal(defaultGrantIssueDraft(policy().rules[0]), null);
  assert.equal(defaultGrantIssueDraft(policy().rules[4]), null);
});

test('normalizeCapabilityPaths trims, normalizes, deduplicates and sorts one path per line', () => {
  const result = normalizeCapabilityPaths('  src\\app.ts  \n\nsrc/./app.ts\n  src/b.ts\n');
  assert.deepEqual(result, { ok: true, paths: ['src/app.ts', 'src/b.ts'] });
  assert.deepEqual(normalizeCapabilityPaths(''), { ok: true, paths: [] });
  assert.deepEqual(normalizeCapabilityPaths('\n  \r\n'), { ok: true, paths: [] });
  assert.deepEqual(normalizeCapabilityPaths('C:\\repo\\file.txt'), { ok: true, paths: ['C:/repo/file.txt'] });
  assert.deepEqual(normalizeCapabilityPaths('src/a/../b.ts'), { ok: true, paths: ['src/b.ts'] });

  const escape = normalizeCapabilityPaths('src/app.ts\n../secret');
  assert.equal(escape.ok, false);
  assert.equal(escape.code, 'invalid_path');
  assert.equal(escape.line, 2);
  assert.equal(typeof escape.message, 'string');

  const control = normalizeCapabilityPaths('src/bad\u0007name.ts');
  assert.equal(control.ok, false);
  assert.equal(control.code, 'invalid_path');
  assert.equal(control.line, 1);

  const tooMany = normalizeCapabilityPaths(
    Array.from({ length: GRANT_LIMITS.maxPaths + 1 }, (_, index) => `src/f${String(index)}.ts`).join('\n'),
  );
  assert.equal(tooMany.ok, false);
  assert.equal(tooMany.code, 'too_many_paths');
  assert.equal(tooMany.max, GRANT_LIMITS.maxPaths);
});

test('buildGrantIssueRequest produces the exact Runtime.issueGrant wire format', () => {
  const rule = policy().rules[1];
  const draft = {
    ruleId: 'edit-ask',
    ttl: '15m',
    scope: 'call',
    maxUses: '5',
    tool: ' edit ',
    effect: 'write',
    pathsText: 'src\\app.ts\nsrc/app.ts\nsrc/b.ts',
  };
  const built = buildGrantIssueRequest('s-1', draft, rule);
  assert.equal(built.ok, true);
  assert.deepEqual(built.request, {
    sessionId: 's-1',
    ruleId: 'edit-ask',
    ttl: '15m',
    scope: 'call',
    maxUses: 5,
    capability: {
      tool: 'edit',
      effect: 'write',
      paths: ['src/app.ts', 'src/b.ts'],
    },
  });
  assert.deepEqual(Object.keys(built.request).sort(), ['capability', 'maxUses', 'ruleId', 'scope', 'sessionId', 'ttl']);
  assert.deepEqual(Object.keys(built.request.capability).sort(), ['effect', 'paths', 'tool']);
  // The request satisfies the host core grant bounds check.
  const shape = validateGrantShape({
    id: 'g-1',
    tenantId: 'acme',
    sessionId: built.request.sessionId,
    ruleId: built.request.ruleId,
    policyHash: 'sha256:x',
    scope: built.request.scope,
    capability: built.request.capability,
    ttl: built.request.ttl,
    issuedAt: 1_000,
    expiresAt: 1_000 + 15 * 60_000,
    maxUses: built.request.maxUses,
    usesUsed: 0,
    source: 'admin',
    issuedBy: 'owner',
    revoked: false,
  });
  assert.equal(shape.ok, true);
  assert.deepEqual(checkGrantAgainstRule(shape.grant, rule), { ok: true });
});

test('buildGrantIssueRequest accepts opaque tools with empty paths and session ttl', () => {
  const rule = policy().rules[2];
  const built = buildGrantIssueRequest('s-2', {
    ruleId: 'exec-ask',
    ttl: 'session',
    scope: 'rule',
    maxUses: '1',
    tool: 'bash',
    effect: 'execute',
    pathsText: '',
  }, rule);
  assert.equal(built.ok, true);
  assert.deepEqual(built.request, {
    sessionId: 's-2',
    ruleId: 'exec-ask',
    ttl: 'session',
    scope: 'rule',
    maxUses: 1,
    capability: { tool: 'bash', effect: 'execute', paths: [] },
  });
});

test('buildGrantIssueRequest rejects invalid fields and out-of-bound values', () => {
  const rule = policy().rules[1];
  const base = {
    ruleId: 'edit-ask',
    ttl: '15m',
    scope: 'call',
    maxUses: '5',
    tool: 'edit',
    effect: 'write',
    pathsText: 'src/app.ts',
  };
  const check = (patch, code, extra = {}) => {
    const built = buildGrantIssueRequest('s-1', { ...base, ...patch }, rule);
    assert.equal(built.ok, false, `expected failure for ${JSON.stringify(patch)}`);
    assert.equal(built.code, code);
    for (const [key, value] of Object.entries(extra)) assert.equal(built[key], value);
  };

  check({ maxUses: '0' }, 'invalid_max_uses');
  check({ maxUses: '6' }, 'invalid_max_uses');
  check({ maxUses: '2.5' }, 'invalid_max_uses');
  check({ maxUses: '1e2' }, 'invalid_max_uses');
  check({ maxUses: '' }, 'invalid_max_uses');
  check({ maxUses: '-1' }, 'invalid_max_uses');
  check({ ttl: '30m' }, 'invalid_ttl');
  check({ ttl: '' }, 'invalid_ttl');
  check({ scope: 'other' }, 'invalid_scope');
  check({ ruleId: 'other' }, 'invalid_rule');
  check({ tool: '' }, 'invalid_tool');
  check({ tool: 'bad tool' }, 'invalid_tool');
  check({ effect: 'bogus' }, 'invalid_effect');
  check({ pathsText: '../escape' }, 'invalid_path', { line: 1 });
  const callOnlyRule = { ...rule, grant: { ...rule.grant, scopes: ['call'] } };
  assert.equal(buildGrantIssueRequest('s-1', { ...base, scope: 'rule' }, callOnlyRule).code, 'invalid_scope');
  assert.equal(buildGrantIssueRequest('', base, rule).code, 'invalid_session');
  assert.equal(buildGrantIssueRequest('   ', base, rule).code, 'invalid_session');
  assert.equal(buildGrantIssueRequest('s-1', base, policy().rules[0]).code, 'invalid_rule');
  assert.equal(buildGrantIssueRequest('s-1', base, policy().rules[4]).code, 'invalid_rule');
  assert.equal(
    buildGrantIssueRequest('s-1', { ...base, maxUses: '6' }, rule).ok,
    false,
  );
  assert.equal(
    buildGrantIssueRequest('s-1', { ...base, maxUses: '1' }, rule).ok,
    true,
  );

  // Unknown effect is still a valid capability effect when the rule allows it explicitly.
  const explicitUnknown = {
    id: 'mcp-ask',
    action: 'ask',
    match: { tools: ['mcp.echo'] },
    grant: { ttl: ['5m'], maxUses: 1, subagents: false, scopes: ['call'] },
  };
  const unknownBuilt = buildGrantIssueRequest('s-1', {
    ruleId: 'mcp-ask',
    ttl: '5m',
    scope: 'call',
    maxUses: '1',
    tool: 'mcp.echo',
    effect: 'unknown',
    pathsText: '',
  }, explicitUnknown);
  assert.equal(unknownBuilt.ok, true);
  assert.equal(unknownBuilt.request.capability.effect, 'unknown');
});
