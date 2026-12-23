import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  checkGrantAgainstRule,
  consumeGrantUse,
  grantCoversCapability,
  grantStatus,
  isGrantActive,
  matchesAgentSelector,
  matchesAgentSelectors,
  matchesRuleCapability,
  remainingUses,
  parseDurationMs,
  resolveSubagentAncestry,
  revokeGrant,
  snapshotCapability,
  validateGrantShape,
} from '../src/core/index.ts';

const TTL_15M = 15 * 60 * 1000;
const BASE_TIME = 1_000_000;

function baseRule(overrides = {}) {
  return {
    id: 'edit-ask',
    match: { tools: ['edit', 'write'], effects: ['write'], paths: ['src/**'], agents: ['main', 'subagent'] },
    action: 'ask',
    grant: {
      ttl: ['15m', '1h', 'session'],
      maxTtl: '8h',
      maxUses: 10,
      subagents: true,
      scopes: ['call', 'rule'],
    },
    ...overrides,
  };
}

function baseGrant(overrides = {}) {
  return {
    id: 'g-1',
    tenantId: 'acme',
    sessionId: 'root',
    ruleId: 'edit-ask',
    policyHash: 'sha256:abc',
    scope: 'call',
    capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    ttl: '15m',
    issuedAt: BASE_TIME,
    expiresAt: BASE_TIME + TTL_15M,
    maxUses: 3,
    usesUsed: 0,
    source: 'approval',
    issuedBy: 'owner',
    revoked: false,
    ...overrides,
  };
}

function expectShapeError(grant, code, path) {
  const result = validateGrantShape(grant);
  assert.equal(result.ok, false, `expected malformed grant for ${code}`);
  assert.equal(result.code, code, result.message);
  assert.equal(result.path, path);
}

test('snapshotCapability normalizes, deduplicates and sorts paths', () => {
  const result = snapshotCapability({
    tool: 'edit',
    effect: 'write',
    paths: ['./src//b.ts', 'src\\a.ts', 'src/b.ts'],
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.capability, {
    tool: 'edit',
    effect: 'write',
    paths: ['src/a.ts', 'src/b.ts'],
  });

  const noPaths = snapshotCapability({ tool: 'bash', effect: 'execute', paths: [] });
  assert.equal(noPaths.ok, true);
  assert.deepEqual(noPaths.capability, { tool: 'bash', effect: 'execute', paths: [] });

  const unknownEffect = snapshotCapability({ tool: 'mystery', effect: 'unknown', paths: [] });
  assert.equal(unknownEffect.ok, true);
  assert.equal(unknownEffect.capability.effect, 'unknown');
});

test('snapshotCapability fails closed on invalid input', () => {
  const cases = [
    [null, 'capability.not_object'],
    [{ tool: 'read', effect: 'read', paths: [], extra: 1 }, 'capability.unknown_field'],
    [{ tool: '', effect: 'read', paths: [] }, 'capability.tool_invalid'],
    [{ tool: '*', effect: 'read', paths: [] }, 'capability.tool_invalid'],
    [{ tool: 1, effect: 'read', paths: [] }, 'capability.tool_invalid'],
    [{ tool: 'read', effect: 'readonly', paths: [] }, 'capability.effect_invalid'],
    [{ tool: 'read', effect: 'read', paths: 'src/a' }, 'capability.paths_invalid'],
    [{ tool: 'read', effect: 'read', paths: Array.from({ length: 65 }, (_, index) => `p${index}`) }, 'capability.too_many_paths'],
    [{ tool: 'read', effect: 'read', paths: ['../secret'] }, 'capability.path_invalid'],
    [{ tool: 'read', effect: 'read', paths: [1] }, 'capability.path_invalid'],
  ];
  for (const [input, code] of cases) {
    const result = snapshotCapability(input);
    assert.equal(result.ok, false);
    assert.equal(result.code, code, JSON.stringify(input));
  }
});

test('validateGrantShape accepts canonical grants', () => {
  const valid = baseGrant();
  const result = validateGrantShape(valid);
  assert.equal(result.ok, true, result.ok ? '' : result.message);
  assert.deepEqual(result.grant, valid);

  const sessionGrant = baseGrant({ ttl: 'session', expiresAt: null });
  assert.equal(validateGrantShape(sessionGrant).ok, true);

  const revoked = baseGrant({ revoked: true, revokedAt: BASE_TIME + 5, revokeReason: 'owner' });
  assert.equal(validateGrantShape(revoked).ok, true);

  const unknownEffect = baseGrant({ capability: { tool: 'mystery', effect: 'unknown', paths: [] } });
  assert.equal(validateGrantShape(unknownEffect).ok, true);
});

test('validateGrantShape rejects malformed grants with precise codes', () => {
  const cases = [
    [null, 'grant.not_object', '$'],
    [baseGrant({ id: undefined }), 'grant.missing_field', '$.id'],
    [baseGrant({ id: 'Bad Id' }), 'grant.invalid_value', '$.id'],
    [baseGrant({ extra: 1 }), 'grant.unknown_field', '$.extra'],
    [baseGrant({ tenantId: 'bad tenant' }), 'grant.invalid_value', '$.tenantId'],
    [baseGrant({ sessionId: '' }), 'grant.invalid_value', '$.sessionId'],
    [baseGrant({ ruleId: 'Bad Id' }), 'grant.invalid_value', '$.ruleId'],
    [baseGrant({ policyHash: '' }), 'grant.invalid_value', '$.policyHash'],
    [baseGrant({ scope: 'team' }), 'grant.invalid_value', '$.scope'],
    [baseGrant({ capability: null }), 'grant.invalid_value', '$.capability'],
    [baseGrant({ capability: { tool: '*', effect: 'write', paths: [] } }), 'grant.invalid_value', '$.capability.tool'],
    [baseGrant({ capability: { tool: 'edit', effect: 'readonly', paths: [] } }), 'grant.invalid_value', '$.capability.effect'],
    [baseGrant({ capability: { tool: 'edit', effect: 'write', paths: 'src/a' } }), 'grant.invalid_value', '$.capability.paths'],
    [baseGrant({ capability: { tool: 'edit', effect: 'write', paths: ['src//a.ts'] } }), 'grant.invalid_value', '$.capability.paths[0]'],
    [baseGrant({ capability: { tool: 'edit', effect: 'write', paths: ['src/a.ts', 'src/a.ts'] } }), 'grant.invalid_value', '$.capability.paths[1]'],
    [baseGrant({ capability: { tool: 'edit', effect: 'write', paths: ['src/b.ts', 'src/a.ts'] } }), 'grant.invalid_value', '$.capability.paths[1]'],
    [baseGrant({ ttl: '0m' }), 'grant.invalid_value', '$.ttl'],
    [baseGrant({ ttl: 'session' }), 'grant.expiry_mismatch', '$.expiresAt'],
    [baseGrant({ ttl: '15m', expiresAt: null }), 'grant.expiry_mismatch', '$.expiresAt'],
    [baseGrant({ expiresAt: BASE_TIME + TTL_15M + 1 }), 'grant.expiry_mismatch', '$.expiresAt'],
    [baseGrant({ issuedAt: -1 }), 'grant.invalid_value', '$.issuedAt'],
    [baseGrant({ issuedAt: 'now' }), 'grant.invalid_value', '$.issuedAt'],
    [baseGrant({ maxUses: 0 }), 'grant.uses_invalid', '$.maxUses'],
    [baseGrant({ maxUses: 1.5 }), 'grant.uses_invalid', '$.maxUses'],
    [baseGrant({ usesUsed: -1 }), 'grant.uses_invalid', '$.usesUsed'],
    [baseGrant({ usesUsed: 4 }), 'grant.uses_invalid', '$.usesUsed'],
    [baseGrant({ source: 'bot' }), 'grant.invalid_value', '$.source'],
    [baseGrant({ issuedBy: '' }), 'grant.invalid_value', '$.issuedBy'],
    [baseGrant({ revoked: 'no' }), 'grant.revoked_invalid', '$.revoked'],
    [baseGrant({ revoked: true }), 'grant.revoked_invalid', '$.revokedAt'],
    [baseGrant({ revoked: false, revokedAt: BASE_TIME }), 'grant.revoked_invalid', '$.revokedAt'],
    [baseGrant({ revoked: true, revokedAt: 'yesterday' }), 'grant.revoked_invalid', '$.revokedAt'],
    [baseGrant({ revokeReason: 5 }), 'grant.invalid_value', '$.revokeReason'],
    [baseGrant({ revokeReason: 'x'.repeat(257) }), 'grant.invalid_value', '$.revokeReason'],
    [baseGrant({ expiresAt: undefined }), 'grant.missing_field', '$.expiresAt'],
  ];
  for (const [grant, code, path] of cases) expectShapeError(grant, code, path);
});

test('checkGrantAgainstRule verifies the grant stays within ask rule bounds', () => {
  const rule = baseRule();
  const ok = checkGrantAgainstRule(baseGrant(), rule);
  assert.equal(ok.ok, true, ok.ok ? '' : ok.message);

  const sessionOk = checkGrantAgainstRule(baseGrant({ ttl: 'session', expiresAt: null }), rule);
  assert.equal(sessionOk.ok, true);

  const ruleScopeGrant = checkGrantAgainstRule(baseGrant({ scope: 'rule' }), rule);
  assert.equal(ruleScopeGrant.ok, true);

  const violations = [
    [baseGrant({ id: 'Bad Id' }), baseRule(), 'grant_malformed'],
    [baseGrant(), baseRule({ action: 'allow', grant: undefined }), 'rule_not_ask'],
    [baseGrant(), baseRule({ action: 'deny', grant: undefined }), 'rule_not_ask'],
    [baseGrant(), baseRule({ grant: undefined }), 'grant_bounds_missing'],
    [baseGrant({ ruleId: 'other-rule' }), rule, 'rule_mismatch'],
    [baseGrant({ scope: 'rule' }), baseRule({ grant: { ...rule.grant, scopes: ['call'] } }), 'scope_not_allowed'],
    [baseGrant({ capability: { tool: 'read', effect: 'write', paths: ['src/a.ts'] } }), rule, 'capability_too_wide'],
    [baseGrant({ capability: { tool: 'edit', effect: 'read', paths: ['src/a.ts'] } }), rule, 'capability_too_wide'],
    [baseGrant({ capability: { tool: 'edit', effect: 'write', paths: ['docs/readme.md'] } }), rule, 'capability_too_wide'],
    [baseGrant({ capability: { tool: 'edit', effect: 'write', paths: [] } }), rule, 'capability_too_wide'],
    [
      baseGrant({ capability: { tool: 'mystery', effect: 'unknown', paths: [] } }),
      baseRule({ match: { tools: ['mystery'], effects: ['execute'] } }),
      'capability_too_wide',
    ],
    [
      baseGrant({ capability: { tool: 'mystery', effect: 'unknown', paths: ['src/a.ts'] } }),
      baseRule({ match: { paths: ['src/**'] } }),
      'capability_too_wide',
    ],
    [
      baseGrant({ ttl: '1h', expiresAt: BASE_TIME + 60 * 60 * 1000 }),
      baseRule({ grant: { ...rule.grant, ttl: ['15m'] } }),
      'ttl_not_allowed',
    ],
    [
      baseGrant({ ttl: 'session', expiresAt: null }),
      baseRule({ grant: { ...rule.grant, ttl: ['15m'] } }),
      'ttl_not_allowed',
    ],
    [
      baseGrant({ ttl: '1h', expiresAt: BASE_TIME + 60 * 60 * 1000 }),
      baseRule({ grant: { ...rule.grant, ttl: ['15m', '1h', '2h'], maxTtl: '30m' } }),
      'ttl_exceeds_max',
    ],
    [
      baseGrant({ maxUses: 11 }),
      baseRule({ grant: { ...rule.grant, maxUses: 10 } }),
      'uses_exceed_max',
    ],
  ];
  for (const [grant, candidateRule, code] of violations) {
    const result = checkGrantAgainstRule(grant, candidateRule);
    assert.equal(result.ok, false, `expected ${code}`);
    assert.equal(result.code, code);
    assert.ok(result.message.length > 0);
  }

  const multiPathRule = baseRule({ match: { paths: ['src/**', 'lib/**'] } });
  const multiPathGrant = baseGrant({ capability: { tool: 'edit', effect: 'write', paths: ['lib/a.ts', 'src/b.ts'] } });
  assert.equal(checkGrantAgainstRule(multiPathGrant, multiPathRule).ok, true);
});

test('grantStatus, isGrantActive, remainingUses and wall-clock boundaries', () => {
  const grant = baseGrant();
  assert.equal(grantStatus(grant, BASE_TIME), 'active');
  assert.equal(isGrantActive(grant, BASE_TIME), true);
  assert.equal(grantStatus(grant, BASE_TIME + TTL_15M - 1), 'active');
  assert.equal(grantStatus(grant, BASE_TIME - 1), 'not_yet_valid');
  assert.equal(grantStatus(grant, BASE_TIME + TTL_15M), 'expired');
  assert.equal(isGrantActive(grant, BASE_TIME + TTL_15M), false);
  assert.equal(remainingUses(grant), 3);

  const sessionGrant = baseGrant({ ttl: 'session', expiresAt: null });
  assert.equal(grantStatus(sessionGrant, BASE_TIME + 10 ** 12), 'active');

  const revoked = baseGrant({ revoked: true, revokedAt: BASE_TIME + 1 });
  assert.equal(grantStatus(revoked, BASE_TIME + 2), 'revoked');
  assert.equal(grantStatus(revoked, BASE_TIME + TTL_15M + 1), 'revoked');

  const exhausted = baseGrant({ usesUsed: 3 });
  assert.equal(grantStatus(exhausted, BASE_TIME + 1), 'exhausted');
  assert.equal(isGrantActive(exhausted, BASE_TIME + 1), false);
  assert.equal(remainingUses(exhausted), 0);

  const partial = baseGrant({ usesUsed: 2 });
  assert.equal(remainingUses(partial), 1);

  assert.equal(grantStatus(baseGrant({ usesUsed: 9 }), BASE_TIME), 'malformed');
  assert.equal(grantStatus(grant, Number.NaN), 'malformed');
  assert.equal(isGrantActive(null, BASE_TIME), false);
  assert.equal(remainingUses(null), 0);
});

test('consumeGrantUse increments uses immutably and stops at exhaustion', () => {
  const original = baseGrant({ maxUses: 2 });
  const first = consumeGrantUse(original, BASE_TIME + 1);
  assert.equal(first.ok, true);
  assert.equal(first.grant.usesUsed, 1);
  assert.equal(original.usesUsed, 0);
  assert.equal(remainingUses(first.grant), 1);

  const second = consumeGrantUse(first.grant, BASE_TIME + 2);
  assert.equal(second.ok, true);
  assert.equal(second.grant.usesUsed, 2);
  assert.equal(remainingUses(second.grant), 0);

  const third = consumeGrantUse(second.grant, BASE_TIME + 3);
  assert.deepEqual(third, { ok: false, status: 'exhausted' });
  assert.equal(second.grant.usesUsed, 2);

  const expired = consumeGrantUse(baseGrant(), BASE_TIME + TTL_15M);
  assert.deepEqual(expired, { ok: false, status: 'expired' });
  const revoked = consumeGrantUse(baseGrant({ revoked: true, revokedAt: BASE_TIME }), BASE_TIME + 1);
  assert.deepEqual(revoked, { ok: false, status: 'revoked' });
  const early = consumeGrantUse(baseGrant(), BASE_TIME - 1);
  assert.deepEqual(early, { ok: false, status: 'not_yet_valid' });
  const malformed = consumeGrantUse(null, BASE_TIME);
  assert.deepEqual(malformed, { ok: false, status: 'malformed' });
  const badNow = consumeGrantUse(baseGrant(), Number.POSITIVE_INFINITY);
  assert.deepEqual(badNow, { ok: false, status: 'malformed' });
});

test('revokeGrant is immutable, idempotent for revoked grants and validates input', () => {
  const original = baseGrant();
  const result = revokeGrant(original, BASE_TIME + 100, 'owner revoked');
  assert.equal(result.ok, true);
  assert.equal(result.grant.revoked, true);
  assert.equal(result.grant.revokedAt, BASE_TIME + 100);
  assert.equal(result.grant.revokeReason, 'owner revoked');
  assert.equal(original.revoked, false);
  assert.equal(grantStatus(result.grant, BASE_TIME + 101), 'revoked');

  const noReason = revokeGrant(original, BASE_TIME + 100);
  assert.equal(noReason.ok, true);
  assert.equal('revokeReason' in noReason.grant, false);

  const again = revokeGrant(result.grant, BASE_TIME + 200, 'other');
  assert.equal(again.ok, true);
  assert.equal(again.grant.revokedAt, BASE_TIME + 100);
  assert.equal(again.grant.revokeReason, 'owner revoked');

  assert.deepEqual(revokeGrant(original, -1), { ok: false, code: 'revoke_time_invalid' });
  assert.deepEqual(revokeGrant(original, Number.NaN), { ok: false, code: 'revoke_time_invalid' });
  assert.deepEqual(revokeGrant(original, 'now'), { ok: false, code: 'revoke_time_invalid' });
  assert.deepEqual(revokeGrant(original, BASE_TIME, 5), { ok: false, code: 'revoke_reason_invalid' });
  assert.deepEqual(revokeGrant(original, BASE_TIME, 'x'.repeat(257)), { ok: false, code: 'revoke_reason_invalid' });
  assert.deepEqual(revokeGrant(original, BASE_TIME, 'bad\nreason'), { ok: false, code: 'revoke_reason_invalid' });
  assert.deepEqual(revokeGrant(null, BASE_TIME), { ok: false, code: 'grant_malformed' });
});

test('grantCoversCapability handles call and rule scopes', () => {
  const rule = baseRule();
  const agent = { role: 'main', sessionId: 'root' };

  const callGrant = baseGrant({
    capability: { tool: 'edit', effect: 'write', paths: ['src/a.ts', 'src/b.ts'] },
  });
  assert.equal(grantCoversCapability(callGrant, { tool: 'edit', effect: 'write', paths: ['src/a.ts'] }), true);
  assert.equal(grantCoversCapability(callGrant, { tool: 'edit', effect: 'write', paths: ['./src//b.ts'] }), true);
  assert.equal(grantCoversCapability(callGrant, { tool: 'edit', effect: 'write', paths: ['src/c.ts'] }), false);
  assert.equal(grantCoversCapability(callGrant, { tool: 'edit', effect: 'write', paths: [] }), false);
  assert.equal(grantCoversCapability(callGrant, { tool: 'edit', effect: 'write', paths: ['../src/a.ts'] }), false);
  assert.equal(grantCoversCapability(callGrant, { tool: 'read', effect: 'write', paths: ['src/a.ts'] }), false);
  assert.equal(grantCoversCapability(callGrant, { tool: 'edit', effect: 'read', paths: ['src/a.ts'] }), false);

  const emptyGrant = baseGrant({ capability: { tool: 'bash', effect: 'execute', paths: [] } });
  assert.equal(grantCoversCapability(emptyGrant, { tool: 'bash', effect: 'execute', paths: [] }), true);
  assert.equal(grantCoversCapability(emptyGrant, { tool: 'bash', effect: 'execute', paths: ['src/a.ts'] }), false);

  const ruleGrant = baseGrant({ scope: 'rule' });
  assert.deepEqual(
    grantCoversCapability(ruleGrant, { tool: 'edit', effect: 'write', paths: ['src/other.ts'] }, rule, agent),
    true,
  );
  assert.deepEqual(
    grantCoversCapability(ruleGrant, { tool: 'edit', effect: 'write', paths: ['docs/a.md'] }, rule, agent),
    false,
  );
  assert.equal(grantCoversCapability(ruleGrant, { tool: 'edit', effect: 'write', paths: ['src/other.ts'] }, undefined, agent), false);
  assert.equal(grantCoversCapability(ruleGrant, { tool: 'edit', effect: 'write', paths: ['src/other.ts'] }, rule, undefined), false);
  assert.equal(grantCoversCapability(ruleGrant, { tool: 'edit', effect: 'write', paths: ['src/other.ts'] }, baseRule({ id: 'other' }), agent), false);
  const tooWideGrant = baseGrant({ scope: 'rule', capability: { tool: 'edit', effect: 'write', paths: ['docs/x.md'] } });
  assert.equal(grantCoversCapability(tooWideGrant, { tool: 'edit', effect: 'write', paths: ['src/a.ts'] }, rule, agent), false);
  assert.equal(grantCoversCapability(null, { tool: 'edit', effect: 'write', paths: [] }), false);
});

test('agent selectors match known roles, presets and fail closed on unknown role', () => {
  const main = { role: 'main', sessionId: 'root' };
  const presetMain = { role: 'main', sessionId: 'root', preset: 'reviewer' };
  const sub = { role: 'subagent', sessionId: 'child', preset: 'reviewer' };
  const unknown = { role: 'unknown', sessionId: 'x', preset: 'reviewer' };

  assert.equal(matchesAgentSelector(main, 'main'), true);
  assert.equal(matchesAgentSelector(main, 'subagent'), false);
  assert.equal(matchesAgentSelector(main, 'preset:reviewer'), false);
  assert.equal(matchesAgentSelector(presetMain, 'preset:reviewer'), true);
  assert.equal(matchesAgentSelector(presetMain, 'main'), true);
  assert.equal(matchesAgentSelector(sub, 'subagent'), true);
  assert.equal(matchesAgentSelector(sub, 'main'), false);
  assert.equal(matchesAgentSelector(sub, 'preset:reviewer'), true);
  assert.equal(matchesAgentSelector(sub, 'preset:other'), false);
  assert.equal(matchesAgentSelector(unknown, 'main'), false);
  assert.equal(matchesAgentSelector(unknown, 'subagent'), false);
  assert.equal(matchesAgentSelector(unknown, 'preset:reviewer'), false);
  assert.equal(matchesAgentSelector(unknown, 'bad'), false);

  assert.equal(matchesAgentSelectors(sub, ['main', 'preset:reviewer']), true);
  assert.equal(matchesAgentSelectors(sub, ['main']), false);
  assert.equal(matchesAgentSelectors(sub, []), false);
});

test('resolveSubagentAncestry follows subagent chains and stops at non-subagents', () => {
  const main = { role: 'main', sessionId: 'root' };
  const rootNode = { sessionId: 'root' };
  const sub = { role: 'subagent', sessionId: 'child' };
  const childNode = { sessionId: 'child', origin: 'subagent', parentSession: 'root' };

  assert.deepEqual(resolveSubagentAncestry(main, [rootNode]), { ok: true, sessionIds: ['root'] });
  assert.deepEqual(resolveSubagentAncestry({ role: 'unknown', sessionId: 'x' }, []), { ok: true, sessionIds: ['x'] });
  assert.deepEqual(resolveSubagentAncestry(sub, [childNode, rootNode]), { ok: true, sessionIds: ['child', 'root'] });

  const nested = resolveSubagentAncestry(
    { role: 'subagent', sessionId: 'grand' },
    [
      { sessionId: 'grand', origin: 'subagent', parentSession: 'child' },
      childNode,
      rootNode,
    ],
  );
  assert.deepEqual(nested, { ok: true, sessionIds: ['grand', 'child', 'root'] });

  const forkParent = resolveSubagentAncestry(
    { role: 'subagent', sessionId: 'child' },
    [
      { sessionId: 'child', origin: 'subagent', parentSession: 'fork' },
      { sessionId: 'fork', parentSession: 'root' },
      rootNode,
    ],
  );
  assert.deepEqual(forkParent, { ok: true, sessionIds: ['child', 'fork'] });

  const sideParent = resolveSubagentAncestry(
    { role: 'subagent', sessionId: 'child' },
    [
      { sessionId: 'child', origin: 'subagent', parentSession: 'side' },
      { sessionId: 'side', origin: 'side', parentSession: 'root' },
      rootNode,
    ],
  );
  assert.deepEqual(sideParent, { ok: true, sessionIds: ['child', 'side'] });

  const mainFork = resolveSubagentAncestry(
    { role: 'main', sessionId: 'fork', parentSession: 'root' },
    [{ sessionId: 'fork', parentSession: 'root' }, rootNode],
  );
  assert.deepEqual(mainFork, { ok: true, sessionIds: ['fork'] });
});

test('resolveSubagentAncestry rejects invalid lineage fail closed', () => {
  const sub = { role: 'subagent', sessionId: 'child' };
  const cases = [
    [sub, null, 'lineage.not_array'],
    [sub, [], 'lineage.empty'],
    [sub, [{ sessionId: 'other', origin: 'subagent', parentSession: 'root' }], 'lineage.mismatch'],
    [sub, [{ sessionId: 'child', parentSession: 'root' }], 'lineage.origin_mismatch'],
    [sub, [{ sessionId: 'child', origin: 'subagent' }], 'lineage.missing_parent'],
    [sub, [{ sessionId: 'child', origin: 'subagent', parentSession: 'root' }], 'lineage.incomplete'],
    [
      sub,
      [{ sessionId: 'child', origin: 'subagent', parentSession: 'parent' }, { sessionId: 'other', origin: 'subagent' }],
      'lineage.incomplete',
    ],
    [
      sub,
      [
        { sessionId: 'child', origin: 'subagent', parentSession: 'parent' },
        { sessionId: 'parent', origin: 'subagent', parentSession: 'child' },
      ],
      'lineage.cycle',
    ],
    [
      sub,
      [
        { sessionId: 'child', origin: 'subagent', parentSession: 'parent' },
        { sessionId: 'parent', origin: 'subagent', parentSession: 'parent' },
      ],
      'lineage.cycle',
    ],
  ];
  for (const [agent, lineage, code] of cases) {
    const result = resolveSubagentAncestry(agent, lineage);
    assert.equal(result.ok, false, code);
    assert.equal(result.code, code);
  }

  const deepLineage = [];
  for (let index = 0; index <= 33; index += 1) {
    deepLineage.push({
      sessionId: `s${index}`,
      origin: index === 33 ? undefined : 'subagent',
      parentSession: index === 33 ? undefined : `s${index + 1}`,
    });
  }
  const tooDeep = resolveSubagentAncestry({ role: 'subagent', sessionId: 's0' }, deepLineage);
  assert.equal(tooDeep.ok, false);
  assert.equal(tooDeep.code, 'lineage.too_deep');
});

test('matchesRuleCapability checks base selectors and all paths', () => {
  const rule = baseRule();
  const main = { role: 'main', sessionId: 'root' };
  const sub = { role: 'subagent', sessionId: 'child' };
  const unknown = { role: 'unknown', sessionId: 'x' };

  assert.equal(matchesRuleCapability(rule, { tool: 'edit', effect: 'write', paths: ['src/a.ts'] }, main), true);
  assert.equal(matchesRuleCapability(rule, { tool: 'edit', effect: 'write', paths: ['src/a.ts', 'src/b.ts'] }, sub), true);
  assert.equal(matchesRuleCapability(rule, { tool: 'edit', effect: 'write', paths: ['src/a.ts', 'docs/a.md'] }, main), false);
  assert.equal(matchesRuleCapability(rule, { tool: 'edit', effect: 'write', paths: [] }, main), false);
  assert.equal(matchesRuleCapability(rule, { tool: 'edit', effect: 'read', paths: ['src/a.ts'] }, main), false);
  assert.equal(matchesRuleCapability(rule, { tool: 'read', effect: 'write', paths: ['src/a.ts'] }, main), false);
  assert.equal(matchesRuleCapability(rule, { tool: 'edit', effect: 'write', paths: ['src/a.ts'] }, unknown), false);

  const toolOnly = baseRule({ match: { tools: ['mystery'] } });
  assert.equal(matchesRuleCapability(toolOnly, { tool: 'mystery', effect: 'unknown', paths: [] }, main), true);
  const effectsOnly = baseRule({ match: { effects: ['execute'] } });
  assert.equal(matchesRuleCapability(effectsOnly, { tool: 'mystery', effect: 'unknown', paths: [] }, main), false);
  assert.equal(matchesRuleCapability(effectsOnly, { tool: 'bash', effect: 'execute', paths: [] }, main), true);
});

test('parseDurationMs rejects hostile, overflowing and malformed durations', () => {
  for (const value of [
    null,
    15,
    '',
    '0s',
    '-1s',
    '1.5m',
    '1 m',
    '1e3s',
    ' 15m',
    '15m ',
    '999999999d',
    '31d',
    '30d1s',
    '15M',
    '15minutes',
    's',
    '\u000015m',
  ]) {
    assert.equal(parseDurationMs(value), null, String(value));
  }
  assert.equal(parseDurationMs('30d'), 30 * 24 * 60 * 60 * 1000);
  assert.equal(parseDurationMs('1ms'), 1);
  assert.equal(parseDurationMs('15m'), 15 * 60 * 1000);
});

test('validateGrantShape rejects non-finite timestamps and huge grants', () => {
  const grant = {
    id: 'g-1',
    tenantId: 'acme',
    sessionId: 's-1',
    ruleId: 'edit-ask',
    policyHash: 'sha256:x',
    scope: 'call',
    capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    ttl: '15m',
    issuedAt: BASE_TIME,
    expiresAt: BASE_TIME + TTL_15M,
    maxUses: 2,
    usesUsed: 0,
    source: 'approval',
    issuedBy: 'owner',
    revoked: false,
  };
  assert.equal(validateGrantShape(grant).ok, true);
  for (const bad of [
    { ...grant, issuedAt: Number.NaN },
    { ...grant, issuedAt: Number.POSITIVE_INFINITY },
    { ...grant, expiresAt: Number.MAX_VALUE },
    { ...grant, maxUses: 1_000_001 },
    { ...grant, usesUsed: 3 },
    { ...grant, capability: { ...grant.capability, paths: ['src/../app.ts'] } },
    { ...grant, capability: { ...grant.capability, paths: ['a'.repeat(2000)] } },
  ]) {
    assert.equal(validateGrantShape(bad).ok, false);
  }
});
