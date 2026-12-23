import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parsePolicyJson, validatePolicy } from '../src/core/index.ts';

function validRule(overrides = {}) {
  return { id: 'r1', match: { tools: ['read'] }, action: 'allow', ...overrides };
}

function validPolicy(overrides = {}) {
  return {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [validRule()],
    sessionProfiles: [],
    ...overrides,
  };
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function expectInvalid(raw, expected) {
  const result = validatePolicy(raw);
  assert.equal(result.ok, false, `expected invalid policy for ${JSON.stringify(expected)}`);
  const match = result.errors.find(issue =>
    issue.path === expected.path && issue.code === expected.code
    && (expected.params === undefined
      || Object.entries(expected.params).every(([key, value]) => issue.params?.[key] === value)));
  assert.notEqual(
    match,
    undefined,
    `missing issue ${JSON.stringify(expected)} in ${JSON.stringify(result.errors, null, 2)}`,
  );
  assert.equal(typeof match.message, 'string');
  assert.ok(match.message.length > 0);
}

test('validatePolicy normalizes defaults without mutating input', () => {
  const raw = validPolicy();
  const snapshot = clone(raw);
  const result = validatePolicy(raw);
  assert.equal(result.ok, true);
  assert.deepEqual(result.policy, {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [{ id: 'r1', match: { tools: ['read'] }, action: 'allow' }],
    sessionProfiles: [],
  });
  assert.deepEqual(raw, snapshot);
});

test('validatePolicy accepts a full v1 policy and normalizes optional fields', () => {
  const raw = {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'allow',
    rules: [
      {
        id: 'read-src',
        match: { tools: ['read', 'glob', 'grep'], effects: ['read'], paths: ['./src//**'], agents: ['main', 'subagent'] },
        action: 'allow',
      },
      {
        id: 'edit-ask',
        match: { tools: ['edit', 'write'], effects: ['write'], paths: ['src/**'] },
        action: 'ask',
        grant: {
          ttl: ['15m', '1h', 'session'],
          maxTtl: '8h',
          maxUses: 50,
          subagents: true,
          agents: ['main', 'preset:reviewer'],
          scopes: ['call', 'rule'],
        },
      },
      {
        id: 'shell-ask',
        match: { tools: ['bash', 'pwsh'] },
        action: 'ask',
        grant: { ttl: ['15m'], maxUses: 10, subagents: false },
      },
    ],
    sessionProfiles: [
      {
        id: 'readonly',
        title: { en: 'Read only', ru: 'Только чтение' },
        defaultAction: 'deny',
        rules: [{ ruleId: 'read-src', action: 'ask' }],
      },
      { id: 'empty' },
    ],
  };

  const result = validatePolicy(raw);
  assert.equal(result.ok, true, result.ok ? '' : JSON.stringify(result.errors, null, 2));
  assert.deepEqual(result.policy.rules[0].match, {
    tools: ['read', 'glob', 'grep'],
    effects: ['read'],
    paths: ['src/**'],
    agents: ['main', 'subagent'],
  });
  assert.deepEqual(result.policy.rules[1].grant, {
    ttl: ['15m', '1h', 'session'],
    maxTtl: '8h',
    maxUses: 50,
    subagents: true,
    agents: ['main', 'preset:reviewer'],
    scopes: ['call', 'rule'],
  });
  assert.deepEqual(result.policy.rules[2].grant, {
    ttl: ['15m'],
    maxUses: 10,
    subagents: false,
    scopes: ['call'],
  });
  assert.deepEqual(result.policy.sessionProfiles, [
    {
      id: 'readonly',
      title: { en: 'Read only', ru: 'Только чтение' },
      defaultAction: 'deny',
      rules: [{ ruleId: 'read-src', action: 'ask' }],
    },
    { id: 'empty', rules: [] },
  ]);
});

test('validatePolicy rejects malformed root documents', () => {
  const cases = [
    { raw: null, path: '$', code: 'policy.not_object' },
    { raw: 1, path: '$', code: 'policy.not_object' },
    { raw: [], path: '$', code: 'policy.not_object' },
    { raw: 'policy', path: '$', code: 'policy.not_object' },
    { raw: { ...validPolicy(), version: undefined }, path: '$.version', code: 'policy.missing_field' },
    { raw: { ...validPolicy(), version: 2 }, path: '$.version', code: 'policy.unsupported_version', params: { version: 2 } },
    { raw: { ...validPolicy(), version: '1' }, path: '$.version', code: 'policy.invalid_type' },
    { raw: { ...validPolicy(), extra: true }, path: '$.extra', code: 'policy.unknown_field', params: { field: 'extra' } },
    { raw: { ...validPolicy(), tenantId: undefined }, path: '$.tenantId', code: 'policy.missing_field' },
    { raw: { ...validPolicy(), tenantId: '' }, path: '$.tenantId', code: 'tenant.invalid' },
    { raw: { ...validPolicy(), tenantId: 'bad id!' }, path: '$.tenantId', code: 'tenant.invalid' },
    { raw: { ...validPolicy(), tenantId: 'a'.repeat(129) }, path: '$.tenantId', code: 'tenant.invalid' },
    { raw: { ...validPolicy(), defaultAction: 'maybe' }, path: '$.defaultAction', code: 'action.invalid', params: { value: 'maybe' } },
    { raw: { ...validPolicy(), defaultAction: 3 }, path: '$.defaultAction', code: 'policy.invalid_type' },
    { raw: { ...validPolicy(), rules: undefined }, path: '$.rules', code: 'policy.missing_field' },
    { raw: { ...validPolicy(), rules: {} }, path: '$.rules', code: 'policy.invalid_type' },
    {
      raw: { ...validPolicy(), rules: Array.from({ length: 257 }, (_, index) => validRule({ id: `r${index}` })) },
      path: '$.rules',
      code: 'policy.too_many_items',
      params: { max: 256 },
    },
  ];
  for (const item of cases) expectInvalid(item.raw, item);
});

test('validatePolicy rejects malformed rules and match selectors', () => {
  const cases = [
    { raw: validPolicy({ rules: [null] }), path: '$.rules[0]', code: 'policy.invalid_type' },
    { raw: validPolicy({ rules: [validRule({ extra: 1 })] }), path: '$.rules[0].extra', code: 'policy.unknown_field' },
    { raw: validPolicy({ rules: [validRule({ id: undefined })] }), path: '$.rules[0].id', code: 'policy.missing_field' },
    { raw: validPolicy({ rules: [validRule({ id: 'Bad Id' })] }), path: '$.rules[0].id', code: 'rule.id_invalid' },
    { raw: validPolicy({ rules: [validRule(), validRule()] }), path: '$.rules[1].id', code: 'rule.duplicate_id', params: { id: 'r1' } },
    { raw: validPolicy({ rules: [validRule({ match: undefined })] }), path: '$.rules[0].match', code: 'policy.missing_field' },
    { raw: validPolicy({ rules: [validRule({ match: {} })] }), path: '$.rules[0].match', code: 'rule.match_empty' },
    { raw: validPolicy({ rules: [validRule({ match: { tools: ['read'], extra: true } })] }), path: '$.rules[0].match.extra', code: 'policy.unknown_field' },
    { raw: validPolicy({ rules: [validRule({ match: { tools: [] } })] }), path: '$.rules[0].match.tools', code: 'array.empty' },
    { raw: validPolicy({ rules: [validRule({ match: { tools: 'read' } })] }), path: '$.rules[0].match.tools', code: 'policy.invalid_type' },
    { raw: validPolicy({ rules: [validRule({ match: { tools: ['read', 1] } })] }), path: '$.rules[0].match.tools[1]', code: 'policy.invalid_type' },
    { raw: validPolicy({ rules: [validRule({ match: { tools: ['*'] } })] }), path: '$.rules[0].match.tools[0]', code: 'tool.invalid_name' },
    { raw: validPolicy({ rules: [validRule({ match: { tools: ['read', 'read'] } })] }), path: '$.rules[0].match.tools[1]', code: 'tool.duplicate', params: { tool: 'read' } },
    {
      raw: validPolicy({ rules: [validRule({ match: { tools: Array.from({ length: 65 }, (_, index) => `t${index}`) } })] }),
      path: '$.rules[0].match.tools',
      code: 'policy.too_many_items',
      params: { max: 64 },
    },
    { raw: validPolicy({ rules: [validRule({ match: { effects: ['unknown'] } })] }), path: '$.rules[0].match.effects[0]', code: 'effect.invalid', params: { value: 'unknown' } },
    { raw: validPolicy({ rules: [validRule({ match: { effects: ['read', 'read'] } })] }), path: '$.rules[0].match.effects[1]', code: 'effect.duplicate' },
    { raw: validPolicy({ rules: [validRule({ match: { paths: [] } })] }), path: '$.rules[0].match.paths', code: 'array.empty' },
    { raw: validPolicy({ rules: [validRule({ match: { paths: ['***'] } })] }), path: '$.rules[0].match.paths[0]', code: 'pattern.invalid', params: { reason: 'pattern.invalid_wildcard' } },
    { raw: validPolicy({ rules: [validRule({ match: { paths: ['src/**', './src//**'] } })] }), path: '$.rules[0].match.paths[1]', code: 'pattern.duplicate', params: { pattern: 'src/**' } },
    {
      raw: validPolicy({ rules: [validRule({ match: { paths: Array.from({ length: 65 }, (_, index) => `p${index}`) } })] }),
      path: '$.rules[0].match.paths',
      code: 'policy.too_many_items',
      params: { max: 64 },
    },
    { raw: validPolicy({ rules: [validRule({ match: { agents: ['admin'] } })] }), path: '$.rules[0].match.agents[0]', code: 'agent.invalid', params: { value: 'admin' } },
    { raw: validPolicy({ rules: [validRule({ match: { agents: ['preset:'] } })] }), path: '$.rules[0].match.agents[0]', code: 'agent.invalid' },
    { raw: validPolicy({ rules: [validRule({ match: { agents: ['main', 'main'] } })] }), path: '$.rules[0].match.agents[1]', code: 'agent.duplicate' },
    { raw: validPolicy({ rules: [validRule({ action: undefined })] }), path: '$.rules[0].action', code: 'policy.missing_field' },
    { raw: validPolicy({ rules: [validRule({ action: 'permit' })] }), path: '$.rules[0].action', code: 'action.invalid' },
  ];
  for (const item of cases) expectInvalid(item.raw, item);
});

test('validatePolicy rejects malformed grants and grants on non-ask rules', () => {
  const grant = { ttl: ['15m'], maxUses: 10, subagents: false };
  const askRule = (grantOverride, action = 'ask') => validRule({ action, grant: { ...grant, ...grantOverride } });

  const cases = [
    { raw: validPolicy({ rules: [validRule({ grant })] }), path: '$.rules[0].grant', code: 'rule.grant_not_allowed' },
    { raw: validPolicy({ rules: [askRule({}, 'deny')] }), path: '$.rules[0].grant', code: 'rule.grant_not_allowed' },
    { raw: validPolicy({ rules: [askRule({ extra: 1 })] }), path: '$.rules[0].grant.extra', code: 'policy.unknown_field' },
    { raw: validPolicy({ rules: [validRule({ action: 'ask', grant: { maxUses: 1, subagents: false } })] }), path: '$.rules[0].grant.ttl', code: 'policy.missing_field' },
    { raw: validPolicy({ rules: [askRule({ ttl: [] })] }), path: '$.rules[0].grant.ttl', code: 'array.empty' },
    { raw: validPolicy({ rules: [askRule({ ttl: ['0m'] })] }), path: '$.rules[0].grant.ttl[0]', code: 'grant.ttl_invalid' },
    { raw: validPolicy({ rules: [askRule({ ttl: ['15min'] })] }), path: '$.rules[0].grant.ttl[0]', code: 'grant.ttl_invalid' },
    { raw: validPolicy({ rules: [askRule({ ttl: ['31d'] })] }), path: '$.rules[0].grant.ttl[0]', code: 'grant.ttl_invalid' },
    { raw: validPolicy({ rules: [askRule({ ttl: [15] })] }), path: '$.rules[0].grant.ttl[0]', code: 'policy.invalid_type' },
    { raw: validPolicy({ rules: [askRule({ ttl: ['15m', '900s'] })] }), path: '$.rules[0].grant.ttl[1]', code: 'grant.ttl_duplicate', params: { value: '900s' } },
    { raw: validPolicy({ rules: [askRule({ ttl: Array.from({ length: 9 }, (_, index) => `${index + 1}m`) })] }), path: '$.rules[0].grant.ttl', code: 'policy.too_many_items', params: { max: 8 } },
    { raw: validPolicy({ rules: [askRule({ maxTtl: '8x' })] }), path: '$.rules[0].grant.maxTtl', code: 'grant.max_ttl_invalid' },
    { raw: validPolicy({ rules: [askRule({ ttl: ['1h'], maxTtl: '30m' })] }), path: '$.rules[0].grant.maxTtl', code: 'grant.max_ttl_too_small' },
    { raw: validPolicy({ rules: [validRule({ action: 'ask', grant: { ttl: ['15m'], subagents: false } })] }), path: '$.rules[0].grant.maxUses', code: 'policy.missing_field' },
    { raw: validPolicy({ rules: [askRule({ maxUses: 0 })] }), path: '$.rules[0].grant.maxUses', code: 'grant.max_uses_invalid' },
    { raw: validPolicy({ rules: [askRule({ maxUses: 1.5 })] }), path: '$.rules[0].grant.maxUses', code: 'grant.max_uses_invalid' },
    { raw: validPolicy({ rules: [askRule({ maxUses: 1000001 })] }), path: '$.rules[0].grant.maxUses', code: 'grant.max_uses_invalid' },
    { raw: validPolicy({ rules: [validRule({ action: 'ask', grant: { ttl: ['15m'], maxUses: 1 } })] }), path: '$.rules[0].grant.subagents', code: 'policy.missing_field' },
    { raw: validPolicy({ rules: [askRule({ subagents: 'yes' })] }), path: '$.rules[0].grant.subagents', code: 'grant.subagents_invalid' },
    { raw: validPolicy({ rules: [askRule({ scopes: [] })] }), path: '$.rules[0].grant.scopes', code: 'array.empty' },
    { raw: validPolicy({ rules: [askRule({ scopes: ['team'] })] }), path: '$.rules[0].grant.scopes[0]', code: 'grant.scope_invalid' },
    { raw: validPolicy({ rules: [askRule({ scopes: ['call', 'call'] })] }), path: '$.rules[0].grant.scopes[1]', code: 'grant.scope_duplicate' },
    { raw: validPolicy({ rules: [askRule({ agents: ['admin'] })] }), path: '$.rules[0].grant.agents[0]', code: 'agent.invalid' },
    { raw: validPolicy({ rules: [askRule({ agents: ['main', 'main'] })] }), path: '$.rules[0].grant.agents[1]', code: 'agent.duplicate' },
    { raw: validPolicy({ rules: [validRule({ action: 'ask', grant: null })] }), path: '$.rules[0].grant', code: 'policy.invalid_type' },
  ];
  for (const item of cases) expectInvalid(item.raw, item);
});

test('validatePolicy validates sessionProfiles and tightening constraints', () => {
  const allowRule = validRule({ id: 'allow-r', action: 'allow' });
  const askRule = validRule({ id: 'ask-r', action: 'ask' });
  const denyRule = validRule({ id: 'deny-r', action: 'deny' });
  const baseWithRules = (profiles, defaultAction = 'deny') => validPolicy({
    defaultAction,
    rules: [allowRule, askRule, denyRule],
    sessionProfiles: profiles,
  });

  const cases = [
    { raw: baseWithRules('nope'), path: '$.sessionProfiles', code: 'policy.invalid_type' },
    {
      raw: baseWithRules(Array.from({ length: 65 }, (_, index) => ({ id: `p${index}` }))),
      path: '$.sessionProfiles',
      code: 'policy.too_many_items',
      params: { max: 64 },
    },
    { raw: baseWithRules([null]), path: '$.sessionProfiles[0]', code: 'policy.invalid_type' },
    { raw: baseWithRules([{ id: 'p1', extra: 1 }]), path: '$.sessionProfiles[0].extra', code: 'policy.unknown_field' },
    { raw: baseWithRules([{ id: 'Bad Id' }]), path: '$.sessionProfiles[0].id', code: 'profile.id_invalid' },
    { raw: baseWithRules([{ id: 'p1' }, { id: 'p1' }]), path: '$.sessionProfiles[1].id', code: 'profile.duplicate_id', params: { id: 'p1' } },
    { raw: baseWithRules([{ id: 'p1', title: { en: 'Only' } }]), path: '$.sessionProfiles[0].title.ru', code: 'policy.missing_field' },
    { raw: baseWithRules([{ id: 'p1', title: { en: 'x', ru: 'y', fr: 'z' } }]), path: '$.sessionProfiles[0].title.fr', code: 'policy.unknown_field' },
    { raw: baseWithRules([{ id: 'p1', title: { en: '', ru: 'y' } }]), path: '$.sessionProfiles[0].title.en', code: 'string.empty' },
    { raw: baseWithRules([{ id: 'p1', title: { en: 'x'.repeat(257), ru: 'y' } }]), path: '$.sessionProfiles[0].title.en', code: 'string.too_long', params: { max: 256 } },
    { raw: baseWithRules([{ id: 'p1', title: 'Read only' }]), path: '$.sessionProfiles[0].title', code: 'policy.invalid_type' },
    { raw: baseWithRules([{ id: 'p1', defaultAction: 'allow' }], 'deny'), path: '$.sessionProfiles[0].defaultAction', code: 'profile.default_action_loosen', params: { policyAction: 'deny', action: 'allow' } },
    { raw: baseWithRules([{ id: 'p1', rules: 'nope' }]), path: '$.sessionProfiles[0].rules', code: 'policy.invalid_type' },
    { raw: baseWithRules([{ id: 'p1', rules: [{ ruleId: 'missing', action: 'deny' }] }]), path: '$.sessionProfiles[0].rules[0].ruleId', code: 'profile.rule_unknown', params: { ruleId: 'missing' } },
    { raw: baseWithRules([{ id: 'p1', rules: [{ ruleId: 'allow-r', action: 'deny' }, { ruleId: 'allow-r', action: 'ask' }] }]), path: '$.sessionProfiles[0].rules[1].ruleId', code: 'profile.rule_duplicate', params: { ruleId: 'allow-r' } },
    { raw: baseWithRules([{ id: 'p1', rules: [{ ruleId: 'ask-r', action: 'allow' }] }]), path: '$.sessionProfiles[0].rules[0].action', code: 'profile.tightening_loosen', params: { ruleId: 'ask-r', policyAction: 'ask', action: 'allow' } },
    { raw: baseWithRules([{ id: 'p1', rules: [{ ruleId: 'deny-r', action: 'allow' }] }]), path: '$.sessionProfiles[0].rules[0].action', code: 'profile.tightening_loosen' },
    { raw: baseWithRules([{ id: 'p1', rules: [{ ruleId: 'allow-r', action: 'permit' }] }]), path: '$.sessionProfiles[0].rules[0].action', code: 'action.invalid' },
    {
      raw: baseWithRules([{ id: 'p1', rules: Array.from({ length: 257 }, (_, index) => ({ ruleId: `r${index}`, action: 'deny' })) }]),
      path: '$.sessionProfiles[0].rules',
      code: 'policy.too_many_items',
      params: { max: 256 },
    },
  ];
  for (const item of cases) expectInvalid(item.raw, item);

  const valid = validatePolicy(baseWithRules([
    { id: 'p1', defaultAction: 'deny', rules: [{ ruleId: 'allow-r', action: 'ask' }, { ruleId: 'ask-r', action: 'deny' }] },
  ], 'allow'));
  assert.equal(valid.ok, true, valid.ok ? '' : JSON.stringify(valid.errors, null, 2));
});

test('validatePolicy collects multiple field errors and handles unknown JSON keys safely', () => {
  const result = validatePolicy({ version: 1 });
  assert.equal(result.ok, false);
  const keys = result.errors.map(issue => `${issue.path}:${issue.code}`);
  assert.ok(keys.includes('$.tenantId:policy.missing_field'));
  assert.ok(keys.includes('$.rules:policy.missing_field'));

  const proto = validatePolicy(JSON.parse('{"version":1,"tenantId":"acme","rules":[],"__proto__":{"polluted":true}}'));
  assert.equal(proto.ok, false);
  assert.ok(proto.errors.some(issue => issue.code === 'policy.unknown_field' && issue.path === '$.__proto__'));
  assert.equal(Object.prototype.polluted, undefined);
});

test('parsePolicyJson validates text length and parses strict JSON only', () => {
  const ok = parsePolicyJson(JSON.stringify(validPolicy()));
  assert.equal(ok.ok, true);
  assert.equal(ok.policy.tenantId, 'acme');

  const badJson = parsePolicyJson('{');
  assert.equal(badJson.ok, false);
  assert.ok(badJson.errors.some(issue => issue.code === 'policy.invalid_json' && issue.path === '$'));

  const tooLarge = parsePolicyJson(`{}${' '.repeat(262144)}`);
  assert.equal(tooLarge.ok, false);
  assert.ok(tooLarge.errors.some(issue => issue.code === 'policy.too_large' && issue.params?.max === 262144));

  const notString = parsePolicyJson(123);
  assert.equal(notString.ok, false);
  assert.ok(notString.errors.some(issue => issue.code === 'policy.invalid_type' && issue.path === '$'));

  const trailing = parsePolicyJson(`${JSON.stringify(validPolicy())} {}`);
  assert.equal(trailing.ok, false);
  assert.ok(trailing.errors.some(issue => issue.code === 'policy.invalid_json'));

  const deepBad = parsePolicyJson('{"version":1,"tenantId":"acme","rules":{},"sessionProfiles":[]}');
  assert.equal(deepBad.ok, false);
  assert.ok(deepBad.errors.some(issue => issue.path === '$.rules' && issue.code === 'policy.invalid_type'));
});

test('validatePolicy never throws on hostile or random JSON-like values', () => {
  let state = 0x12345678;
  const random = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
  const atoms = [null, true, false, 0, 1, -1, 1.5, '', 'x', 'ask', 'allow', 'deny', [], {}];
  function randomValue(depth) {
    if (depth <= 0 || random() < 0.45) return atoms[Math.floor(random() * atoms.length)];
    if (random() < 0.5) {
      return Array.from({ length: Math.floor(random() * 5) }, () => randomValue(depth - 1));
    }
    const keys = ['version', 'tenantId', 'rules', 'id', 'match', 'tools', 'effects', 'paths', 'agents', 'action', 'grant', 'ttl', 'maxUses', 'subagents', 'sessionProfiles', 'title', 'extra'];
    const object = {};
    for (let index = 0; index < 1 + Math.floor(random() * 5); index += 1) {
      object[keys[Math.floor(random() * keys.length)]] = randomValue(depth - 1);
    }
    return object;
  }

  const started = performance.now();
  for (let iteration = 0; iteration < 500; iteration += 1) {
    const raw = randomValue(4);
    const result = validatePolicy(raw);
    assert.equal(typeof result.ok, 'boolean');
    if (result.ok) {
      assert.equal(result.policy.version, 1);
      assert.equal(typeof result.policy.tenantId, 'string');
      assert.ok(Array.isArray(result.policy.rules));
    } else {
      assert.ok(Array.isArray(result.errors));
      for (const issue of result.errors) {
        assert.equal(typeof issue.path, 'string');
        assert.equal(typeof issue.code, 'string');
        assert.equal(typeof issue.message, 'string');
      }
    }
  }
  const maxRules = {
    version: 1,
    tenantId: 'acme',
    rules: Array.from({ length: 256 }, (_, index) => validRule({ id: `r${index}` })),
    sessionProfiles: [],
  };
  const big = validatePolicy(maxRules);
  assert.equal(big.ok, true);
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 3000, `validator stress took ${elapsed.toFixed(1)}ms`);
});

test('parsePolicyJson survives deterministic fuzzing of hostile text without executing or throwing', () => {
  let state = 0xa11ce;
  const random = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
  const alphabet = '{}[]":,0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ/\\\n\t ';
  const started = performance.now();
  let parsedOk = 0;
  for (let iteration = 0; iteration < 400; iteration += 1) {
    const length = Math.floor(random() * 160);
    let text = '';
    for (let index = 0; index < length; index += 1) {
      text += alphabet[Math.floor(random() * alphabet.length)];
    }
    const result = parsePolicyJson(text);
    assert.equal(typeof result.ok, 'boolean');
    if (result.ok) {
      parsedOk += 1;
      assert.equal(result.policy.version, 1);
      assert.equal(typeof result.policy.tenantId, 'string');
    } else {
      assert.ok(Array.isArray(result.errors) && result.errors.length > 0);
      assert.equal(typeof result.errors[0].code, 'string');
    }
  }
  const deep = parsePolicyJson('['.repeat(50_000) + ']'.repeat(50_000));
  assert.equal(deep.ok, false);
  const huge = parsePolicyJson(`{"padding":"${'x'.repeat(262200)}"}`);
  assert.equal(huge.ok, false);
  assert.ok(huge.errors.some(issue => issue.code === 'policy.too_large'));
  const elapsed = performance.now() - started;
  assert.ok(elapsed < 3000, `parser fuzz took ${elapsed.toFixed(1)}ms`);
  assert.ok(parsedOk >= 0);
});
