import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import {
  mapPolicyIssueToForm,
  policyFormFromPolicy,
  policyFromForm,
  policyJsonFromForm,
} from '../src/client/policy-form.ts';
import { defaultPolicyDraft } from '../src/client/model.ts';
import { parsePolicyJson, validatePolicy } from '../src/core/index.ts';

const projectRoot = path.resolve(import.meta.dirname, '..');

function deepFreeze(value) {
  if (value === null || typeof value !== 'object') return value;
  for (const key of Object.keys(value)) deepFreeze(value[key]);
  return Object.freeze(value);
}

function fullPolicy() {
  return {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'ask',
    rules: [
      {
        id: 'read-src',
        match: {
          tools: ['read', 'list'],
          effects: ['read', 'execute'],
          paths: ['src/**', 'docs/*.md'],
          agents: ['main', 'subagent', 'preset:reviewer'],
        },
        action: 'ask',
        grant: {
          ttl: ['15m', 'session'],
          maxTtl: '1h',
          maxUses: 5,
          subagents: true,
          agents: ['subagent', 'preset:reviewer'],
          scopes: ['call', 'rule'],
        },
      },
      {
        id: 'deny-secrets',
        match: { paths: ['.env', 'secrets/**'] },
        action: 'deny',
      },
    ],
    sessionProfiles: [
      {
        id: 'review',
        title: { en: 'Review', ru: 'Ревью' },
        defaultAction: 'deny',
        rules: [
          { ruleId: 'read-src', action: 'deny' },
          { ruleId: 'deny-secrets', action: 'deny' },
        ],
      },
      {
        id: 'plain',
        rules: [],
      },
    ],
  };
}

test('policyFormFromPolicy maps a full policy into editable form state without mutating input', () => {
  const policy = fullPolicy();
  const snapshot = structuredClone(policy);
  deepFreeze(policy);

  const form = policyFormFromPolicy(policy);

  assert.deepEqual(policy, snapshot);
  assert.deepEqual(form, {
    tenantId: 'acme',
    defaultAction: 'ask',
    rules: [
      {
        id: 'read-src',
        action: 'ask',
        match: {
          tools: ['read', 'list'],
          effects: ['read', 'execute'],
          paths: ['src/**', 'docs/*.md'],
          agents: ['main', 'subagent', 'preset:reviewer'],
        },
        grant: {
          ttl: ['15m', 'session'],
          maxTtl: '1h',
          maxUses: 5,
          subagents: true,
          agents: ['subagent', 'preset:reviewer'],
          scopes: ['call', 'rule'],
        },
      },
      {
        id: 'deny-secrets',
        action: 'deny',
        match: { tools: [], effects: [], paths: ['.env', 'secrets/**'], agents: [] },
      },
    ],
    sessionProfiles: [
      {
        id: 'review',
        titleEn: 'Review',
        titleRu: 'Ревью',
        defaultAction: 'deny',
        rules: [
          { ruleId: 'read-src', action: 'deny' },
          { ruleId: 'deny-secrets', action: 'deny' },
        ],
      },
      {
        id: 'plain',
        titleEn: '',
        titleRu: '',
        rules: [],
      },
    ],
  });
  assert.equal(Object.hasOwn(form.rules[1], 'grant'), false);
  assert.equal(Object.hasOwn(form.sessionProfiles[1], 'defaultAction'), false);

  // Editing the returned form must not leak back into the source policy.
  form.rules[0].match.tools.push('write');
  form.rules[0].grant.ttl.push('1h');
  form.sessionProfiles[0].rules.push({ ruleId: 'deny-secrets', action: 'deny' });
  assert.deepEqual(policy, snapshot);
});

test('policyFromForm round-trips the full policy v1 shape', () => {
  const policy = fullPolicy();
  const form = policyFormFromPolicy(policy);

  const rebuilt = policyFromForm(form, 'acme');

  assert.deepEqual(rebuilt, policy);
  assert.equal(rebuilt.version, 1);
  assert.equal(rebuilt.tenantId, 'acme');
  assert.equal(Object.hasOwn(rebuilt.rules[1], 'grant'), false);
  assert.equal(Object.hasOwn(rebuilt.rules[0].match, 'tools'), true);
  assert.equal(Object.hasOwn(rebuilt.sessionProfiles[1], 'title'), false);
  assert.equal(Object.hasOwn(rebuilt.sessionProfiles[1], 'defaultAction'), false);
  assert.equal(validatePolicy(rebuilt).ok, true);
});

test('policyJsonFromForm emits deterministic canonical JSON accepted by the core validator', () => {
  const policy = fullPolicy();
  const form = policyFormFromPolicy(policy);

  const json = policyJsonFromForm(form, 'acme');

  assert.equal(json, `${JSON.stringify(policy, null, 2)}\n`);
  assert.equal(json.endsWith('\n'), true);
  assert.equal(json.endsWith('\n\n'), false);
  assert.equal(JSON.stringify(JSON.parse(json), null, 2) + '\n', json);
  assert.equal(policyJsonFromForm(form, 'acme'), json);
  assert.equal(policyJsonFromForm(policyFormFromPolicy(policy), 'acme'), json);

  const parsed = parsePolicyJson(json);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.deepEqual(parsed.policy, policy);
    assert.deepEqual(validatePolicy(parsed.policy), { ok: true, policy });
  }

  // Key insertion order in the form object and a stale form.tenantId must not
  // change the canonical output; the tenantId argument is authoritative.
  const reorderedForm = {
    sessionProfiles: form.sessionProfiles,
    rules: form.rules,
    defaultAction: form.defaultAction,
    tenantId: 'stale-tenant',
  };
  assert.equal(policyJsonFromForm(reorderedForm, 'acme'), json);
});

test('policyJsonFromForm matches the deny-by-default first-run draft', () => {
  for (const tenantId of ['personal', 'acme']) {
    const draft = defaultPolicyDraft(tenantId);
    const parsed = parsePolicyJson(draft);
    assert.equal(parsed.ok, true, draft);
    if (!parsed.ok) continue;

    assert.equal(parsed.policy.tenantId, tenantId);
    assert.equal(parsed.policy.defaultAction, 'deny');
    assert.deepEqual(parsed.policy.rules, []);
    assert.deepEqual(parsed.policy.sessionProfiles, []);

    const form = policyFormFromPolicy(parsed.policy);
    assert.deepEqual(form, {
      tenantId,
      defaultAction: 'deny',
      rules: [],
      sessionProfiles: [],
    });
    assert.equal(policyJsonFromForm(form, tenantId), draft);
  }

  const emptyTenantDraft = defaultPolicyDraft('');
  const emptyTenantPolicy = parsePolicyJson(emptyTenantDraft);
  assert.equal(emptyTenantPolicy.ok, true);
  if (emptyTenantPolicy.ok) {
    assert.equal(
      policyJsonFromForm(policyFormFromPolicy(emptyTenantPolicy.policy), emptyTenantPolicy.policy.tenantId),
      emptyTenantDraft,
    );
  }
});

test('policyFromForm serializes grant only for ask rules and cleans lists and optional strings', () => {
  const form = {
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      {
        id: 'allow-with-grant',
        action: 'allow',
        match: { tools: [' read '], effects: ['  '], paths: ['', ' src/** '], agents: [' main '] },
        grant: {
          ttl: ['15m'],
          maxTtl: '1h',
          maxUses: 2,
          subagents: false,
          agents: ['main'],
          scopes: ['call'],
        },
      },
      {
        id: 'deny-with-grant',
        action: 'deny',
        match: { tools: [], effects: [], paths: ['.env'], agents: [] },
        grant: { ttl: ['15m'], maxUses: 1, subagents: false, scopes: ['call'] },
      },
      {
        id: 'ask-cleaned',
        action: 'ask',
        match: { tools: ['  '], effects: [' write '], paths: [], agents: [] },
        grant: {
          ttl: [' 15m ', '', 'session '],
          maxTtl: ' 2h ',
          maxUses: 7,
          subagents: false,
          agents: [' subagent ', '', ' preset:ops '],
          scopes: [' call ', '', ' rule '],
        },
      },
      {
        id: 'ask-no-grant',
        action: 'ask',
        match: { tools: ['read'], effects: [], paths: [], agents: [] },
      },
      {
        id: 'ask-empty-grant-optionals',
        action: 'ask',
        match: { tools: ['read'], effects: [], paths: [], agents: [] },
        grant: {
          ttl: ['1h'],
          maxTtl: '   ',
          maxUses: 1,
          subagents: true,
          agents: ['', '  '],
          scopes: ['call'],
        },
      },
    ],
    sessionProfiles: [],
  };
  const snapshot = structuredClone(form);
  deepFreeze(form);

  const policy = policyFromForm(form, 'acme');

  assert.deepEqual(form, snapshot);
  assert.deepEqual(policy.rules[0], {
    id: 'allow-with-grant',
    match: { tools: ['read'], paths: ['src/**'], agents: ['main'] },
    action: 'allow',
  });
  assert.equal(Object.hasOwn(policy.rules[0], 'grant'), false);
  assert.deepEqual(policy.rules[1], {
    id: 'deny-with-grant',
    match: { paths: ['.env'] },
    action: 'deny',
  });
  assert.deepEqual(policy.rules[2], {
    id: 'ask-cleaned',
    match: { effects: ['write'] },
    action: 'ask',
    grant: {
      ttl: ['15m', 'session'],
      maxTtl: '2h',
      maxUses: 7,
      subagents: false,
      agents: ['subagent', 'preset:ops'],
      scopes: ['call', 'rule'],
    },
  });
  assert.equal(Object.hasOwn(policy.rules[3], 'grant'), false);
  assert.deepEqual(policy.rules[4].grant, {
    ttl: ['1h'],
    maxUses: 1,
    subagents: true,
    scopes: ['call'],
  });
  assert.equal(Object.hasOwn(policy.rules[4].grant, 'maxTtl'), false);
  assert.equal(Object.hasOwn(policy.rules[4].grant, 'agents'), false);
  assert.equal(validatePolicy(policy).ok, true);
});

test('policyFromForm omits missing optional profile fields and lets the core validate partial titles', () => {
  const form = {
    tenantId: 'ignored-form-tenant',
    defaultAction: 'ask',
    rules: [
      {
        id: 'r1',
        action: 'deny',
        match: { tools: ['read'], effects: [], paths: [], agents: [] },
      },
    ],
    sessionProfiles: [
      {
        id: ' review ',
        titleEn: ' Review ',
        titleRu: ' Ревью ',
        defaultAction: 'deny',
        rules: [{ ruleId: ' r1 ', action: 'deny' }],
      },
      {
        id: 'plain',
        titleEn: '  ',
        titleRu: '',
        rules: [],
      },
      {
        id: 'half',
        titleEn: 'English only',
        titleRu: '   ',
        rules: [],
      },
    ],
  };

  const policy = policyFromForm(form, 'tenant-9');

  assert.equal(policy.tenantId, 'tenant-9');
  assert.deepEqual(policy.rules.map(rule => rule.id), ['r1']);
  assert.deepEqual(policy.sessionProfiles.map(profile => profile.id), ['review', 'plain', 'half']);
  assert.deepEqual(policy.sessionProfiles[0], {
    id: 'review',
    title: { en: 'Review', ru: 'Ревью' },
    defaultAction: 'deny',
    rules: [{ ruleId: 'r1', action: 'deny' }],
  });
  assert.deepEqual(policy.sessionProfiles[1], { id: 'plain', rules: [] });
  assert.equal(Object.hasOwn(policy.sessionProfiles[1], 'title'), false);
  assert.equal(Object.hasOwn(policy.sessionProfiles[1], 'defaultAction'), false);
  assert.deepEqual(policy.sessionProfiles[2], {
    id: 'half',
    title: { en: 'English only', ru: '' },
    rules: [],
  });

  const result = validatePolicy(policy);
  assert.equal(result.ok, false);
  assert.deepEqual(result.errors.map(error => error.path), ['$.sessionProfiles[2].title.ru']);
  assert.equal(result.errors[0].code, 'string.empty');
});

test('policyFromForm cleans empty lists and forwards limits instead of clamping or deduplicating', () => {
  const emptyMatchForm = {
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      {
        id: 'empty-match',
        action: 'ask',
        match: { tools: ['  ', ''], effects: [], paths: [' '], agents: [] },
      },
    ],
    sessionProfiles: [],
  };
  const emptyMatchPolicy = policyFromForm(emptyMatchForm, 'acme');
  assert.deepEqual(emptyMatchPolicy.rules[0].match, {});
  const emptyMatchResult = validatePolicy(emptyMatchPolicy);
  assert.equal(emptyMatchResult.ok, false);
  assert.deepEqual(
    emptyMatchResult.errors.map(error => [error.path, error.code]),
    [['$.rules[0].match', 'rule.match_empty']],
  );
  assert.deepEqual(mapPolicyIssueToForm(emptyMatchResult.errors[0]), {
    target: 'rule',
    index: 0,
    field: 'match',
  });

  const duplicateToolsForm = {
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      {
        id: 'dup-tools',
        action: 'deny',
        match: { tools: ['read', ' read '], effects: [], paths: [], agents: [] },
      },
    ],
    sessionProfiles: [],
  };
  const duplicateToolsPolicy = policyFromForm(duplicateToolsForm, 'acme');
  assert.deepEqual(duplicateToolsPolicy.rules[0].match.tools, ['read', 'read']);
  const duplicateResult = validatePolicy(duplicateToolsPolicy);
  assert.equal(duplicateResult.ok, false);
  const duplicateIssue = duplicateResult.errors.find(error => error.code === 'tool.duplicate');
  assert.ok(duplicateIssue);
  assert.equal(duplicateIssue.path, '$.rules[0].match.tools[1]');
  assert.deepEqual(mapPolicyIssueToForm(duplicateIssue), {
    target: 'rule',
    index: 0,
    field: 'match.tools',
    itemIndex: 1,
  });

  const outOfRangeForm = {
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      {
        id: 'too-many-uses',
        action: 'ask',
        match: { tools: ['read'], effects: [], paths: [], agents: [] },
        grant: {
          ttl: ['15m'],
          maxTtl: '0s',
          maxUses: 1_000_001,
          subagents: false,
          scopes: ['call'],
        },
      },
    ],
    sessionProfiles: [],
  };
  const outOfRangePolicy = policyFromForm(outOfRangeForm, 'acme');
  assert.equal(outOfRangePolicy.rules[0].grant.maxUses, 1_000_001);
  assert.equal(outOfRangePolicy.rules[0].grant.maxTtl, '0s');
  const outOfRangeResult = validatePolicy(outOfRangePolicy);
  assert.equal(outOfRangeResult.ok, false);
  const outOfRangePaths = outOfRangeResult.errors.map(error => error.path);
  assert.ok(outOfRangePaths.includes('$.rules[0].grant.maxTtl'));
  assert.ok(outOfRangePaths.includes('$.rules[0].grant.maxUses'));
  for (const error of outOfRangeResult.errors) {
    const location = mapPolicyIssueToForm(error);
    assert.notEqual(location, null, error.path);
    assert.equal(location.target, 'rule');
    assert.equal(location.index, 0);
  }

  const atLimitForm = {
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      {
        id: 'max-uses-limit',
        action: 'ask',
        match: { tools: ['read'], effects: [], paths: [], agents: [] },
        grant: {
          ttl: ['15m'],
          maxUses: 1_000_000,
          subagents: false,
          scopes: ['call'],
        },
      },
    ],
    sessionProfiles: [],
  };
  const atLimitPolicy = policyFromForm(atLimitForm, 'acme');
  assert.equal(atLimitPolicy.rules[0].grant.maxUses, 1_000_000);
  assert.equal(validatePolicy(atLimitPolicy).ok, true);

  const emptyGrantListsForm = {
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      {
        id: 'empty-grant-lists',
        action: 'ask',
        match: { tools: ['read'], effects: [], paths: [], agents: [] },
        grant: {
          ttl: ['', '  '],
          maxUses: 1,
          subagents: false,
          scopes: ['  '],
        },
      },
    ],
    sessionProfiles: [],
  };
  const emptyGrantListsPolicy = policyFromForm(emptyGrantListsForm, 'acme');
  assert.deepEqual(emptyGrantListsPolicy.rules[0].grant, {
    ttl: [],
    maxUses: 1,
    subagents: false,
    scopes: [],
  });
  const emptyGrantListsResult = validatePolicy(emptyGrantListsPolicy);
  assert.equal(emptyGrantListsResult.ok, false);
  assert.deepEqual(
    emptyGrantListsResult.errors.map(error => [error.path, error.code]),
    [
      ['$.rules[0].grant.ttl', 'array.empty'],
      ['$.rules[0].grant.scopes', 'array.empty'],
    ],
  );
});

test('mapPolicyIssueToForm maps rule, profile and defaultAction paths to form locations', () => {
  const cases = [
    ['$.defaultAction', { target: 'defaultAction' }],
    ['$.rules', { target: 'rule' }],
    ['$.rules[2]', { target: 'rule', index: 2 }],
    ['$.rules[2].id', { target: 'rule', index: 2, field: 'id' }],
    ['$.rules[2].action', { target: 'rule', index: 2, field: 'action' }],
    ['$.rules[2].match', { target: 'rule', index: 2, field: 'match' }],
    ['$.rules[2].match.paths[1]', { target: 'rule', index: 2, field: 'match.paths', itemIndex: 1 }],
    ['$.rules[0].grant', { target: 'rule', index: 0, field: 'grant' }],
    ['$.rules[0].grant.maxTtl', { target: 'rule', index: 0, field: 'grant.maxTtl' }],
    ['$.rules[0].grant.ttl[3]', { target: 'rule', index: 0, field: 'grant.ttl', itemIndex: 3 }],
    ['$.rules[0].grant.agents[0]', { target: 'rule', index: 0, field: 'grant.agents', itemIndex: 0 }],
    ['$.sessionProfiles', { target: 'profile' }],
    ['$.sessionProfiles[0]', { target: 'profile', index: 0 }],
    ['$.sessionProfiles[0].title', { target: 'profile', index: 0, field: 'title' }],
    ['$.sessionProfiles[0].title.en', { target: 'profile', index: 0, field: 'title.en' }],
    ['$.sessionProfiles[0].title.ru', { target: 'profile', index: 0, field: 'title.ru' }],
    ['$.sessionProfiles[0].defaultAction', { target: 'profile', index: 0, field: 'defaultAction' }],
    ['$.sessionProfiles[0].rules', { target: 'profile', index: 0, field: 'rules' }],
    ['$.sessionProfiles[1].rules[0]', { target: 'profile', index: 1, field: 'rules', itemIndex: 0 }],
    ['$.sessionProfiles[1].rules[0].ruleId', { target: 'profile', index: 1, field: 'rules.ruleId', itemIndex: 0 }],
    ['$.sessionProfiles[1].rules[0].action', { target: 'profile', index: 1, field: 'rules.action', itemIndex: 0 }],
  ];
  for (const [issuePath, expected] of cases) {
    const issue = { path: issuePath, code: 'policy.invalid_type', message: 'invalid' };
    assert.deepEqual(mapPolicyIssueToForm(issue), expected, issuePath);
  }
});

test('mapPolicyIssueToForm returns null for unknown or non-form paths', () => {
  const unknownPaths = [
    '',
    '$',
    '$.version',
    '$.tenantId',
    '$.unknown',
    '$.defaultAction.value',
    '$.rules.bogus',
    '$.rules[abc]',
    '$.rules[0]extra',
    '$.rules[0].bogus',
    '$.rules[0].id[0]',
    '$.rules[0].match.bogus',
    '$.rules[0].match.paths[0][1]',
    '$.rules[0].match.tools[0].x',
    '$.rules[0].grant.bogus',
    '$.rules[0].grant.maxUses[0]',
    '$.rules[0].grant.ttl[0].x',
    '$.rules[0].match.paths[1]extra',
    '$.sessionProfiles[0].bogus',
    '$.sessionProfiles[0].title.de',
    '$.sessionProfiles[-1]',
    '$.sessionProfiles[0].rules[0].bogus',
    '$.sessionProfiles[0].rules[0][1]',
    'rules[0].id',
    ' $.rules[0].id',
  ];
  for (const issuePath of unknownPaths) {
    const issue = { path: issuePath, code: 'policy.invalid_type', message: 'invalid' };
    assert.equal(mapPolicyIssueToForm(issue), null, JSON.stringify(issuePath));
  }
});

test('mapPolicyIssueToForm handles real core validation issues', () => {
  const invalidPolicy = {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'sometimes',
    rules: [
      {
        id: 'bad id',
        action: 'ask',
        match: { paths: ['a[/b'] },
        grant: { ttl: ['nope'], maxUses: 0, subagents: true, scopes: ['call'] },
      },
    ],
    sessionProfiles: [
      {
        id: 'p',
        title: { en: 'P', ru: '' },
        defaultAction: 'allow',
        rules: [{ ruleId: 'missing', action: 'allow' }],
      },
    ],
  };
  const result = validatePolicy(invalidPolicy);
  assert.equal(result.ok, false);
  assert.ok(result.errors.length > 0);

  const defaultActionIssue = result.errors.find(error => error.path === '$.defaultAction');
  assert.ok(defaultActionIssue);
  assert.deepEqual(mapPolicyIssueToForm(defaultActionIssue), { target: 'defaultAction' });

  const ttlIssue = result.errors.find(error => error.path === '$.rules[0].grant.ttl[0]');
  assert.ok(ttlIssue);
  assert.deepEqual(mapPolicyIssueToForm(ttlIssue), {
    target: 'rule',
    index: 0,
    field: 'grant.ttl',
    itemIndex: 0,
  });

  const profileTitleIssue = result.errors.find(error => error.path === '$.sessionProfiles[0].title.ru');
  assert.ok(profileTitleIssue);
  assert.deepEqual(mapPolicyIssueToForm(profileTitleIssue), {
    target: 'profile',
    index: 0,
    field: 'title.ru',
  });

  const profileRuleIssue = result.errors.find(error => error.path === '$.sessionProfiles[0].rules[0].ruleId');
  assert.ok(profileRuleIssue);
  assert.deepEqual(mapPolicyIssueToForm(profileRuleIssue), {
    target: 'profile',
    index: 0,
    field: 'rules.ruleId',
    itemIndex: 0,
  });
});

test('policy-form module imports only pure core types and no UI/runtime layers', async () => {
  const source = await readFile(path.join(projectRoot, 'src', 'client', 'policy-form.ts'), 'utf8');
  const code = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const specifiers = [...code.matchAll(/\bfrom\s+['"]([^'"]+)['"]/g)].map(match => match[1]);
  assert.ok(specifiers.length > 0, 'expected a type-only import from core');
  assert.match(code, /\bimport\s+type\s*\{/, 'policy-form.ts must only import core types');
  for (const specifier of specifiers) {
    assert.ok(
      specifier.startsWith('../core/'),
      `policy-form.ts must not import "${specifier}"`,
    );
  }
  assert.doesNotMatch(code, /\b(?:react|react-dom|window|document)\b|\bnode:/);
});
