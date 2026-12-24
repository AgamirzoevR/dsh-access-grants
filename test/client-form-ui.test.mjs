import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { en, ru } from '../src/client/locales.ts';
import {
  DEFAULT_ACTION_CHOICES,
  DSH_TOOL_SUGGESTIONS,
  GRANT_TTL_PRESETS,
  POLICY_EFFECT_CHOICES,
  changeRuleAction,
  composeAgentSelectors,
  defaultGrantForm,
  defaultPolicyDraft,
  duplicateProfileForm,
  duplicateRuleForm,
  initialPolicyEditorState,
  newProfileForm,
  newRuleForm,
  nextCopyId,
  nextTighteningAction,
  profileFormDisplayTitle,
  ruleConditionSummary,
  splitAgentSelectors,
  toggleAgentSelector,
  withRuleGrant,
} from '../src/client/model.ts';
import { policyFormFromPolicy, policyJsonFromForm } from '../src/client/policy-form.ts';
import { parsePolicyJson } from '../src/core/index.ts';

function translator(locale = 'en') {
  const dict = locale === 'ru' ? ru : en;
  return (key, params) => {
    const template = dict[key] ?? key;
    return template.replace(/\{(\w+)\}/g, (match, name) =>
      params && name in params ? String(params[name]) : match);
  };
}

function validPolicy() {
  return {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      {
        id: 'read-src',
        match: { tools: ['read'], paths: ['src/**'] },
        action: 'allow',
      },
      {
        id: 'edit-ask',
        match: { tools: ['edit'], agents: ['main'] },
        action: 'ask',
        grant: { ttl: ['15m'], maxUses: 2, subagents: false, scopes: ['call'] },
      },
    ],
    sessionProfiles: [
      {
        id: 'strict',
        title: { en: 'Strict', ru: 'Строгий' },
        defaultAction: 'deny',
        rules: [{ ruleId: 'read-src', action: 'ask' }],
      },
    ],
  };
}

test('editor constants cover actions, effects, tool hints and TTL presets', () => {
  assert.deepEqual(DEFAULT_ACTION_CHOICES, ['deny', 'ask', 'allow']);
  assert.deepEqual(GRANT_TTL_PRESETS, ['15m', '1h', 'session']);
  assert.deepEqual(POLICY_EFFECT_CHOICES, ['read', 'write', 'delete', 'execute', 'network']);
  for (const tool of ['read', 'edit', 'write', 'bash', 'run_code', 'glob', 'grep']) {
    assert.equal(DSH_TOOL_SUGGESTIONS.includes(tool), true, `missing tool hint ${tool}`);
  }
});

test('policy editor wiring uses required mode attributes, container split and existing Remote methods only', async () => {
  const projectRoot = path.resolve(import.meta.dirname, '..');
  const settings = await readFile(path.join(projectRoot, 'src', 'client', 'ui', 'SettingsPage.tsx'), 'utf8');
  assert.match(settings, /data-access-grants="policy-mode-form"/);
  assert.match(settings, /data-access-grants="policy-mode-json"/);
  assert.match(settings, /data-access-grants="policy-text"/);
  assert.match(settings, /initial\.firstRunDraft/);
  assert.match(settings, /client\.validatePolicy\(requestedText\)/);
  assert.match(settings, /policyFormFromPolicy\(result\.policy\)/);
  assert.match(settings, /policyJsonFromForm\(/);
  assert.equal((settings.match(/client\.savePolicy\(/g) ?? []).length, 1);
  assert.equal((settings.match(/setMode\('form'\)/g) ?? []).length, 1);
  assert.doesNotMatch(settings, /setInterval\(/);
  assert.doesNotMatch(settings, /setTimeout\(/);
  for (const file of ['PolicyBuilder.tsx', 'RuleEditor.tsx', 'ProfilesEditor.tsx']) {
    const source = await readFile(path.join(projectRoot, 'src', 'client', 'ui', file), 'utf8');
    assert.match(source, /export function (PolicyBuilder|RuleEditor|ProfilesEditor)\(/);
  }
});

test('initialPolicyEditorState opens valid policies and first-run drafts in form mode', () => {
  const policy = validPolicy();
  const raw = `${JSON.stringify(policy, null, 2)}\n`;
  const loaded = initialPolicyEditorState({ text: raw, policy, error: null }, 'acme');
  assert.equal(loaded.mode, 'form');
  assert.equal(loaded.firstRunDraft, false);
  assert.equal(loaded.text, policyJsonFromForm(policyFormFromPolicy(policy), 'acme'));
  assert.equal(loaded.baseline, loaded.text);
  assert.equal(loaded.text.endsWith('\n'), true);
  assert.deepEqual(loaded.form, policyFormFromPolicy(policy));

  const firstRun = initialPolicyEditorState(
    { text: null, policy: null, error: { code: 'policy.read_failed', message: 'missing' } },
    'personal',
  );
  assert.equal(firstRun.mode, 'form');
  assert.equal(firstRun.firstRunDraft, true);
  assert.equal(firstRun.text, defaultPolicyDraft('personal'));
  assert.equal(firstRun.form.tenantId, 'personal');
  assert.equal(firstRun.form.defaultAction, 'deny');
  assert.deepEqual(firstRun.form.rules, []);
  assert.deepEqual(firstRun.form.sessionProfiles, []);
  assert.equal(firstRun.form.tenantId, 'personal');

  const blankTenant = initialPolicyEditorState({ text: null, policy: null, error: null }, '   ');
  assert.equal(blankTenant.form.tenantId, 'personal');

  const invalid = initialPolicyEditorState(
    { text: null, policy: null, error: { code: 'policy.invalid_json', message: 'bad json' } },
    'acme',
  );
  assert.equal(invalid.mode, 'json');
  assert.equal(invalid.form, null);
  assert.equal(invalid.firstRunDraft, false);
  assert.equal(invalid.text, '');
});

test('rule helpers add, duplicate, change action and manage grant bounds without mutation', () => {
  const first = newRuleForm([]);
  assert.equal(first.id, 'rule-1');
  assert.equal(first.action, 'deny');
  assert.deepEqual(first.match, { tools: [], effects: [], paths: [], agents: [] });
  assert.equal('grant' in first, false);
  assert.equal(newRuleForm([first]).id, 'rule-2');

  const askRule = {
    id: 'edit-ask',
    action: 'ask',
    match: { tools: ['edit'], effects: [], paths: ['src/**'], agents: ['main'] },
    grant: {
      ttl: ['15m', 'session'],
      maxTtl: '1h',
      maxUses: 5,
      subagents: true,
      agents: ['main'],
      scopes: ['call', 'rule'],
    },
  };
  const snapshot = structuredClone(askRule);
  const copy = duplicateRuleForm(askRule, [askRule]);
  assert.equal(copy.id, 'edit-ask-copy');
  assert.deepEqual(copy, { ...askRule, id: 'edit-ask-copy' });
  assert.notEqual(copy.match, askRule.match);
  assert.notEqual(copy.match.tools, askRule.match.tools);
  assert.notEqual(copy.grant, askRule.grant);
  assert.notEqual(copy.grant.ttl, askRule.grant.ttl);
  assert.notEqual(copy.grant.agents, askRule.grant.agents);
  assert.notEqual(copy.grant.scopes, askRule.grant.scopes);
  copy.grant.ttl.push('1h');
  assert.deepEqual(askRule, snapshot);

  assert.equal(duplicateRuleForm(askRule, [askRule, copy]).id, 'edit-ask-copy-2');
  const longId = 'a'.repeat(64);
  const longCopy = nextCopyId(longId, []);
  assert.equal(longCopy.length <= 64, true);
  assert.match(longCopy, /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/);
  const sanitized = nextCopyId('bad id!', []);
  assert.match(sanitized, /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/);

  const nonAskWithGrant = { ...askRule, action: 'allow' };
  assert.equal('grant' in duplicateRuleForm(nonAskWithGrant, []), false);

  const allowed = changeRuleAction(askRule, 'allow');
  assert.equal(allowed.action, 'allow');
  assert.equal('grant' in allowed, false);
  assert.equal(askRule.action, 'ask');
  assert.equal(askRule.grant !== undefined, true);
  assert.deepEqual(changeRuleAction(allowed, 'ask'), { id: 'edit-ask', action: 'ask', match: allowed.match });

  const grantDefaults = defaultGrantForm();
  assert.deepEqual(grantDefaults, { ttl: ['15m'], maxUses: 1, subagents: false, scopes: ['call'] });
  const noMatchAsk = { id: 'a', action: 'ask', match: { tools: [], effects: [], paths: [], agents: [] } };
  const withGrant = withRuleGrant(noMatchAsk, true);
  assert.deepEqual(withGrant.grant, grantDefaults);
  assert.notEqual(withGrant.grant, grantDefaults);
  assert.equal('grant' in withRuleGrant(withGrant, false), false);
  const allow = { ...noMatchAsk, action: 'allow' };
  assert.equal(withRuleGrant(allow, true), allow);
});

test('profile helpers create copies, tighten only and preserve display titles', () => {
  const first = newProfileForm([]);
  assert.equal(first.id, 'profile-1');
  assert.equal(first.titleEn, '');
  assert.equal(first.titleRu, '');
  assert.deepEqual(first.rules, []);
  assert.equal('defaultAction' in first, false);
  assert.equal(newProfileForm([first]).id, 'profile-2');

  const profile = {
    id: 'strict',
    titleEn: 'Strict',
    titleRu: 'Строгий',
    defaultAction: 'deny',
    rules: [{ ruleId: 'read-src', action: 'ask' }],
  };
  const copy = duplicateProfileForm(profile, [profile]);
  assert.equal(copy.id, 'strict-copy');
  assert.deepEqual(copy, { ...profile, id: 'strict-copy' });
  assert.notEqual(copy.rules, profile.rules);
  assert.notEqual(copy.rules[0], profile.rules[0]);
  assert.equal(duplicateProfileForm(profile, [profile, copy]).id, 'strict-copy-2');

  assert.equal(nextTighteningAction('allow'), 'ask');
  assert.equal(nextTighteningAction('ask'), 'deny');
  assert.equal(nextTighteningAction('deny'), 'deny');

  assert.equal(profileFormDisplayTitle({ id: 'plain', titleEn: '', titleRu: '' }, 'ru'), 'plain');
  assert.equal(profileFormDisplayTitle({ id: 'plain', titleEn: 'Plain', titleRu: '' }, 'ru'), 'Plain');
  assert.equal(profileFormDisplayTitle({ id: 'plain', titleEn: '', titleRu: 'Простой' }, 'en'), 'Простой');
  assert.equal(profileFormDisplayTitle({ id: 'plain', titleEn: 'Plain', titleRu: 'Простой' }, 'ru'), 'Простой');
});

test('agent selector helpers split fixed roles and compose preset selectors', () => {
  assert.deepEqual(splitAgentSelectors(['main', 'preset:reviewer', 'subagent']), {
    main: true,
    subagent: true,
    other: ['preset:reviewer'],
  });
  assert.deepEqual(composeAgentSelectors(true, false, 'preset:a\n\n  preset:b  \nmain'), [
    'main',
    'preset:a',
    '',
    'preset:b',
  ]);
  assert.deepEqual(composeAgentSelectors(false, true, 'preset:a\n'), ['subagent', 'preset:a', '']);
  assert.deepEqual(composeAgentSelectors(false, true, ''), ['subagent']);
  assert.deepEqual(toggleAgentSelector(['main', 'preset:a'], 'subagent', true), ['main', 'preset:a', 'subagent']);
  assert.deepEqual(toggleAgentSelector(['main', 'preset:a'], 'main', false), ['preset:a']);
  assert.deepEqual(toggleAgentSelector(['main'], 'main', true), ['main']);
});

test('ruleConditionSummary localizes match selectors and keeps empty rules readable', () => {
  const enT = translator('en');
  const ruT = translator('ru');
  const rule = {
    id: 'x',
    action: 'allow',
    match: {
      tools: ['read', 'glob'],
      effects: ['network', 'read'],
      paths: ['src/**'],
      agents: ['main'],
    },
  };
  const enSummary = ruleConditionSummary(rule, enT);
  assert.match(enSummary, /tools: read, glob/);
  assert.match(enSummary, /effects: network, read/);
  assert.match(enSummary, /paths: src\/\*\*/);
  assert.match(enSummary, /agents: main/);

  const ruSummary = ruleConditionSummary(rule, ruT);
  assert.match(ruSummary, /инструменты: read, glob/);
  assert.match(ruSummary, /эффекты: сеть, чтение/);
  assert.match(ruSummary, /пути: src\/\*\*/);
  assert.match(ruSummary, /агенты: main/);

  const empty = { id: 'empty', action: 'deny', match: { tools: [], effects: [], paths: [], agents: [] } };
  assert.equal(ruleConditionSummary(empty, enT), 'no match selectors');
  assert.equal(ruleConditionSummary(empty, ruT), 'селекторы не заданы');
});

test('edited form state serializes through policyJsonFromForm into a valid policy', () => {
  const initial = initialPolicyEditorState(
    { text: null, policy: null, error: { code: 'policy.read_failed', message: 'missing' } },
    'personal',
  );
  const baseRule = newRuleForm(initial.form.rules);
  const allowRule = {
    ...changeRuleAction(baseRule, 'allow'),
    id: 'allow-read-src',
    match: { tools: ['read'], effects: [], paths: ['src/**'], agents: [] },
  };
  const profile = {
    ...newProfileForm(initial.form.sessionProfiles),
    id: 'strict',
    titleEn: 'Strict',
    titleRu: 'Строгий',
    rules: [{ ruleId: allowRule.id, action: nextTighteningAction(allowRule.action) }],
  };
  const form = {
    ...initial.form,
    rules: [...initial.form.rules, allowRule],
    sessionProfiles: [...initial.form.sessionProfiles, profile],
  };
  const text = policyJsonFromForm(form, 'personal');
  assert.equal(text.endsWith('\n'), true);
  const parsed = parsePolicyJson(text);
  assert.equal(parsed.ok, true, parsed.ok ? '' : JSON.stringify(parsed.errors));
  assert.equal(parsed.policy.tenantId, 'personal');
  assert.equal(parsed.policy.rules[0].id, 'allow-read-src');
  assert.equal(parsed.policy.rules[0].action, 'allow');
  assert.deepEqual(parsed.policy.sessionProfiles[0].rules, [{ ruleId: 'allow-read-src', action: 'ask' }]);
});
