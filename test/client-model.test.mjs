import { test } from 'node:test';
import assert from 'node:assert/strict';
import { en, ru } from '../src/client/locales.ts';
import {
  actorLabel,
  approvalChoices,
  buildSessionSettingsUpdate,
  defaultApprovalChoice,
  defaultPolicyDraft,
  errorText,
  formatDateTime,
  formatDurationMs,
  formatRemaining,
  formatTtl,
  grantIsActiveAt,
  grantIsExpiringSoon,
  grantRemainingUses,
  initialPolicyEditorText,
  isAccessGrantsApprovalQuestion,
  localizeIssue,
  localizePolicyError,
  profileDisplayTitle,
  ruleActionChoices,
  settingsDraftFrom,
  summarizeGrants,
} from '../src/client/model.ts';
import {
  ACCESS_GRANTS_APPROVAL_ID,
  ACCESS_GRANTS_APPROVAL_KIND,
  isApprovalMetadata,
} from '../src/shared/approval.ts';

function translator(locale = 'en') {
  const dict = locale === 'ru' ? ru : en;
  return (key, params) => {
    const template = dict[key] ?? key;
    return template.replace(/\{(\w+)\}/g, (match, name) =>
      params && name in params ? String(params[name]) : match);
  };
}

function grant(overrides = {}) {
  return {
    id: 'g-1',
    tenantId: 'acme',
    sessionId: 's-1',
    ruleId: 'edit-ask',
    policyHash: 'sha256:x',
    scope: 'call',
    capability: { tool: 'edit', effect: 'write', paths: ['src/app.ts'] },
    ttl: '15m',
    issuedAt: 1_000,
    expiresAt: 901_000,
    maxUses: 2,
    usesUsed: 0,
    source: 'approval',
    issuedBy: 'owner',
    revoked: false,
    status: 'active',
    remainingUses: 2,
    ...overrides,
  };
}

function timeoutQuestion() {
  const ttl = '15m';
  const meta = {
    version: 1,
    kind: ACCESS_GRANTS_APPROVAL_KIND,
    tool: 'edit',
    effect: 'write',
    paths: ['src/app.ts'],
    ruleId: 'edit-ask',
    options: [
      { kind: 'deny', label: 'Deny' },
      { kind: 'once', label: 'Allow once' },
      { kind: 'ttl', ttl, label: 'Allow for 15 minutes' },
      { kind: 'ttl', ttl: 'session', label: 'Allow until end of session' },
    ],
  };
  return {
    id: ACCESS_GRANTS_APPROVAL_ID,
    question: 'Allow edit to run?',
    header: 'Access grants',
    detail: 'Rule: edit-ask. Tool: edit (write). Paths: src/app.ts',
    options: meta.options.map(option => ({ label: option.label })),
    accessGrantsApproval: meta,
  };
}

test('isApprovalMetadata validates the plugin-owned question metadata', () => {
  const meta = timeoutQuestion().accessGrantsApproval;
  assert.equal(isApprovalMetadata(meta), true);
  assert.equal(isApprovalMetadata(null), false);
  assert.equal(isApprovalMetadata({ ...meta, version: 2 }), false);
  assert.equal(isApprovalMetadata({ ...meta, kind: 'other' }), false);
  assert.equal(isApprovalMetadata({ ...meta, options: [{ kind: 'once' }] }), false);
  assert.equal(isApprovalMetadata({ ...meta, options: [{ kind: 'ttl', label: 'x' }] }), false);
  assert.equal(isApprovalMetadata({ ...meta, options: [{ kind: 'deny', label: 'x' }, { kind: 'deny', label: 'y' }] }), false);
});

test('approval choices are localized from metadata and default safely to once', () => {
  const question = timeoutQuestion();
  assert.equal(defaultApprovalChoice(question.accessGrantsApproval), 'once');
  const enChoices = approvalChoices(question, translator('en'));
  assert.notEqual(enChoices, null);
  assert.deepEqual(enChoices.map(choice => [choice.kind, choice.ttl ?? null, choice.label]), [
    ['deny', null, 'Deny'],
    ['once', null, 'Allow once'],
    ['ttl', '15m', 'Allow for 15 min'],
    ['ttl', 'session', 'Allow until end of session'],
  ]);
  const ruChoices = approvalChoices(question, translator('ru'));
  assert.deepEqual(ruChoices.map(choice => choice.label), [
    'Запретить',
    'Разрешить один раз',
    'Разрешить на 15 мин',
    'Разрешить до конца сессии',
  ]);
  assert.equal(defaultApprovalChoice(question.accessGrantsApproval), 'once');

  // Without an allow-once option, the default must fail closed to deny.
  const missingOnce = {
    ...question.accessGrantsApproval,
    options: [{ kind: 'deny', label: 'Deny' }, { kind: 'ttl', ttl: '15m', label: 'Allow for 15 minutes' }],
  };
  assert.equal(defaultApprovalChoice(missingOnce), 'deny');
});

test('approvalChoices refuses metadata whose labels do not match offered options', () => {
  const question = timeoutQuestion();
  const tampered = {
    ...question,
    options: question.options.map((option, index) => index === 1 ? { label: 'Changed' } : option),
  };
  assert.equal(approvalChoices(tampered, translator('en')), null);
  assert.equal(approvalChoices({ ...question, id: 'other' }, translator('en')), null);
  assert.equal(approvalChoices({ ...question, accessGrantsApproval: undefined }, translator('en')), null);
  assert.equal(isAccessGrantsApprovalQuestion(question), true);
  assert.equal(isAccessGrantsApprovalQuestion(tampered), false);
  assert.equal(isAccessGrantsApprovalQuestion({ ...question, id: 'other' }), false);
  assert.equal(isAccessGrantsApprovalQuestion({ ...question, accessGrantsApproval: { ...question.accessGrantsApproval, options: [] } }), false);
});

test('summarizeGrants counts active grants and expiring-soon ones by wall clock', () => {
  const now = 10_000;
  const grants = [
    grant({ id: 'soon', expiresAt: now + 60_000, maxUses: 2, remainingUses: 2 }),
    grant({ id: 'later', expiresAt: now + 3_600_000, maxUses: 2, remainingUses: 2 }),
    grant({ id: 'session', expiresAt: null, ttl: 'session', maxUses: 5, remainingUses: 5 }),
    grant({ id: 'expired', expiresAt: now - 1, status: 'active', maxUses: 2, remainingUses: 2 }),
    grant({ id: 'revoked', revoked: true, status: 'revoked', maxUses: 2, remainingUses: 2 }),
    grant({ id: 'exhausted', expiresAt: null, status: 'exhausted', maxUses: 2, remainingUses: 0 }),
    grant({ id: 'one-use', expiresAt: now + 3_600_000, maxUses: 2, remainingUses: 1 }),
  ];
  const summary = summarizeGrants(grants, now);
  assert.equal(summary.activeCount, 4);
  assert.equal(summary.expiringSoon, true);
  assert.deepEqual(summary.active.map(item => item.id), ['soon', 'later', 'one-use', 'session']);
  assert.equal(summary.active.some(item => item.id === 'expired'), false);
  assert.equal(grantIsActiveAt(grants[0], now), true);
  assert.equal(grantIsActiveAt(grants[3], now), false);
  assert.equal(grantIsActiveAt(grant({ issuedAt: now + 1 }), now), false);
  assert.equal(grantIsActiveAt(grant({ expiresAt: now }), now), false);
  assert.equal(grantIsExpiringSoon(grants[0], now), true);
  assert.equal(grantIsExpiringSoon(grants[1], now), false);
  assert.equal(grantIsExpiringSoon(grants[6], now), true);
  const clean = summarizeGrants([grants[1]], now);
  assert.equal(clean.activeCount, 1);
  assert.equal(clean.expiringSoon, false);
});

test('grant formatting helpers produce localized duration and remaining text', () => {
  const enT = translator('en');
  const ruT = translator('ru');
  assert.equal(formatTtl('session', enT), 'Until end of session');
  assert.equal(formatTtl('session', ruT), 'До конца сессии');
  assert.equal(formatTtl('15m', enT), '15 min');
  assert.equal(formatTtl('15m', ruT), '15 мин');
  assert.equal(formatTtl('bogus', enT), 'bogus');
  assert.equal(formatDurationMs(90_000, enT), '2 min');
  assert.equal(formatDurationMs(45_000, enT), '45 s');
  assert.equal(formatDurationMs(0, enT), '0 s');
  assert.equal(formatDurationMs(-5, enT), '0 s');
  assert.equal(formatRemaining(10_000 + 30_000, 10_000, enT), '30 s left');
  assert.equal(formatRemaining(10_000, 10_000, enT), 'Expired');
  assert.equal(formatRemaining(null, 10_000, enT), 'Until end of session');
  assert.match(formatDateTime(0, 'en'), /\d/);
  assert.match(formatDateTime(0, 'ru'), /\d/);
  assert.equal(actorLabel('owner', enT), 'Owner');
  assert.equal(actorLabel('owner', ruT), 'Владелец');
  assert.equal(actorLabel('custom-actor', enT), 'custom-actor');
  assert.equal(grantRemainingUses(grant({ remainingUses: 0, maxUses: 5, usesUsed: 1 })), 0);
  assert.equal(grantRemainingUses(grant({ remainingUses: undefined, maxUses: 5, usesUsed: 2 })), 3);
});

test('errorText localizes machine codes and keeps plain-object server details', () => {
  const enT = translator('en');
  const ruT = translator('ru');
  assert.match(errorText({ code: 'invalid_arguments', message: 'bad field' }, ruT), /bad field/);
  assert.match(errorText({ code: 'invalid_arguments', message: 'bad field' }, ruT), /Недопустимые аргументы/);
  assert.match(errorText({ code: 'AUDIT_WRITE_FAILED', message: 'disk full' }, ruT), /журнал аудита/i);
  assert.match(errorText({ code: 'AUDIT_WRITE_FAILED', message: 'disk full' }, ruT), /disk full/);
  assert.equal(errorText('plain failure', enT), 'Request failed: plain failure');
  assert.equal(errorText({ code: 'unknown_code', message: 'detail' }, enT), 'Request failed: detail');
});

test('issues and host policy errors localize by code with server-message fallback', () => {
  const enT = translator('en');
  const ruT = translator('ru');
  assert.match(localizeIssue({ path: '$.rules[0].action', code: 'action.invalid', params: { value: 'allowx' }, message: 'Invalid action "allowx"' }, enT), /action/i);
  assert.match(localizeIssue({ path: '$.action', code: 'action.invalid', params: { value: 'allowx' }, message: 'Invalid action' }, ruT), /недопустим/i);
  assert.equal(
    localizeIssue({ path: '$.x', code: 'custom.unknown', message: 'Server detail' }, enT),
    'Server detail',
  );
  const fallback = localizePolicyError({ code: 'policy.invalid_json', message: 'Unexpected end of JSON' }, enT);
  assert.match(fallback, /JSON/i);
  assert.equal(fallback.includes('Unexpected end of JSON'), true);
  const localized = localizePolicyError({ code: 'policy.edit_disabled', message: 'Disabled' }, ruT);
  assert.match(localized, /редактирование/i);
  const withIssues = localizePolicyError({
    code: 'policy.invalid_type',
    message: 'bad',
    issues: [{ path: '$.rules', code: 'policy.invalid_type', params: { expected: 'array', actual: 'object' }, message: 'Expected array, got object' }],
  }, enT);
  assert.match(withIssues, /expected array/i);
});

test('settings draft helpers only offer stricter actions and preserve sessionId', () => {
  assert.deepEqual(ruleActionChoices('allow'), ['allow', 'ask', 'deny']);
  assert.deepEqual(ruleActionChoices('ask'), ['ask', 'deny']);
  assert.deepEqual(ruleActionChoices('deny'), ['deny']);
  const policy = {
    version: 1,
    tenantId: 'acme',
    defaultAction: 'deny',
    rules: [
      { id: 'read-src', match: { tools: ['read'] }, action: 'allow' },
      { id: 'edit-ask', match: { tools: ['edit'] }, action: 'ask' },
      { id: 'secret-deny', match: { paths: ['**/.env'] }, action: 'deny' },
    ],
    sessionProfiles: [
      { id: 'strict', title: { en: 'Strict', ru: 'Строгий' }, rules: [] },
      { id: 'plain', rules: [] },
    ],
  };
  assert.equal(profileDisplayTitle(policy.sessionProfiles[0], 'ru'), 'Строгий');
  assert.equal(profileDisplayTitle(policy.sessionProfiles[1], 'ru'), 'plain');
  const draft = settingsDraftFrom({ sessionId: 's-1', profileId: 'strict', tightenings: [{ ruleId: 'read-src', action: 'ask' }] }, policy);
  assert.equal(draft.profileId, 'strict');
  assert.deepEqual(draft.tightenings, { 'read-src': 'ask' });
  const update = buildSessionSettingsUpdate('s-1', { profileId: '', tightenings: { 'read-src': 'ask', 'edit-ask': '', 'secret-deny': 'deny' } }, policy);
  assert.deepEqual(update, {
    sessionId: 's-1',
    settings: { tightenings: [{ ruleId: 'read-src', action: 'ask' }] },
  });
  const empty = buildSessionSettingsUpdate('s-1', { profileId: '', tightenings: {} }, policy);
  assert.deepEqual(empty, { sessionId: 's-1', settings: null });
  const profileOnly = buildSessionSettingsUpdate('s-1', { profileId: 'strict', tightenings: { 'read-src': '' } }, policy);
  assert.deepEqual(profileOnly, { sessionId: 's-1', settings: { profileId: 'strict' } });
});

test('first-run policy editor draft is deny-by-default and never replaces loaded or invalid text', () => {
  const draft = defaultPolicyDraft('personal');
  const parsed = JSON.parse(draft);
  assert.equal(parsed.version, 1);
  assert.equal(parsed.tenantId, 'personal');
  assert.equal(parsed.defaultAction, 'deny');
  assert.deepEqual(parsed.rules, []);
  assert.deepEqual(parsed.sessionProfiles, []);
  assert.equal(draft.endsWith('\n'), true);
  assert.equal(JSON.parse(defaultPolicyDraft('   ')).tenantId, 'personal');

  assert.equal(
    initialPolicyEditorText({ text: null, policy: null, error: null }, 'personal'),
    draft,
  );
  assert.equal(
    initialPolicyEditorText({ text: null, policy: null, error: { code: 'policy.read_failed', message: 'missing' } }, 'personal'),
    draft,
  );
  assert.equal(
    initialPolicyEditorText({ text: null, policy: null, error: { code: 'policy.invalid_json', message: 'bad' } }, 'personal'),
    '',
  );
  assert.equal(
    initialPolicyEditorText({ text: '{"version":1}', policy: { version: 1 }, error: null }, 'personal'),
    '{"version":1}',
  );
});
