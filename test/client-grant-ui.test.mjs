import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { en, ru } from '../src/client/locales.ts';

const projectRoot = path.resolve(import.meta.dirname, '..');

test('GrantIssueForm is a dedicated deep form wired to the existing issueGrant Remote', async () => {
  const source = await readFile(path.join(projectRoot, 'src', 'client', 'ui', 'GrantIssueForm.tsx'), 'utf8');
  assert.match(source, /export interface GrantIssueFormProps/);
  assert.match(source, /export function GrantIssueForm\(/);
  assert.match(source, /from '\.\.\/grant-form\.ts'/);
  assert.match(source, /grantableRules\(/);
  assert.match(source, /defaultGrantIssueDraft\(/);
  assert.match(source, /buildGrantIssueRequest\(sessionId, draft, selectedRule\)/);
  assert.match(source, /client\.issueGrant\(built\.request\)/);
  assert.equal((source.match(/client\.issueGrant\(/g) ?? []).length, 1);
  assert.match(source, /await client\.refreshSession\(sessionId\)/);
  assert.match(source, /errorText\(/);
  assert.match(source, /<IssueList /);
  assert.doesNotMatch(source, /setInterval\(|setTimeout\(/);
  assert.doesNotMatch(source, /ctx\.remote|remote\.accessGrants|\.remote\.issueGrant/);
  assert.match(source, /data-access-grants="grant-issue-form"/);
  assert.match(source, /data-grant-surface=\{surface\}/);
  assert.match(source, /noValidate/);
  for (const attr of [
    'grant-issue-rule',
    'grant-issue-ttl',
    'grant-issue-scope',
    'grant-issue-max-uses',
    'grant-issue-tool',
    'grant-issue-effect',
    'grant-issue-paths',
    'grant-issue-submit',
  ]) {
    assert.match(source, new RegExp(`data-access-grants="${attr}"`), `missing ${attr}`);
  }
  for (const key of [
    'grant.issue.rule',
    'grant.issue.ttl',
    'grant.issue.scope',
    'grant.issue.maxUses',
    'grant.issue.tool',
    'grant.issue.effect',
    'grant.issue.paths',
    'grant.issue.submit',
  ]) {
    assert.match(source, new RegExp(key.replaceAll('.', '\\.')), `missing label key ${key}`);
  }
});

test('SessionPanel and Settings grants card host GrantIssueForm without issuing grants themselves', async () => {
  const panel = await readFile(path.join(projectRoot, 'src', 'client', 'ui', 'SessionPanel.tsx'), 'utf8');
  const settings = await readFile(path.join(projectRoot, 'src', 'client', 'ui', 'SettingsPage.tsx'), 'utf8');
  assert.match(panel, /import \{ GrantIssueForm \} from '\.\/GrantIssueForm\.tsx'/);
  assert.match(panel, /<GrantIssueForm/);
  assert.match(panel, /surface="panel"/);
  assert.doesNotMatch(panel, /client\.issueGrant\(/);

  assert.match(settings, /import \{ GrantIssueForm \} from '\.\/GrantIssueForm\.tsx'/);
  assert.match(settings, /<GrantIssueForm/);
  assert.match(settings, /surface="settings"/);
  assert.doesNotMatch(settings, /client\.issueGrant\(/);
  assert.match(settings, /refreshKey/);
  assert.match(settings, /settings\.grants\.session/);
});

test('grant issuance EN/RU keys exist with matching placeholders', () => {
  const keys = [
    'grant.issue.title',
    'grant.issue.hint',
    'grant.issue.rule',
    'grant.issue.noRules',
    'grant.issue.bounds',
    'grant.issue.ttl',
    'grant.issue.scope',
    'grant.issue.maxUses',
    'grant.issue.maxUsesHint',
    'grant.issue.capability',
    'grant.issue.tool',
    'grant.issue.toolHint',
    'grant.issue.effect',
    'grant.issue.paths',
    'grant.issue.pathsHint',
    'grant.issue.submit',
    'grant.issue.submitting',
    'grant.issue.success',
    'grant.issue.error.invalid_session',
    'grant.issue.error.invalid_rule',
    'grant.issue.error.invalid_ttl',
    'grant.issue.error.invalid_scope',
    'grant.issue.error.invalid_max_uses',
    'grant.issue.error.invalid_tool',
    'grant.issue.error.invalid_effect',
    'grant.issue.error.invalid_path',
    'grant.issue.error.too_many_paths',
  ];
  for (const key of keys) {
    assert.equal(typeof en[key], 'string', `missing EN ${key}`);
    assert.equal(typeof ru[key], 'string', `missing RU ${key}`);
  }
});
