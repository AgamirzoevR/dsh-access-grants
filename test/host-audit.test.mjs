import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { AuditLog } from '../src/host/audit-log.ts';

function tempRoot() {
  return mkdtempSync(path.join(os.tmpdir(), 'dsh-grants-audit-'));
}

test('AuditLog appends redacted JSONL events with stable machine codes', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const audit = new AuditLog({ filePath: file, now: () => 1234 });
    const result = audit.append({
      type: 'grant_issued',
      code: 'grant_issued',
      grantId: 'g-1',
      token: 'super-secret-token',
      nested: {
        apiKey: 'abc',
        password: 'p',
        authorization: 'Bearer x',
        cookie: 'session=x',
        safe: 'visible',
      },
      list: [{ secret: 'hide' }, 'ok'],
      long: 'x'.repeat(3000),
    });
    assert.deepEqual(result, { ok: true });
    const lines = readFileSync(file, 'utf8').trim().split('\n');
    assert.equal(lines.length, 1);
    const entry = JSON.parse(lines[0]);
    assert.equal(entry.type, 'grant_issued');
    assert.equal(entry.at, 1234);
    assert.equal(entry.token, '[REDACTED]');
    assert.equal(entry.nested.apiKey, '[REDACTED]');
    assert.equal(entry.nested.password, '[REDACTED]');
    assert.equal(entry.nested.authorization, '[REDACTED]');
    assert.equal(entry.nested.cookie, '[REDACTED]');
    assert.equal(entry.nested.safe, 'visible');
    assert.equal(entry.list[0].secret, '[REDACTED]');
    assert.equal(entry.list[1], 'ok');
    assert.ok(entry.long.length < 3000);
    assert.equal(audit.lastError(), null);

    audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' });
    assert.equal(readFileSync(file, 'utf8').trim().split('\n').length, 2);
    const recent = audit.readRecent(1);
    assert.equal(recent.ok, true);
    assert.equal(recent.entries.length, 1);
    assert.equal(recent.entries[0].type, 'decision');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog failures are reported without throwing and never hide the previous error', () => {
  const root = tempRoot();
  try {
    const dirAsFile = path.join(root, 'not-a-file');
    mkdirSync(dirAsFile);
    const audit = new AuditLog({ filePath: dirAsFile, now: () => 10 });
    const result = audit.append({ type: 'policy_error', code: 'policy.invalid_json' });
    assert.equal(result.ok, false);
    assert.match(result.error, /audit/i);
    assert.match(audit.lastError() ?? '', /audit/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog readRecent handles missing file and corrupt lines fail closed', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const audit = new AuditLog({ filePath: file });
    assert.deepEqual(audit.readRecent(10), { ok: true, entries: [] });
    writeFileSync(file, '{"type":"decision","at":1}\nnot-json\n', 'utf8');
    const read = audit.readRecent(10);
    assert.equal(read.ok, false);
    assert.match(read.error, /audit/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
