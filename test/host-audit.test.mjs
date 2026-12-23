import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, statSync, symlinkSync, lstatSync, existsSync } from 'node:fs';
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

test('AuditLog rejects symlinked log files for append and read', () => {
  const root = tempRoot();
  try {
    const target = path.join(root, 'target.jsonl');
    writeFileSync(target, '{"type":"policy_loaded","at":1}\n', 'utf8');
    const link = path.join(root, 'audit.jsonl');
    try {
      symlinkSync(target, link, 'file');
    } catch {
      return;
    }
    if (!existsSync(link) || !lstatSync(link).isSymbolicLink()) return;
    const audit = new AuditLog({ filePath: link, now: () => 2 });
    const appended = audit.append({ type: 'decision', action: 'allow' });
    assert.equal(appended.ok, false);
    assert.match(appended.error, /symlink|regular/i);
    const read = audit.readRecent(10);
    assert.equal(read.ok, false);
    assert.match(read.error, /symlink|regular/i);
    assert.equal(readFileSync(target, 'utf8'), '{"type":"policy_loaded","at":1}\n');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog rejects symlinked parent directories for append and read', () => {
  const root = tempRoot();
  try {
    const targetDir = path.join(root, 'real-dir');
    mkdirSync(targetDir, { recursive: true });
    const linkDir = path.join(root, 'link-dir');
    try {
      symlinkSync(targetDir, linkDir, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      return;
    }
    if (!lstatSync(linkDir).isSymbolicLink()) return;
    const audit = new AuditLog({ filePath: path.join(linkDir, 'audit.jsonl'), now: () => 10 });
    const appended = audit.append({ type: 'decision', action: 'allow' });
    assert.equal(appended.ok, false);
    assert.match(appended.error, /directory|symlink/i);
    const read = audit.readRecent(10);
    assert.equal(read.ok, false);
    assert.match(read.error, /directory|symlink/i);
    assert.equal(existsSync(path.join(targetDir, 'audit.jsonl')), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog enforces restrictive permissions on POSIX and bounds reads', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const audit = new AuditLog({ filePath: file, now: () => 10 });
    assert.deepEqual(audit.append({ type: 'decision', action: 'allow' }), { ok: true });
    if (process.platform !== 'win32') {
      assert.equal(statSync(file).mode & 0o777, 0o600);
      assert.equal(statSync(root).mode & 0o777, 0o700);
    }

    writeFileSync(file, Buffer.from([0xff, 0xfe, 0xfd]));
    const invalidUtf8 = audit.readRecent(10);
    assert.equal(invalidUtf8.ok, false);
    assert.match(invalidUtf8.error, /UTF-8/i);

    writeFileSync(file, 'x'.repeat(16 * 1024 * 1024 + 1), 'utf8');
    const tooLarge = audit.readRecent(10);
    assert.equal(tooLarge.ok, false);
    assert.match(tooLarge.error, /too large/i);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog redacts cyclic objects and deep structures without throwing', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const audit = new AuditLog({ filePath: file, now: () => 10 });
    const cyclic = { type: 'decision', code: 'cyclic', at: 10 };
    cyclic.self = cyclic;
    assert.deepEqual(audit.append(cyclic), { ok: true });
    const entry = JSON.parse(readFileSync(file, 'utf8').trim());
    assert.equal(entry.type, 'decision');
    assert.equal(typeof entry.self, 'object');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
