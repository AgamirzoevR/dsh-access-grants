import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, statSync, symlinkSync, lstatSync, existsSync } from 'node:fs';
import { AuditLog } from '../src/host/audit-log.ts';
import {
  AUDIT_CHAIN_GENESIS,
  canonicalAuditEvent,
  computeAuditChainHash,
  verifyAuditLines,
} from '../src/host/audit-chain.ts';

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
    assert.deepEqual(Object.keys(entry.chain).sort(), ['hash', 'prevHash', 'seq']);
    assert.equal(entry.chain.seq, 1);
    assert.equal(entry.chain.prevHash, AUDIT_CHAIN_GENESIS);
    assert.match(entry.chain.hash, /^[0-9a-f]{64}$/);
    const { chain: firstChain, ...firstEvent } = entry;
    assert.equal(
      firstChain.hash,
      computeAuditChainHash(1, AUDIT_CHAIN_GENESIS, canonicalAuditEvent(firstEvent)),
    );
    assert.equal(verifyAuditLines(lines).status, 'valid');

    audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' });
    const secondLines = readFileSync(file, 'utf8').trim().split('\n');
    assert.equal(secondLines.length, 2);
    const secondEntry = JSON.parse(secondLines[1]);
    assert.equal(secondEntry.chain.seq, 2);
    assert.equal(secondEntry.chain.prevHash, firstChain.hash);
    const { chain: secondChain, ...secondEvent } = secondEntry;
    assert.equal(
      secondChain.hash,
      computeAuditChainHash(2, firstChain.hash, canonicalAuditEvent(secondEvent)),
    );
    const verified = verifyAuditLines(secondLines);
    assert.equal(verified.status, 'valid');
    assert.equal(verified.chainedRecords, 2);
    assert.equal(verified.lastSeq, 2);
    assert.equal(verified.headHash, secondChain.hash);
    const recent = audit.readRecent(1);
    assert.equal(recent.ok, true);
    assert.equal(recent.entries.length, 1);
    assert.equal(recent.entries[0].type, 'decision');
    assert.equal(recent.entries[0].chain.seq, 2);
    assert.equal(recent.entries[0].chain.hash, secondChain.hash);
    assert.equal(audit.lastError(), null);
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
    const repeated = audit.append({ type: 'policy_error', code: 'policy.invalid_json' });
    assert.equal(repeated.ok, false);
    assert.match(repeated.error, /audit/i);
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
    assert.match(audit.lastError() ?? '', /audit/i);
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
    assert.equal(entry.chain.seq, 1);
    assert.equal(verifyAuditLines([JSON.stringify(entry)]).status, 'valid');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog continues the chain after a legacy prefix and across instances', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    writeFileSync(
      file,
      '{"type":"decision","at":1,"action":"allow"}\n{"type":"policy_loaded","at":2}\n',
      'utf8',
    );
    const first = new AuditLog({ filePath: file, now: () => 100 });
    assert.deepEqual(first.append({ type: 'grant_issued', code: 'grant_issued', grantId: 'g-1' }), { ok: true });

    const linesAfterFirst = readFileSync(file, 'utf8').trim().split('\n');
    assert.equal(linesAfterFirst.length, 3);
    const chainedFirst = JSON.parse(linesAfterFirst[2]);
    assert.equal(chainedFirst.chain.seq, 1);
    assert.equal(chainedFirst.chain.prevHash, AUDIT_CHAIN_GENESIS);
    const verifiedFirst = verifyAuditLines(linesAfterFirst);
    assert.equal(verifiedFirst.status, 'valid');
    assert.equal(verifiedFirst.legacyRecords, 2);
    assert.equal(verifiedFirst.chainedRecords, 1);
    assert.equal(verifiedFirst.firstSeq, 1);
    assert.equal(verifiedFirst.lastSeq, 1);
    assert.equal(verifiedFirst.headHash, chainedFirst.chain.hash);

    const recent = first.readRecent(10);
    assert.equal(recent.ok, true);
    assert.equal(recent.entries.length, 3);
    assert.equal(Object.hasOwn(recent.entries[0], 'chain'), false);
    assert.equal(recent.entries[2].chain.seq, 1);

    const second = new AuditLog({ filePath: file, now: () => 200 });
    assert.deepEqual(second.append({ type: 'decision', code: 'rule_allow', action: 'allow' }), { ok: true });
    const linesAfterSecond = readFileSync(file, 'utf8').trim().split('\n');
    assert.equal(linesAfterSecond.length, 4);
    const chainedSecond = JSON.parse(linesAfterSecond[3]);
    assert.equal(chainedSecond.chain.seq, 2);
    assert.equal(chainedSecond.chain.prevHash, chainedFirst.chain.hash);
    const verifiedSecond = verifyAuditLines(linesAfterSecond);
    assert.equal(verifiedSecond.status, 'valid');
    assert.equal(verifiedSecond.legacyRecords, 2);
    assert.equal(verifiedSecond.chainedRecords, 2);
    assert.equal(verifiedSecond.firstSeq, 1);
    assert.equal(verifiedSecond.lastSeq, 2);
    assert.equal(verifiedSecond.headHash, chainedSecond.chain.hash);

    const latest = second.readRecent(1);
    assert.equal(latest.ok, true);
    assert.equal(latest.entries[0].chain.seq, 2);
    assert.equal(latest.entries[0].chain.hash, chainedSecond.chain.hash);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog fails closed without appending to corrupted or non-chain files', () => {
  const cases = [
    {
      name: 'tampered event field',
      setup(file) {
        const audit = new AuditLog({ filePath: file, now: () => 10 });
        assert.equal(audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' }).ok, true);
        assert.equal(audit.append({ type: 'decision', code: 'rule_deny', action: 'deny' }).ok, true);
        const lines = readFileSync(file, 'utf8').trim().split('\n');
        const first = JSON.parse(lines[0]);
        first.action = 'deny';
        lines[0] = JSON.stringify(first);
        writeFileSync(file, `${lines.join('\n')}\n`, 'utf8');
      },
    },
    {
      name: 'corrupt JSON line',
      setup(file) {
        writeFileSync(file, '{"type":"decision","at":1}\nnot-json\n', 'utf8');
      },
    },
    {
      name: 'legacy record after chain',
      setup(file) {
        const audit = new AuditLog({ filePath: file, now: () => 10 });
        assert.equal(audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' }).ok, true);
        writeFileSync(file, `${readFileSync(file, 'utf8')}{"type":"decision","at":2}\n`, 'utf8');
      },
    },
    {
      name: 'malformed chain envelope',
      setup(file) {
        writeFileSync(file, '{"type":"decision","at":1,"chain":null}\n', 'utf8');
      },
    },
  ];

  for (const scenario of cases) {
    const root = tempRoot();
    try {
      const file = path.join(root, 'audit.jsonl');
      scenario.setup(file);
      const corruptBefore = readFileSync(file);
      const audit = new AuditLog({ filePath: file, now: () => 999 });
      const firstAttempt = audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' });
      assert.equal(firstAttempt.ok, false, scenario.name);
      assert.match(firstAttempt.error, /audit/i, scenario.name);
      assert.match(audit.lastError() ?? '', /audit/i, scenario.name);
      assert.deepEqual(readFileSync(file), corruptBefore, `${scenario.name}: file must stay untouched`);
      const secondAttempt = audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' });
      assert.equal(secondAttempt.ok, false, `${scenario.name}: repeated append must stay blocked`);
      assert.match(secondAttempt.error, /audit/i, scenario.name);
      assert.deepEqual(readFileSync(file), corruptBefore, `${scenario.name}: repeated append must not write`);
      const read = audit.readRecent(10);
      assert.equal(read.ok, false, scenario.name);
      assert.match(read.error, /audit/i, scenario.name);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test('AuditLog blocks later writes after readRecent detects tampering', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const audit = new AuditLog({ filePath: file, now: () => 10 });
    assert.equal(audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' }).ok, true);
    assert.equal(audit.append({ type: 'decision', code: 'rule_deny', action: 'deny' }).ok, true);

    const lines = readFileSync(file, 'utf8').trim().split('\n');
    const first = JSON.parse(lines[0]);
    first.code = 'rule_deny';
    lines[0] = JSON.stringify(first);
    writeFileSync(file, `${lines.join('\n')}\n`, 'utf8');
    const tamperedBefore = readFileSync(file);

    const read = audit.readRecent(10);
    assert.equal(read.ok, false);
    assert.match(read.error, /audit/i);
    assert.match(read.error, /hash_mismatch|corrupt|chain/i);
    assert.match(audit.lastError() ?? '', /audit/i);
    assert.match(audit.lastError() ?? '', /hash_mismatch|corrupt|chain/i);

    const appended = audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' });
    assert.equal(appended.ok, false);
    assert.match(appended.error, /audit/i);
    assert.match(audit.lastError() ?? '', /audit/i);
    assert.deepEqual(readFileSync(file), tamperedBefore);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog refreshes its head from a valid prefix or empty file on readRecent', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const audit = new AuditLog({ filePath: file, now: () => 10 });
    assert.equal(audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' }).ok, true);
    assert.equal(audit.append({ type: 'decision', code: 'rule_deny', action: 'deny' }).ok, true);
    const fullLines = readFileSync(file, 'utf8').trim().split('\n');
    const firstHash = JSON.parse(fullLines[0]).chain.hash;

    // External tail truncation to a still-valid prefix must be picked up by readRecent.
    writeFileSync(file, `${fullLines[0]}\n`, 'utf8');
    const afterTruncate = audit.readRecent(10);
    assert.equal(afterTruncate.ok, true);
    assert.equal(afterTruncate.entries.length, 1);
    assert.equal(audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' }).ok, true);
    const continuedLines = readFileSync(file, 'utf8').trim().split('\n');
    assert.equal(continuedLines.length, 2);
    const continued = JSON.parse(continuedLines[1]);
    assert.equal(continued.chain.seq, 2);
    assert.equal(continued.chain.prevHash, firstHash);
    const verifiedContinuation = verifyAuditLines(continuedLines);
    assert.equal(verifiedContinuation.status, 'valid');
    assert.equal(verifiedContinuation.lastSeq, 2);

    // External truncation to an empty file must reset the head to genesis.
    writeFileSync(file, '', 'utf8');
    const afterEmpty = audit.readRecent(10);
    assert.deepEqual(afterEmpty, { ok: true, entries: [] });
    assert.equal(audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' }).ok, true);
    const restartedLines = readFileSync(file, 'utf8').trim().split('\n');
    assert.equal(restartedLines.length, 1);
    const restarted = JSON.parse(restartedLines[0]);
    assert.equal(restarted.chain.seq, 1);
    assert.equal(restarted.chain.prevHash, AUDIT_CHAIN_GENESIS);
    const verifiedRestart = verifyAuditLines(restartedLines);
    assert.equal(verifiedRestart.status, 'valid');
    assert.equal(verifiedRestart.lastSeq, 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
