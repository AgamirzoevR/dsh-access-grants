import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  truncateSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { AuditLog } from '../src/host/audit-log.ts';
import {
  AUDIT_CHAIN_GENESIS,
  canonicalAuditEvent,
  computeAuditChainHash,
  verifyAuditLines,
} from '../src/host/audit-chain.ts';

const MAX_AUDIT_FILE_BYTES = 65_536;

function tempRoot() {
  return mkdtempSync(path.join(os.tmpdir(), 'dsh-grants-audit-'));
}

function paddedEvent(label, chunks = 20) {
  return {
    type: 'decision',
    code: 'rule_allow',
    action: 'allow',
    label,
    padding: Array.from({ length: chunks }, () => 'p'.repeat(2000)),
  };
}

function sealedSegmentNames(root) {
  return readdirSync(root)
    .filter(name => /^audit-\d{6,}\.jsonl$/.test(name))
    .sort();
}

function jsonlLines(filePath) {
  return readFileSync(filePath, 'utf8').split('\n').filter(line => line.length > 0);
}

function allAuditLines(root) {
  const lines = [];
  for (const name of [...sealedSegmentNames(root), 'audit.jsonl']) {
    const filePath = path.join(root, name);
    if (existsSync(filePath)) lines.push(...jsonlLines(filePath));
  }
  return lines;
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

test('AuditLog rejects a single audit line larger than the rotation threshold', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const audit = new AuditLog({ filePath: file, maxFileBytes: MAX_AUDIT_FILE_BYTES, now: () => 10 });
    assert.deepEqual(audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' }), { ok: true });
    const before = readFileSync(file);
    const oversized = audit.append(paddedEvent('oversized', 40));
    assert.equal(oversized.ok, false);
    assert.match(oversized.error, /too large|exceed|maximum/i);
    assert.match(audit.lastError() ?? '', /too large|exceed|maximum/i);
    assert.deepEqual(readFileSync(file), before);
    assert.deepEqual(sealedSegmentNames(root), []);

    assert.deepEqual(audit.append({ type: 'decision', code: 'rule_deny', action: 'deny' }), { ok: true });
    const lines = jsonlLines(file);
    assert.equal(lines.length, 2);
    assert.equal(verifyAuditLines(lines).status, 'valid');
    assert.equal(audit.lastError(), null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog rotates the active log by size and continues the chain across sealed segments', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const maxFileBytes = MAX_AUDIT_FILE_BYTES;
    const audit = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 1000 });
    for (let index = 0; index < 6; index += 1) {
      assert.deepEqual(audit.append(paddedEvent(`event-${String(index)}`)), { ok: true });
    }

    assert.deepEqual(sealedSegmentNames(root), [
      'audit-000001.jsonl',
      'audit-000002.jsonl',
      'audit-000003.jsonl',
      'audit-000004.jsonl',
      'audit-000005.jsonl',
    ]);
    assert.ok(statSync(file).size <= maxFileBytes);
    for (const name of sealedSegmentNames(root)) {
      assert.ok(statSync(path.join(root, name)).size <= maxFileBytes, name);
      if (process.platform !== 'win32') {
        assert.equal(statSync(path.join(root, name)).mode & 0o777, 0o600, name);
      }
    }

    const lines = allAuditLines(root);
    assert.equal(lines.length, 6);
    const records = lines.map(line => JSON.parse(line));
    assert.deepEqual(records.map(record => record.chain.seq), [1, 2, 3, 4, 5, 6]);
    for (let index = 1; index < records.length; index += 1) {
      assert.equal(records[index].chain.prevHash, records[index - 1].chain.hash);
    }

    let previousHash = AUDIT_CHAIN_GENESIS;
    for (const name of [...sealedSegmentNames(root), 'audit.jsonl']) {
      const fileLines = jsonlLines(path.join(root, name));
      const first = JSON.parse(fileLines[0]);
      assert.equal(first.chain.prevHash, previousHash, name);
      previousHash = JSON.parse(fileLines[fileLines.length - 1]).chain.hash;
    }

    const verified = verifyAuditLines(lines);
    assert.equal(verified.status, 'valid');
    assert.equal(verified.chainedRecords, 6);
    assert.equal(verified.firstSeq, 1);
    assert.equal(verified.lastSeq, 6);
    assert.equal(verified.headHash, previousHash);

    const recent = audit.readRecent(3);
    assert.equal(recent.ok, true);
    assert.deepEqual(recent.entries.map(entry => entry.chain.seq), [4, 5, 6]);
    assert.equal(audit.lastError(), null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog recovers the chain head from the last sealed segment when the active file is empty or missing', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const maxFileBytes = MAX_AUDIT_FILE_BYTES;
    const audit = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 10 });
    for (let index = 0; index < 3; index += 1) {
      assert.deepEqual(audit.append(paddedEvent(`initial-${String(index)}`)), { ok: true });
    }
    assert.deepEqual(sealedSegmentNames(root), ['audit-000001.jsonl', 'audit-000002.jsonl']);
    const sealedHead = JSON.parse(jsonlLines(path.join(root, 'audit-000002.jsonl')).at(-1)).chain.hash;

    writeFileSync(file, '', 'utf8');
    const afterEmpty = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 20 });
    assert.equal(afterEmpty.append(paddedEvent('after-empty')).ok, true);
    const continued = JSON.parse(jsonlLines(file)[0]);
    assert.equal(continued.chain.seq, 3);
    assert.equal(continued.chain.prevHash, sealedHead);
    const verifiedAfterEmpty = verifyAuditLines(allAuditLines(root));
    assert.equal(verifiedAfterEmpty.status, 'valid');
    assert.equal(verifiedAfterEmpty.lastSeq, 3);

    unlinkSync(file);
    const afterMissing = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 30 });
    const readMissing = afterMissing.readRecent(10);
    assert.equal(readMissing.ok, true);
    assert.deepEqual(readMissing.entries.map(entry => entry.chain.seq), [1, 2]);
    assert.equal(afterMissing.append(paddedEvent('after-missing')).ok, true);
    const restarted = JSON.parse(jsonlLines(file)[0]);
    assert.equal(restarted.chain.seq, 3);
    assert.equal(restarted.chain.prevHash, sealedHead);
    const verifiedAfterMissing = verifyAuditLines(allAuditLines(root));
    assert.equal(verifiedAfterMissing.status, 'valid');
    assert.equal(verifiedAfterMissing.chainedRecords, 3);
    assert.equal(verifiedAfterMissing.lastSeq, 3);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog restarts with sealed segments and a non-empty active file', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const maxFileBytes = MAX_AUDIT_FILE_BYTES;
    const audit = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 10 });
    for (let index = 0; index < 3; index += 1) {
      assert.deepEqual(audit.append(paddedEvent(`restart-${String(index)}`)), { ok: true });
    }
    assert.deepEqual(sealedSegmentNames(root), ['audit-000001.jsonl', 'audit-000002.jsonl']);
    const activeLines = jsonlLines(file);
    assert.equal(activeLines.length, 1);
    const activeHead = JSON.parse(activeLines[0]).chain;

    const restarted = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 20 });
    assert.deepEqual(
      restarted.append({ type: 'policy_loaded', code: 'policy_loaded', source: 'initial' }),
      { ok: true },
    );
    const linesAfterRestart = jsonlLines(file);
    assert.equal(linesAfterRestart.length, 2);
    const continued = JSON.parse(linesAfterRestart[1]);
    assert.equal(continued.chain.seq, 4);
    assert.equal(continued.chain.prevHash, activeHead.hash);
    const verified = verifyAuditLines(allAuditLines(root));
    assert.equal(verified.status, 'valid');
    assert.equal(verified.chainedRecords, 4);
    assert.equal(verified.lastSeq, 4);
    assert.equal(restarted.lastError(), null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog detects chain breaks and legacy records across sealed segment boundaries', () => {
  {
    const root = tempRoot();
    try {
      const file = path.join(root, 'audit.jsonl');
      const maxFileBytes = MAX_AUDIT_FILE_BYTES;
      const audit = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 10 });
      for (let index = 0; index < 4; index += 1) {
        assert.deepEqual(audit.append(paddedEvent(`gap-${String(index)}`)), { ok: true });
      }
      assert.deepEqual(sealedSegmentNames(root), [
        'audit-000001.jsonl',
        'audit-000002.jsonl',
        'audit-000003.jsonl',
      ]);
      unlinkSync(path.join(root, 'audit-000002.jsonl'));
      const restarted = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 20 });
      const read = restarted.readRecent(10);
      assert.equal(read.ok, false);
      assert.match(read.error, /chain|seq_mismatch|broken/i);
      assert.match(restarted.lastError() ?? '', /chain|seq_mismatch|broken/i);
      const appended = restarted.append({ type: 'decision', code: 'rule_allow' });
      assert.equal(appended.ok, false);
      assert.match(appended.error, /chain|seq_mismatch|broken/i);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }

  {
    const root = tempRoot();
    try {
      const file = path.join(root, 'audit.jsonl');
      const maxFileBytes = MAX_AUDIT_FILE_BYTES;
      const audit = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 10 });
      for (let index = 0; index < 3; index += 1) {
        assert.deepEqual(audit.append(paddedEvent(`legacy-boundary-${String(index)}`)), { ok: true });
      }
      assert.deepEqual(sealedSegmentNames(root), ['audit-000001.jsonl', 'audit-000002.jsonl']);
      writeFileSync(path.join(root, 'audit-000002.jsonl'), '{"type":"decision","at":2}\n', 'utf8');
      const restarted = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 20 });
      const read = restarted.readRecent(10);
      assert.equal(read.ok, false);
      assert.match(read.error, /legacy_after_chain|chain/i);
      assert.match(restarted.lastError() ?? '', /legacy_after_chain|chain/i);
      const appended = restarted.append({ type: 'decision', code: 'rule_allow' });
      assert.equal(appended.ok, false);
      assert.match(appended.error, /legacy_after_chain|chain/i);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test('AuditLog retention keeps only the most recent sealed segments', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const maxFileBytes = MAX_AUDIT_FILE_BYTES;
    const audit = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 2, now: () => 10 });
    for (let index = 0; index < 6; index += 1) {
      assert.deepEqual(audit.append(paddedEvent(`retained-${String(index)}`)), { ok: true });
    }
    assert.deepEqual(sealedSegmentNames(root), ['audit-000004.jsonl', 'audit-000005.jsonl']);

    const lines = allAuditLines(root);
    const pruned = verifyAuditLines(lines, { allowPrunedPrefix: true });
    assert.equal(pruned.status, 'valid_with_pruned_prefix');
    assert.equal(pruned.firstSeq, 4);
    assert.equal(pruned.lastSeq, 6);
    assert.equal(pruned.chainedRecords, 3);

    const recent = audit.readRecent(10);
    assert.equal(recent.ok, true);
    assert.deepEqual(recent.entries.map(entry => entry.chain.seq), [4, 5, 6]);

    assert.equal(audit.append(paddedEvent('retained-next')).ok, true);
    assert.deepEqual(sealedSegmentNames(root), ['audit-000005.jsonl', 'audit-000006.jsonl']);
    const verifiedAfter = verifyAuditLines(allAuditLines(root), { allowPrunedPrefix: true });
    assert.equal(verifiedAfter.status, 'valid_with_pruned_prefix');
    assert.equal(verifiedAfter.firstSeq, 5);
    assert.equal(verifiedAfter.lastSeq, 7);

    const singleDir = path.join(root, 'single');
    mkdirSync(singleDir);
    const singleFile = path.join(singleDir, 'audit.jsonl');
    const single = new AuditLog({ filePath: singleFile, maxFileBytes, retentionSegments: 1, now: () => 20 });
    for (let index = 0; index < 3; index += 1) {
      assert.deepEqual(single.append(paddedEvent(`single-${String(index)}`)), { ok: true });
    }
    assert.deepEqual(sealedSegmentNames(singleDir), ['audit-000002.jsonl']);
    unlinkSync(singleFile);
    const restarted = new AuditLog({ filePath: singleFile, maxFileBytes, retentionSegments: 1, now: () => 30 });
    assert.equal(restarted.append(paddedEvent('single-next')).ok, true);
    const singleLines = allAuditLines(singleDir);
    const singleVerified = verifyAuditLines(singleLines, { allowPrunedPrefix: true });
    assert.equal(singleVerified.status, 'valid_with_pruned_prefix');
    assert.equal(singleVerified.firstSeq, 2);
    assert.equal(singleVerified.lastSeq, 3);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog fails closed without losing data when rotation or retention fails', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const maxFileBytes = MAX_AUDIT_FILE_BYTES;

    const rotationAudit = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 5, now: () => 10 });
    assert.deepEqual(rotationAudit.append(paddedEvent('rotation-one')), { ok: true });
    const activeBeforeRotation = readFileSync(file);
    writeFileSync(path.join(root, 'audit-1.jsonl'), 'not-a-segment\n', 'utf8');
    const rotationFailure = rotationAudit.append(paddedEvent('rotation-two'));
    assert.equal(rotationFailure.ok, false);
    assert.match(rotationFailure.error, /rotation|unexpected|segment/i);
    assert.match(rotationAudit.lastError() ?? '', /rotation|unexpected|segment/i);
    assert.deepEqual(readFileSync(file), activeBeforeRotation);
    assert.deepEqual(sealedSegmentNames(root), []);
    const rotationRetry = rotationAudit.append(paddedEvent('rotation-three'));
    assert.equal(rotationRetry.ok, false);
    assert.deepEqual(readFileSync(file), activeBeforeRotation);
    unlinkSync(path.join(root, 'audit-1.jsonl'));

    const retentionDir = path.join(root, 'retention');
    mkdirSync(retentionDir);
    const retentionFile = path.join(retentionDir, 'audit.jsonl');
    const retentionAudit = new AuditLog({
      filePath: retentionFile,
      maxFileBytes,
      retentionSegments: 1,
      now: () => 20,
    });
    assert.deepEqual(retentionAudit.append(paddedEvent('retention-one')), { ok: true });
    assert.deepEqual(retentionAudit.append(paddedEvent('retention-two')), { ok: true });
    assert.deepEqual(sealedSegmentNames(retentionDir), ['audit-000001.jsonl']);
    unlinkSync(path.join(retentionDir, 'audit-000001.jsonl'));
    mkdirSync(path.join(retentionDir, 'audit-000001.jsonl'));
    const activeBeforeRetention = readFileSync(retentionFile);

    const retentionFailure = retentionAudit.append(paddedEvent('retention-three'));
    assert.equal(retentionFailure.ok, false);
    assert.match(retentionFailure.error, /retention|segment|regular|directory/i);
    assert.match(retentionAudit.lastError() ?? '', /retention|segment|regular|directory/i);
    assert.equal(existsSync(retentionFile), false);
    const rotated = path.join(retentionDir, 'audit-000002.jsonl');
    assert.deepEqual(readFileSync(rotated), activeBeforeRetention);
    const rotationSnapshot = readFileSync(rotated);
    const retentionRetry = retentionAudit.append(paddedEvent('retention-four'));
    assert.equal(retentionRetry.ok, false);
    assert.deepEqual(readFileSync(rotated), rotationSnapshot);

    rmSync(path.join(retentionDir, 'audit-000001.jsonl'), { recursive: true, force: true });
    const restarted = new AuditLog({
      filePath: retentionFile,
      maxFileBytes,
      retentionSegments: 1,
      now: () => 30,
    });
    const readBefore = restarted.readRecent(10);
    assert.equal(readBefore.ok, true);
    assert.deepEqual(readBefore.entries.map(entry => entry.chain.seq), [2]);
    assert.equal(restarted.append(paddedEvent('retention-five')).ok, true);
    const verified = verifyAuditLines(allAuditLines(retentionDir), { allowPrunedPrefix: true });
    assert.equal(verified.status, 'valid_with_pruned_prefix');
    assert.equal(verified.firstSeq, 2);
    assert.equal(verified.lastSeq, 3);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog rejects directory, symlink and unexpected audit segment entries', () => {
  const scenarios = [
    {
      name: 'directory segment',
      setup(root) {
        mkdirSync(path.join(root, 'audit-000001.jsonl'));
      },
      pattern: /segment|regular|directory/i,
    },
    {
      name: 'unexpected short segment name',
      setup(root) {
        writeFileSync(path.join(root, 'audit-1.jsonl'), '{"type":"decision","at":1}\n', 'utf8');
      },
      pattern: /unexpected|segment/i,
    },
    {
      name: 'non-canonical padded segment name',
      setup(root) {
        writeFileSync(path.join(root, 'audit-0000001.jsonl'), '{"type":"decision","at":1}\n', 'utf8');
      },
      pattern: /unexpected|segment/i,
    },
  ];
  for (const scenario of scenarios) {
    const root = tempRoot();
    try {
      const file = path.join(root, 'audit.jsonl');
      const legacy = '{"type":"decision","at":1}\n';
      writeFileSync(file, legacy, 'utf8');
      scenario.setup(root);
      const audit = new AuditLog({ filePath: file, maxFileBytes: MAX_AUDIT_FILE_BYTES, now: () => 10 });
      const appended = audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' });
      assert.equal(appended.ok, false, scenario.name);
      assert.match(appended.error, scenario.pattern, scenario.name);
      assert.match(audit.lastError() ?? '', scenario.pattern, scenario.name);
      assert.equal(readFileSync(file, 'utf8'), legacy, `${scenario.name}: active log must stay untouched`);
      const read = audit.readRecent(10);
      assert.equal(read.ok, false, scenario.name);
      assert.match(read.error, scenario.pattern, scenario.name);
      const repeated = audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' });
      assert.equal(repeated.ok, false, scenario.name);
      assert.equal(readFileSync(file, 'utf8'), legacy, `${scenario.name}: active log must stay untouched`);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }

  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const target = path.join(root, 'target.jsonl');
    writeFileSync(target, '{"type":"decision","at":1}\n', 'utf8');
    try {
      symlinkSync(target, path.join(root, 'audit-000001.jsonl'), 'file');
    } catch {
      return;
    }
    if (!lstatSync(path.join(root, 'audit-000001.jsonl')).isSymbolicLink()) return;
    const audit = new AuditLog({ filePath: file, maxFileBytes: MAX_AUDIT_FILE_BYTES, now: () => 10 });
    const appended = audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' });
    assert.equal(appended.ok, false);
    assert.match(appended.error, /segment|symlink|regular/i);
    const read = audit.readRecent(10);
    assert.equal(read.ok, false);
    assert.match(read.error, /segment|symlink|regular/i);
    assert.equal(readFileSync(target, 'utf8'), '{"type":"decision","at":1}\n');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog retention fails closed when deleting an old sealed segment fails', () => {
  if (process.platform !== 'win32') return;
  const root = tempRoot();
  const segment = path.join(root, 'audit-000001.jsonl');
  let aclApplied = false;
  try {
    const file = path.join(root, 'audit.jsonl');
    const maxFileBytes = MAX_AUDIT_FILE_BYTES;
    const audit = new AuditLog({ filePath: file, maxFileBytes, retentionSegments: 1, now: () => 10 });
    assert.deepEqual(audit.append(paddedEvent('unlink-one')), { ok: true });
    assert.deepEqual(audit.append(paddedEvent('unlink-two')), { ok: true });
    assert.deepEqual(sealedSegmentNames(root), ['audit-000001.jsonl']);
    const activeBefore = readFileSync(file);
    try {
      execFileSync('icacls', [segment, '/deny', '*S-1-1-0:(D)'], { stdio: 'ignore' });
      aclApplied = true;
    } catch {
      return;
    }

    const failure = audit.append(paddedEvent('unlink-three'));
    assert.equal(failure.ok, false);
    assert.match(failure.error, /retention failed to remove|retention/i);
    assert.match(audit.lastError() ?? '', /retention failed to remove|retention/i);
    assert.equal(existsSync(file), false);
    const rotated = path.join(root, 'audit-000002.jsonl');
    assert.deepEqual(readFileSync(rotated), activeBefore);
    assert.equal(existsSync(segment), true);
    const retry = audit.append(paddedEvent('unlink-four'));
    assert.equal(retry.ok, false);
    assert.match(retry.error, /retention|audit/i);
    assert.deepEqual(readFileSync(rotated), activeBefore);
  } finally {
    if (aclApplied) {
      try {
        execFileSync('icacls', [segment, '/remove:d', '*S-1-1-0'], { stdio: 'ignore' });
      } catch {
        // Best effort cleanup; rmSync force below removes the temporary directory.
      }
    }
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog rotates a legacy active log and starts the chained history in the new active segment', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const legacy1 = JSON.stringify({ type: 'decision', at: 1, padding: 'l'.repeat(30_000) });
    const legacy2 = JSON.stringify({ type: 'policy_loaded', at: 2, padding: 'l'.repeat(30_000) });
    writeFileSync(file, `${legacy1}\n${legacy2}\n`, 'utf8');
    const audit = new AuditLog({ filePath: file, maxFileBytes: MAX_AUDIT_FILE_BYTES, retentionSegments: 5, now: () => 100 });

    assert.deepEqual(audit.append(paddedEvent('legacy-first')), { ok: true });
    assert.deepEqual(sealedSegmentNames(root), ['audit-000001.jsonl']);
    const sealed = jsonlLines(path.join(root, 'audit-000001.jsonl'));
    assert.equal(sealed.length, 2);
    const active = jsonlLines(file);
    assert.equal(active.length, 1);
    const firstChained = JSON.parse(active[0]);
    assert.equal(firstChained.chain.seq, 1);
    assert.equal(firstChained.chain.prevHash, AUDIT_CHAIN_GENESIS);

    const verified = verifyAuditLines([...sealed, ...active]);
    assert.equal(verified.status, 'valid');
    assert.equal(verified.legacyRecords, 2);
    assert.equal(verified.chainedRecords, 1);
    assert.equal(verified.lastSeq, 1);

    const recent = audit.readRecent(10);
    assert.equal(recent.ok, true);
    assert.equal(recent.entries.length, 3);
    assert.equal(Object.hasOwn(recent.entries[0], 'chain'), false);
    assert.equal(recent.entries[2].chain.seq, 1);

    assert.deepEqual(audit.append(paddedEvent('legacy-second')), { ok: true });
    assert.deepEqual(sealedSegmentNames(root), ['audit-000001.jsonl', 'audit-000002.jsonl']);
    const allLines = allAuditLines(root);
    const verifiedAll = verifyAuditLines(allLines);
    assert.equal(verifiedAll.status, 'valid');
    assert.equal(verifiedAll.legacyRecords, 2);
    assert.equal(verifiedAll.chainedRecords, 2);
    assert.equal(verifiedAll.firstSeq, 1);
    assert.equal(verifiedAll.lastSeq, 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog enforces per-segment and total read limits', () => {
  const root = tempRoot();
  try {
    const oversizedDir = path.join(root, 'oversized');
    mkdirSync(oversizedDir);
    const oversizedSegment = path.join(oversizedDir, 'audit-000001.jsonl');
    writeFileSync(oversizedSegment, '', 'utf8');
    truncateSync(oversizedSegment, 16 * 1024 * 1024 + 1);
    const oversizedAudit = new AuditLog({ filePath: path.join(oversizedDir, 'audit.jsonl') });
    const oversizedRead = oversizedAudit.readRecent(10);
    assert.equal(oversizedRead.ok, false);
    assert.match(oversizedRead.error, /too large|segment/i);
    assert.match(oversizedAudit.lastError() ?? '', /too large|segment/i);
    assert.equal(oversizedAudit.append({ type: 'decision', code: 'rule_allow' }).ok, false);
    assert.equal(existsSync(path.join(oversizedDir, 'audit.jsonl')), false);

    const totalDir = path.join(root, 'total');
    mkdirSync(totalDir);
    for (let index = 1; index <= 5; index += 1) {
      const segment = path.join(totalDir, `audit-${String(index).padStart(6, '0')}.jsonl`);
      writeFileSync(segment, '', 'utf8');
      truncateSync(segment, 13 * 1024 * 1024);
    }
    const totalAudit = new AuditLog({ filePath: path.join(totalDir, 'audit.jsonl') });
    const totalRead = totalAudit.readRecent(10);
    assert.equal(totalRead.ok, false);
    assert.match(totalRead.error, /total|limit|too large/i);
    assert.match(totalAudit.lastError() ?? '', /total|limit|too large/i);
    const totalAppend = totalAudit.append({ type: 'decision', code: 'rule_allow' });
    assert.equal(totalAppend.ok, false);
    assert.equal(existsSync(path.join(totalDir, 'audit.jsonl')), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('AuditLog readRecent handles many short log lines without argument overflow', () => {
  const root = tempRoot();
  try {
    const file = path.join(root, 'audit.jsonl');
    const lineCount = 150_000;
    writeFileSync(file, `${Array.from({ length: lineCount }, () => '{"type":"decision","at":1}').join('\n')}\n`, 'utf8');
    const audit = new AuditLog({ filePath: file, now: () => 10 });
    const recent = audit.readRecent(3);
    assert.equal(recent.ok, true);
    assert.equal(recent.entries.length, 3);
    assert.equal(recent.entries[0].type, 'decision');
    assert.equal(audit.lastError(), null);
    assert.equal(audit.append({ type: 'decision', code: 'rule_allow', action: 'allow' }).ok, true);
    assert.equal(jsonlLines(file).length, lineCount + 1);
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
