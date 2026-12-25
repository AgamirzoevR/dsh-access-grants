import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  AUDIT_CHAIN_GENESIS,
  canonicalAuditEvent,
  computeAuditChainHash,
  parseAuditRecord,
  verifyAuditLines,
} from '../src/host/audit-chain.ts';

const HEX64 = /^[0-9a-f]{64}$/;

function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function chainedLine(event, seq, prevHash) {
  const canonical = canonicalAuditEvent(event);
  const hash = computeAuditChainHash(seq, prevHash, canonical);
  return {
    line: JSON.stringify({ ...event, chain: { seq, prevHash, hash } }),
    hash,
  };
}

function chainLines(events, startSeq = 1, startPrevHash = AUDIT_CHAIN_GENESIS) {
  const lines = [];
  let prevHash = startPrevHash;
  let seq = startSeq;
  for (const event of events) {
    const { line, hash } = chainedLine(event, seq, prevHash);
    lines.push(line);
    prevHash = hash;
    seq += 1;
  }
  return { lines, headHash: prevHash === startPrevHash ? null : prevHash };
}

const EVENTS = [
  { type: 'decision', code: 'rule_allow', at: 1700000000000, action: 'allow', tool: 'read' },
  { type: 'decision', code: 'rule_deny', at: 1700000000001, action: 'deny', tool: 'bash' },
  { type: 'policy_loaded', code: 'policy_loaded', at: 1700000000002, source: 'initial' },
];

test('canonicalAuditEvent sorts keys deterministically, omits top-level chain and keeps nested values', () => {
  const base = { type: 'decision', code: 'rule_allow', at: 1700000000000 };
  const reordered = { at: 1700000000000, code: 'rule_allow', type: 'decision', chain: { seq: 9, prevHash: 'x', hash: 'y' } };
  assert.equal(canonicalAuditEvent(base), '{"at":1700000000000,"code":"rule_allow","type":"decision"}');
  assert.equal(canonicalAuditEvent(reordered), '{"at":1700000000000,"code":"rule_allow","type":"decision"}');

  const nestedA = {
    z: 1,
    a: { b: 2, a: [3, { d: 4, c: 5 }] },
    nested: { chain: 1 },
    skip: undefined,
    chain: { seq: 1, prevHash: 'x', hash: 'y' },
  };
  const nestedB = {
    nested: { chain: 1 },
    a: { a: [3, { c: 5, d: 4 }], b: 2 },
    z: 1,
    chain: null,
  };
  assert.equal(
    canonicalAuditEvent(nestedA),
    '{"a":{"a":[3,{"c":5,"d":4}],"b":2},"nested":{"chain":1},"z":1}',
  );
  assert.equal(canonicalAuditEvent(nestedA), canonicalAuditEvent(nestedB));
  assert.deepEqual(nestedB.chain, null);
  assert.equal(nestedB.a.b, 2);
});

test('computeAuditChainHash matches the documented SHA-256 formula literal', () => {
  assert.equal(AUDIT_CHAIN_GENESIS, 'GENESIS');
  const canonical = '{"at":1700000000000,"code":"rule_allow","type":"decision"}';
  const hash1 = computeAuditChainHash(1, AUDIT_CHAIN_GENESIS, canonical);
  assert.equal(hash1, '243a529af4683236311c76f92f85f350c63d7afe0f00f779b14df456bcb26b86');
  assert.equal(
    hash1,
    sha256('1\nGENESIS\n{"at":1700000000000,"code":"rule_allow","type":"decision"}'),
  );
  const hash2 = computeAuditChainHash(2, hash1, canonical);
  assert.equal(hash2, 'fe92a107d862059f96eafcca1fe35d5df4c6691cc26162e7f54907ff3ee5568d');
  assert.equal(hash2, sha256(`2\n${hash1}\n${canonical}`));
  assert.match(hash1, HEX64);
  assert.match(hash2, HEX64);
});

test('parseAuditRecord separates legacy records from chained records and rejects malformed input', () => {
  const legacy = parseAuditRecord('{"type":"decision","at":1}');
  assert.equal(legacy.ok, true);
  assert.equal(legacy.chain, null);
  assert.equal(legacy.event.type, 'decision');

  const { line, hash } = chainedLine({ type: 'decision', code: 'rule_allow', at: 10 }, 1, AUDIT_CHAIN_GENESIS);
  const chained = parseAuditRecord(line);
  assert.equal(chained.ok, true);
  assert.deepEqual(chained.chain, { seq: 1, prevHash: 'GENESIS', hash });
  assert.equal(chained.event.chain.seq, 1);

  for (const bad of ['not-json', '', '{']) {
    const parsed = parseAuditRecord(bad);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.reason, 'invalid_json');
  }

  for (const nonObject of ['[]', 'null', '"text"', '42', 'true']) {
    const parsed = parseAuditRecord(nonObject);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.reason, 'not_object');
  }

  const validHash = 'a'.repeat(64);
  const validPrev = 'b'.repeat(64);
  const badChains = [
    'null',
    '"GENESIS"',
    '[]',
    '{}',
    `{"seq":1,"prevHash":"GENESIS"}`,
    `{"seq":1,"prevHash":"GENESIS","hash":"${validHash}","extra":true}`,
    `{"seq":0,"prevHash":"GENESIS","hash":"${validHash}"}`,
    `{"seq":-1,"prevHash":"GENESIS","hash":"${validHash}"}`,
    `{"seq":1.5,"prevHash":"GENESIS","hash":"${validHash}"}`,
    `{"seq":9007199254740992,"prevHash":"GENESIS","hash":"${validHash}"}`,
    `{"seq":"1","prevHash":"GENESIS","hash":"${validHash}"}`,
    `{"seq":1,"prevHash":"abc","hash":"${validHash}"}`,
    `{"seq":1,"prevHash":"${validPrev.toUpperCase()}","hash":"${validHash}"}`,
    `{"seq":1,"prevHash":"GENESIS","hash":"${validHash.toUpperCase()}"}`,
    `{"seq":1,"prevHash":"GENESIS","hash":"short"}`,
  ];
  for (const chain of badChains) {
    const parsed = parseAuditRecord(`{"type":"decision","at":1,"chain":${chain}}`);
    assert.equal(parsed.ok, false, `expected invalid chain: ${chain}`);
    assert.equal(parsed.reason, 'invalid_chain');
  }
});

test('verifyAuditLines returns empty for empty input and validates a complete chain', () => {
  assert.deepEqual(verifyAuditLines([]), {
    status: 'empty',
    recordsChecked: 0,
    chainedRecords: 0,
    legacyRecords: 0,
    firstSeq: null,
    lastSeq: null,
    headHash: null,
  });

  const { lines, headHash } = chainLines(EVENTS);
  const result = verifyAuditLines(lines);
  assert.equal(result.status, 'valid');
  assert.equal(result.recordsChecked, 3);
  assert.equal(result.chainedRecords, 3);
  assert.equal(result.legacyRecords, 0);
  assert.equal(result.firstSeq, 1);
  assert.equal(result.lastSeq, 3);
  assert.equal(result.headHash, headHash);
  assert.equal(result.firstBroken, undefined);
});

test('verifyAuditLines detects tampering of any event field through hash mismatch', () => {
  const event = {
    type: 'decision',
    code: 'rule_allow',
    at: 1700000000000,
    action: 'allow',
    nested: { value: 1 },
  };
  const { line } = chainedLine(event, 1, AUDIT_CHAIN_GENESIS);
  const record = JSON.parse(line);
  const mutations = [
    ['type', 'policy_loaded'],
    ['code', 'rule_deny'],
    ['at', 1700000000001],
    ['action', 'deny'],
    ['nested', { value: 2 }],
  ];
  for (const [key, value] of mutations) {
    const tampered = { ...record, [key]: value };
    const result = verifyAuditLines([JSON.stringify(tampered)]);
    assert.equal(result.status, 'broken', `expected broken after changing ${key}`);
    assert.equal(result.firstBroken?.line, 1);
    assert.equal(result.firstBroken?.seq, 1);
    assert.equal(result.firstBroken?.reason, 'hash_mismatch');
    assert.equal(result.recordsChecked, 0);
    assert.equal(result.chainedRecords, 0);
  }
});

test('verifyAuditLines detects reordering, deleting the middle and duplicate seq', () => {
  const { lines } = chainLines(EVENTS);

  const swapped = verifyAuditLines([lines[1], lines[0], lines[2]]);
  assert.equal(swapped.status, 'broken');
  assert.equal(swapped.firstBroken?.line, 1);
  assert.equal(swapped.firstBroken?.seq, 2);
  assert.equal(swapped.firstBroken?.reason, 'seq_mismatch');

  const deletedMiddle = verifyAuditLines([lines[0], lines[2]]);
  assert.equal(deletedMiddle.status, 'broken');
  assert.equal(deletedMiddle.firstBroken?.line, 2);
  assert.equal(deletedMiddle.firstBroken?.seq, 3);
  assert.equal(deletedMiddle.firstBroken?.reason, 'seq_mismatch');
  assert.equal(deletedMiddle.recordsChecked, 1);
  assert.equal(deletedMiddle.lastSeq, 1);

  const firstHash = JSON.parse(lines[0]).chain.hash;
  const duplicate = chainedLine(EVENTS[1], 1, firstHash).line;
  const duplicates = verifyAuditLines([lines[0], duplicate]);
  assert.equal(duplicates.status, 'broken');
  assert.equal(duplicates.firstBroken?.line, 2);
  assert.equal(duplicates.firstBroken?.seq, 1);
  assert.equal(duplicates.firstBroken?.reason, 'seq_mismatch');
});

test('verifyAuditLines detects wrong prevHash and wrong hash values', () => {
  const event = EVENTS[0];
  const wrongPrev = 'a'.repeat(64);
  const wrongPrevLine = chainedLine(event, 1, wrongPrev).line;
  const wrongPrevResult = verifyAuditLines([wrongPrevLine]);
  assert.equal(wrongPrevResult.status, 'broken');
  assert.equal(wrongPrevResult.firstBroken?.line, 1);
  assert.equal(wrongPrevResult.firstBroken?.seq, 1);
  assert.equal(wrongPrevResult.firstBroken?.reason, 'prev_hash_mismatch');

  const { line } = chainedLine(event, 1, AUDIT_CHAIN_GENESIS);
  const record = JSON.parse(line);
  record.chain.hash = 'b'.repeat(64);
  const wrongHash = verifyAuditLines([JSON.stringify(record)]);
  assert.equal(wrongHash.status, 'broken');
  assert.equal(wrongHash.firstBroken?.line, 1);
  assert.equal(wrongHash.firstBroken?.reason, 'hash_mismatch');

  const { lines } = chainLines(EVENTS.slice(0, 2));
  const second = JSON.parse(lines[1]);
  second.chain.prevHash = AUDIT_CHAIN_GENESIS;
  second.chain.hash = computeAuditChainHash(2, AUDIT_CHAIN_GENESIS, canonicalAuditEvent(EVENTS[1]));
  const wrongSecondPrev = verifyAuditLines([lines[0], JSON.stringify(second)]);
  assert.equal(wrongSecondPrev.status, 'broken');
  assert.equal(wrongSecondPrev.firstBroken?.line, 2);
  assert.equal(wrongSecondPrev.firstBroken?.seq, 2);
  assert.equal(wrongSecondPrev.firstBroken?.reason, 'prev_hash_mismatch');
});

test('verifyAuditLines accepts legacy prefix, rejects legacy after chain and reports legacy-only logs', () => {
  const legacy1 = '{"type":"decision","at":1}';
  const legacy2 = '{"type":"policy_loaded","at":2}';
  const { lines, headHash } = chainLines(EVENTS.slice(0, 2));

  const legacyOnly = verifyAuditLines([legacy1, legacy2]);
  assert.equal(legacyOnly.status, 'valid');
  assert.equal(legacyOnly.recordsChecked, 2);
  assert.equal(legacyOnly.legacyRecords, 2);
  assert.equal(legacyOnly.chainedRecords, 0);
  assert.equal(legacyOnly.firstSeq, null);
  assert.equal(legacyOnly.lastSeq, null);
  assert.equal(legacyOnly.headHash, null);

  const prefixed = verifyAuditLines([legacy1, ...lines]);
  assert.equal(prefixed.status, 'valid');
  assert.equal(prefixed.recordsChecked, 3);
  assert.equal(prefixed.legacyRecords, 1);
  assert.equal(prefixed.chainedRecords, 2);
  assert.equal(prefixed.firstSeq, 1);
  assert.equal(prefixed.lastSeq, 2);
  assert.equal(prefixed.headHash, headHash);

  const legacyAfter = verifyAuditLines([lines[0], legacy2]);
  assert.equal(legacyAfter.status, 'broken');
  assert.equal(legacyAfter.firstBroken?.line, 2);
  assert.equal(legacyAfter.firstBroken?.seq, null);
  assert.equal(legacyAfter.firstBroken?.reason, 'legacy_after_chain');
  assert.equal(legacyAfter.recordsChecked, 1);
  assert.equal(legacyAfter.chainedRecords, 1);
});

test('verifyAuditLines rejects broken JSON, non-object records and malformed chain envelopes', () => {
  const brokenJson = verifyAuditLines(['{"type":"decision"}', '{bad']);
  assert.equal(brokenJson.status, 'broken');
  assert.equal(brokenJson.firstBroken?.line, 2);
  assert.equal(brokenJson.firstBroken?.reason, 'invalid_json');
  assert.equal(brokenJson.recordsChecked, 1);

  const nonObject = verifyAuditLines(['[]']);
  assert.equal(nonObject.status, 'broken');
  assert.equal(nonObject.firstBroken?.line, 1);
  assert.equal(nonObject.firstBroken?.reason, 'not_object');

  for (const line of [
    '{"type":"decision","chain":null}',
    '{"type":"decision","chain":"bad"}',
    '{"type":"decision","chain":[]}',
    '{"type":"decision","chain":{"seq":1,"prevHash":"GENESIS"}}',
    '{"type":"decision","chain":{"seq":1,"prevHash":"GENESIS","hash":"' + 'a'.repeat(64) + '","extra":1}}',
  ]) {
    const result = verifyAuditLines([line]);
    assert.equal(result.status, 'broken', line);
    assert.equal(result.firstBroken?.reason, 'invalid_chain');
  }
});

test('verifyAuditLines supports continuation and pruned-prefix verification options', () => {
  const startPrev = 'c'.repeat(64);
  const { lines, headHash } = chainLines(EVENTS.slice(0, 2), 5, startPrev);

  const defaultResult = verifyAuditLines(lines);
  assert.equal(defaultResult.status, 'broken');
  assert.equal(defaultResult.firstBroken?.line, 1);
  assert.equal(defaultResult.firstBroken?.seq, 5);
  assert.equal(defaultResult.firstBroken?.reason, 'seq_mismatch');

  const pruned = verifyAuditLines(lines, { allowPrunedPrefix: true });
  assert.equal(pruned.status, 'valid_with_pruned_prefix');
  assert.equal(pruned.recordsChecked, 2);
  assert.equal(pruned.chainedRecords, 2);
  assert.equal(pruned.firstSeq, 5);
  assert.equal(pruned.lastSeq, 6);
  assert.equal(pruned.headHash, headHash);

  const continuation = verifyAuditLines(lines, { expectedSeq: 5, expectedPrevHash: startPrev });
  assert.equal(continuation.status, 'valid');
  assert.equal(continuation.firstSeq, 5);
  assert.equal(continuation.lastSeq, 6);
  assert.equal(continuation.headHash, headHash);

  const genesisWithHighSeq = chainedLine(EVENTS[0], 2, AUDIT_CHAIN_GENESIS).line;
  const invalidPruned = verifyAuditLines([genesisWithHighSeq], { allowPrunedPrefix: true });
  assert.equal(invalidPruned.status, 'broken');
  assert.equal(invalidPruned.firstBroken?.reason, 'seq_mismatch');
});
