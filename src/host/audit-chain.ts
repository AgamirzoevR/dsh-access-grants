/**
 * Pure hash-chain primitives for the owner audit log.
 *
 * No I/O and no clocks live here: `AuditLog` redacts and serializes events,
 * then uses these functions to build `{ seq, prevHash, hash }` envelopes and
 * to verify existing JSONL lines on load/read/verify.
 *
 * Canonical event serialization:
 * - top-level `chain` is omitted;
 * - object keys are sorted recursively by UTF-16 code unit (JSON `sort()`),
 *   arrays keep their order;
 * - output matches `JSON.stringify` primitives with no whitespace; `undefined`
 *   object properties are omitted and non-finite numbers / unsupported array
 *   items become `null`.
 *
 * Chain hash formula (UTF-8, lowercase hex SHA-256):
 *
 *   hash = sha256(`${seq}\n${prevHash}\n${canonicalEvent}`)
 *
 * The first chained record has `seq = 1` and `prevHash = AUDIT_CHAIN_GENESIS`
 * (`"GENESIS"`). Every following record has `seq = previous.seq + 1` and
 * `prevHash = previous.hash`. The hash is computed over the already-redacted
 * event (secrets are replaced before canonicalization), never over raw secrets.
 */

import { createHash } from 'node:crypto'
import { isPlainRecord } from './validation.ts'

/** Fixed sentinel used as `prevHash` for the first chained record (`seq: 1`). */
export const AUDIT_CHAIN_GENESIS = 'GENESIS'

const HASH_PATTERN = /^[0-9a-f]{64}$/
const SEGMENT_FILE_NAME_PATTERN = /^audit-(\d{6,})\.jsonl$/

function canonicalAuditSegmentName(segmentNumber: number): string | null {
  if (!Number.isSafeInteger(segmentNumber) || segmentNumber < 1) return null
  return `audit-${String(segmentNumber).padStart(6, '0')}.jsonl`
}

/**
 * Canonical sealed-segment file name: `audit-000001.jsonl`, `audit-000002.jsonl`, …
 * Segment numbers start at 1 and are zero-padded to at least six digits.
 */
export function formatAuditSegmentName(segmentNumber: number): string {
  const name = canonicalAuditSegmentName(segmentNumber)
  if (name === null) {
    throw new TypeError('access-grants audit: segment number must be a positive safe integer')
  }
  return name
}

/**
 * Parse a canonical sealed-segment file name. Non-canonical padding,
 * zero, non-matching names and unsafe integers return `null` so callers can
 * fail closed on unexpected directory entries.
 */
export function parseAuditSegmentName(fileName: string): number | null {
  if (typeof fileName !== 'string') return null
  const match = SEGMENT_FILE_NAME_PATTERN.exec(fileName)
  if (match === null) return null
  const segmentNumber = Number(match[1])
  if (canonicalAuditSegmentName(segmentNumber) !== fileName) return null
  return segmentNumber
}

export interface AuditChainMeta {
  readonly seq: number
  readonly prevHash: string
  readonly hash: string
}

export type AuditRecordParseReason = 'invalid_json' | 'not_object' | 'invalid_chain'

export type AuditRecordParseResult =
  | {
    readonly ok: true
    readonly event: Record<string, unknown>
    readonly chain: AuditChainMeta | null
  }
  | {
    readonly ok: false
    readonly reason: AuditRecordParseReason
    readonly message: string
  }

export type AuditChainBreakReason =
  | 'invalid_json'
  | 'not_object'
  | 'invalid_chain'
  | 'legacy_after_chain'
  | 'seq_mismatch'
  | 'prev_hash_mismatch'
  | 'hash_mismatch'

export interface AuditChainBreak {
  /** 1-based line among the supplied non-empty JSONL lines. */
  readonly line: number
  /** Claimed record sequence when it could be parsed, otherwise `null`. */
  readonly seq: number | null
  readonly reason: AuditChainBreakReason
}

export type AuditVerificationStatus = 'empty' | 'valid' | 'valid_with_pruned_prefix' | 'broken'

export interface AuditVerificationResult {
  readonly status: AuditVerificationStatus
  readonly recordsChecked: number
  readonly chainedRecords: number
  readonly legacyRecords: number
  readonly firstSeq: number | null
  readonly lastSeq: number | null
  readonly headHash: string | null
  readonly firstBroken?: AuditChainBreak
}

export interface AuditVerifyOptions {
  /** Sequence expected for the first chained record; defaults to `1`. */
  readonly expectedSeq?: number
  /** Hash expected before the first chained record; defaults to genesis. */
  readonly expectedPrevHash?: string
  /**
   * Accept a first chained record with `seq > 1` and a non-genesis `prevHash`
   * as a pruned prefix (`valid_with_pruned_prefix`) instead of broken.
   */
  readonly allowPrunedPrefix?: boolean
}

function encodePrimitive(value: string | number | boolean): string {
  if (typeof value === 'number' && !Number.isFinite(value)) return 'null'
  return JSON.stringify(value) ?? 'null'
}

function serializeCanonicalValue(value: unknown, seen: Set<object>): string | undefined {
  if (value === null) return 'null'
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return encodePrimitive(value)
  }
  if (typeof value === 'bigint') {
    throw new TypeError('access-grants audit: cannot canonicalize BigInt values')
  }
  if (typeof value === 'undefined' || typeof value === 'function' || typeof value === 'symbol') {
    return undefined
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError('access-grants audit: cannot canonicalize cyclic arrays')
    }
    seen.add(value)
    const parts: string[] = []
    for (const item of value) {
      const serialized = serializeCanonicalValue(item, seen)
      parts.push(serialized === undefined ? 'null' : serialized)
    }
    seen.delete(value)
    return `[${parts.join(',')}]`
  }
  if (!isPlainRecord(value)) {
    throw new TypeError('access-grants audit: canonical events must contain only plain JSON values')
  }
  return serializeCanonicalObject(value, seen, false)
}

function serializeCanonicalObject(
  value: Record<string, unknown>,
  seen: Set<object>,
  omitTopLevelChain: boolean,
): string {
  if (seen.has(value)) {
    throw new TypeError('access-grants audit: cannot canonicalize cyclic objects')
  }
  seen.add(value)
  const keys = Object.keys(value).sort()
  const parts: string[] = []
  for (const key of keys) {
    if (omitTopLevelChain && key === 'chain') continue
    const item = value[key]
    if (item === undefined) continue
    const serialized = serializeCanonicalValue(item, seen)
    if (serialized === undefined) continue
    parts.push(`${encodePrimitive(key)}:${serialized}`)
  }
  seen.delete(value)
  return `{${parts.join(',')}}`
}

/**
 * Deterministically serialize an audit event without its top-level `chain`
 * envelope. Throws on non-plain containers/cycles so callers can fail closed.
 */
export function canonicalAuditEvent(event: Readonly<Record<string, unknown>>): string {
  if (!isPlainRecord(event)) {
    throw new TypeError('access-grants audit: canonical event must be a plain object')
  }
  return serializeCanonicalObject(event, new Set<object>(), true)
}

/**
 * Compute the audit chain hash: lowercase hex SHA-256 of the UTF-8 bytes of
 * `${seq}\n${prevHash}\n${canonicalEvent}`. See the module JSDoc for the full
 * canonicalization contract.
 */
export function computeAuditChainHash(seq: number, prevHash: string, canonicalEvent: string): string {
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) {
    throw new TypeError('access-grants audit: chain seq must be a positive safe integer')
  }
  if (typeof prevHash !== 'string' || prevHash.length === 0) {
    throw new TypeError('access-grants audit: chain prevHash must be a non-empty string')
  }
  if (typeof canonicalEvent !== 'string') {
    throw new TypeError('access-grants audit: canonical event must be a string')
  }
  return createHash('sha256')
    .update(`${String(seq)}\n${prevHash}\n${canonicalEvent}`, 'utf8')
    .digest('hex')
}

function isHexHash(value: unknown): value is string {
  return typeof value === 'string' && HASH_PATTERN.test(value)
}

function isGenesisOrHash(value: unknown): value is string {
  return value === AUDIT_CHAIN_GENESIS || isHexHash(value)
}

/**
 * Parse one JSONL audit line and validate the `chain` envelope shape when
 * present. Hash accuracy and sequence continuity are checked by
 * `verifyAuditLines`; this function only separates legacy records (no `chain`
 * property), valid chained records and malformed records.
 */
export function parseAuditRecord(line: string): AuditRecordParseResult {
  if (typeof line !== 'string') {
    return { ok: false, reason: 'invalid_json', message: 'audit record must be a JSON string' }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(line)
  } catch {
    return { ok: false, reason: 'invalid_json', message: 'audit record is not valid JSON' }
  }
  if (!isPlainRecord(parsed)) {
    return { ok: false, reason: 'not_object', message: 'audit record must be a JSON object' }
  }
  if (!Object.hasOwn(parsed, 'chain')) {
    return { ok: true, event: parsed, chain: null }
  }
  const rawChain = parsed.chain
  if (!isPlainRecord(rawChain)) {
    return { ok: false, reason: 'invalid_chain', message: 'audit chain must be an object' }
  }
  const keys = Object.keys(rawChain)
  if (
    keys.length !== 3
    || !Object.hasOwn(rawChain, 'seq')
    || !Object.hasOwn(rawChain, 'prevHash')
    || !Object.hasOwn(rawChain, 'hash')
  ) {
    return {
      ok: false,
      reason: 'invalid_chain',
      message: 'audit chain must contain exactly seq, prevHash and hash',
    }
  }
  const seq = rawChain.seq
  if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 1) {
    return { ok: false, reason: 'invalid_chain', message: 'audit chain seq must be a positive safe integer' }
  }
  const prevHash = rawChain.prevHash
  if (!isGenesisOrHash(prevHash)) {
    return { ok: false, reason: 'invalid_chain', message: 'audit chain prevHash must be GENESIS or 64 lowercase hex characters' }
  }
  const hash = rawChain.hash
  if (!isHexHash(hash)) {
    return { ok: false, reason: 'invalid_chain', message: 'audit chain hash must be 64 lowercase hex characters' }
  }
  return { ok: true, event: parsed, chain: { seq, prevHash, hash } }
}

/**
 * Verify a sequence of JSONL lines. Empty strings are ignored (matching the
 * JSONL reader), legacy records are allowed only before the first chained
 * record, seq must increase by exactly one and each hash must match the
 * canonical redacted event. Returns counts and head metadata for the valid
 * prefix; on failure `firstBroken` identifies the first bad line.
 */
export function verifyAuditLines(
  lines: readonly string[],
  options: AuditVerifyOptions = {},
): AuditVerificationResult {
  const initialSeq = options.expectedSeq ?? 1
  const initialPrevHash = options.expectedPrevHash ?? AUDIT_CHAIN_GENESIS
  if (typeof initialSeq !== 'number' || !Number.isSafeInteger(initialSeq) || initialSeq < 1) {
    throw new TypeError('access-grants audit: option expectedSeq must be a positive safe integer')
  }
  if (typeof initialPrevHash !== 'string' || !isGenesisOrHash(initialPrevHash)) {
    throw new TypeError('access-grants audit: option expectedPrevHash must be GENESIS or 64 lowercase hex characters')
  }
  const allowPrunedPrefix = options.allowPrunedPrefix === true

  let lineNumber = 0
  let recordsChecked = 0
  let chainedRecords = 0
  let legacyRecords = 0
  let firstSeq: number | null = null
  let lastSeq: number | null = null
  let headHash: string | null = null
  let chainStarted = false
  let prefixPruned = false
  let expectedSeq = initialSeq
  let expectedPrevHash = initialPrevHash

  const broken = (line: number, seq: number | null, reason: AuditChainBreakReason): AuditVerificationResult => ({
    status: 'broken',
    recordsChecked,
    chainedRecords,
    legacyRecords,
    firstSeq,
    lastSeq,
    headHash,
    firstBroken: { line, seq, reason },
  })

  for (const rawLine of lines) {
    if (typeof rawLine !== 'string') {
      lineNumber += 1
      return broken(lineNumber, null, 'invalid_json')
    }
    if (rawLine.length === 0) continue
    lineNumber += 1

    const parsed = parseAuditRecord(rawLine)
    if (!parsed.ok) {
      return broken(lineNumber, null, parsed.reason)
    }
    const chain = parsed.chain
    if (chain === null) {
      if (chainStarted || initialSeq !== 1 || initialPrevHash !== AUDIT_CHAIN_GENESIS) {
        return broken(lineNumber, null, 'legacy_after_chain')
      }
      legacyRecords += 1
      recordsChecked += 1
      continue
    }

    if (!chainStarted) {
      const matchesStart = chain.seq === expectedSeq && chain.prevHash === expectedPrevHash
      if (!matchesStart) {
        const prunable = allowPrunedPrefix
          && initialSeq === 1
          && initialPrevHash === AUDIT_CHAIN_GENESIS
          && chain.seq > 1
          && chain.prevHash !== AUDIT_CHAIN_GENESIS
        if (!prunable) {
          if (chain.seq !== expectedSeq) return broken(lineNumber, chain.seq, 'seq_mismatch')
          return broken(lineNumber, chain.seq, 'prev_hash_mismatch')
        }
        prefixPruned = true
        expectedSeq = chain.seq
        expectedPrevHash = chain.prevHash
      }
    } else {
      if (chain.seq !== expectedSeq) return broken(lineNumber, chain.seq, 'seq_mismatch')
      if (chain.prevHash !== expectedPrevHash) return broken(lineNumber, chain.seq, 'prev_hash_mismatch')
    }

    let computed: string
    try {
      computed = computeAuditChainHash(chain.seq, chain.prevHash, canonicalAuditEvent(parsed.event))
    } catch {
      return broken(lineNumber, chain.seq, 'hash_mismatch')
    }
    if (computed !== chain.hash) {
      return broken(lineNumber, chain.seq, 'hash_mismatch')
    }

    chainStarted = true
    recordsChecked += 1
    chainedRecords += 1
    if (firstSeq === null) firstSeq = chain.seq
    lastSeq = chain.seq
    headHash = chain.hash
    expectedSeq = chain.seq + 1
    expectedPrevHash = chain.hash
  }

  if (recordsChecked === 0) {
    return {
      status: 'empty',
      recordsChecked: 0,
      chainedRecords: 0,
      legacyRecords: 0,
      firstSeq: null,
      lastSeq: null,
      headHash: null,
    }
  }
  return {
    status: prefixPruned ? 'valid_with_pruned_prefix' : 'valid',
    recordsChecked,
    chainedRecords,
    legacyRecords,
    firstSeq,
    lastSeq,
    headHash,
  }
}
