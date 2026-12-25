/**
 * Append-only JSONL audit log owned by the plugin.
 *
 * Writes never use the DSH plugin-record API and never throw to callers: every
 * failure is captured in `lastError()` so the runtime can fail closed while the
 * host process keeps running. Secret-looking keys are redacted recursively
 * before the event is canonicalized, hashed and written with a `chain`
 * envelope (`seq`, `prevHash`, `hash`). Existing legacy lines without `chain`
 * remain readable as an unverified prefix; once corruption or a write failure
 * is detected, further appends are rejected without touching the file.
 *
 * The active file (`audit.jsonl`) is bounded by `maxFileBytes`. Before an
 * append that would exceed the threshold, the non-empty active file is rotated
 * into the next monotonic sealed segment (`audit-000001.jsonl`, …), the oldest
 * sealed segments beyond `retentionSegments` are removed, and the new record
 * starts in a fresh active file while the hash chain continues across the
 * boundary. Loading the head verifies sealed segments in numeric order followed
 * by the active file; a missing/empty active file recovers the head from the
 * newest sealed segment. Unexpected segment names, symlinks, directories,
 * broken chains and oversized histories fail closed.
 */

import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  renameSync,
  unlinkSync,
} from 'node:fs'
import path from 'node:path'
import type { LoggerLike } from '../dsh-types.ts'
import { writeAllSync } from './atomic-file.ts'
import {
  AUDIT_CHAIN_GENESIS,
  canonicalAuditEvent,
  computeAuditChainHash,
  formatAuditSegmentName,
  parseAuditSegmentName,
  verifyAuditLines,
} from './audit-chain.ts'
import type { AuditChainBreak, AuditChainMeta, AuditVerificationResult } from './audit-chain.ts'
import {
  DEFAULT_AUDIT_MAX_FILE_BYTES,
  DEFAULT_AUDIT_RETENTION_SEGMENTS,
  MAX_AUDIT_MAX_FILE_BYTES,
  MAX_AUDIT_RETENTION_SEGMENTS,
  MIN_AUDIT_MAX_FILE_BYTES,
  MIN_AUDIT_RETENTION_SEGMENTS,
} from './config.ts'
import { decodeUtf8Strict, readRegularFileSync } from './file-safety.ts'
import { errorCodeOf, messageOf } from './validation.ts'

const SECRET_KEY_PATTERN = /(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|credential|private[_-]?key)/i
const MAX_STRING_LENGTH = 2000
const MAX_DEPTH = 8
const MAX_AUDIT_FILE_READ_BYTES = MAX_AUDIT_MAX_FILE_BYTES
const MAX_AUDIT_TOTAL_READ_BYTES = 64 * 1024 * 1024
const ACTIVE_LOG_INVALID = 'log path must be a regular file, not a symlink or directory'
const ACTIVE_LOG_TOO_LARGE_ERROR = 'access-grants audit: log file is too large'
const TOTAL_READ_LIMIT_ERROR = 'access-grants audit: log files exceed the total read limit'

interface AuditChainHead {
  readonly seq: number
  readonly hash: string
}

interface AuditSegmentEntry {
  readonly number: number
  readonly name: string
  readonly filePath: string
}

interface AuditSegmentInfo extends AuditSegmentEntry {
  readonly size: number
}

type AuditSegmentListResult =
  | { readonly ok: true; readonly entries: readonly AuditSegmentEntry[] }
  | { readonly ok: false; readonly error: string }

type AuditSegmentScanResult =
  | { readonly ok: true; readonly segments: readonly AuditSegmentInfo[] }
  | { readonly ok: false; readonly error: string }

interface AuditHistoryState {
  recordsChecked: number
  chainedRecords: number
  legacyRecords: number
  firstSeq: number | null
  lastSeq: number | null
  headHash: string | null
  prefixPruned: boolean
  expectedSeq: number
  expectedPrevHash: string
  allowPrunedPrefix: boolean
  totalReadBytes: number
  readonly recentLines: string[]
}

type AuditOperationResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly error: string }

type AuditHeadLoadResult =
  | { readonly ok: true; readonly head: AuditChainHead | null }
  | { readonly ok: false; readonly error: string }

type AuditLinesReadResult =
  | {
    readonly ok: true
    readonly lines: readonly string[]
    readonly verified: AuditVerificationResult
  }
  | { readonly ok: false; readonly error: string }

export interface AuditLogOptions {
  readonly filePath: string
  readonly now?: () => number
  readonly logger?: LoggerLike
  /** Rotate the active file before an append would exceed this size. */
  readonly maxFileBytes?: number
  /** How many most recent sealed segments to keep after rotation. */
  readonly retentionSegments?: number
}

export type AuditAppendResult = { readonly ok: true } | { readonly ok: false; readonly error: string }

export type AuditReadResult =
  | { readonly ok: true; readonly entries: readonly unknown[] }
  | { readonly ok: false; readonly error: string }

function ensureAuditDirectory(directory: string): string | null {
  try {
    const info = lstatSync(directory)
    if (info.isSymbolicLink() || !info.isDirectory()) {
      return 'audit directory must be a regular directory, not a symlink'
    }
  } catch (error: unknown) {
    if (errorCodeOf(error) !== 'ENOENT') {
      return `unable to inspect audit directory: ${messageOf(error)}`
    }
    try {
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      const created = lstatSync(directory)
      if (created.isSymbolicLink() || !created.isDirectory()) {
        return 'audit directory must be a regular directory, not a symlink'
      }
    } catch (createError: unknown) {
      return `unable to create audit directory: ${messageOf(createError)}`
    }
  }
  try {
    chmodSync(directory, 0o700)
  } catch {
    // Best effort on platforms without POSIX mode bits.
  }
  return null
}

function redactValue(value: unknown, depth: number): unknown {
  if (depth > MAX_DEPTH) return '[TRUNCATED]'
  if (typeof value === 'string') {
    return value.length > MAX_STRING_LENGTH ? `${value.slice(0, MAX_STRING_LENGTH)}...` : value
  }
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) return value
  if (Array.isArray(value)) return value.map(item => redactValue(item, depth + 1))
  if (typeof value === 'object') {
    const result: Record<string, unknown> = {}
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (item === undefined) continue
      result[key] = SECRET_KEY_PATTERN.test(key) ? '[REDACTED]' : redactValue(item, depth + 1)
    }
    return result
  }
  return undefined
}

/** Recursively redact secret-looking fields and bound huge strings. */
export function redactAuditValue(value: unknown): unknown {
  return redactValue(value, 0)
}

function auditError(detail: string): string {
  return `access-grants audit: ${detail}`
}

function isRegularNonSymlink(info: { isSymbolicLink(): boolean; isFile(): boolean }): boolean {
  return !info.isSymbolicLink() && info.isFile()
}

function segmentNotRegularReason(name: string): string {
  return `audit segment "${name}" must be a regular file, not a symlink or directory`
}

function integerAuditOption(
  name: string,
  value: unknown,
  fallback: number,
  min: number,
  max: number,
): number {
  if (value === undefined) return fallback
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new Error(auditError(`${name} must be an integer between ${String(min)} and ${String(max)}`))
  }
  return value
}

function appendRecentLines(recentLines: string[], lines: readonly string[], keepLines: number): void {
  if (keepLines <= 0 || lines.length === 0) return
  if (lines.length >= keepLines) {
    recentLines.length = 0
    for (const line of lines.slice(lines.length - keepLines)) recentLines.push(line)
    return
  }
  const overflow = recentLines.length + lines.length - keepLines
  if (overflow > 0) recentLines.splice(0, overflow)
  for (const line of lines) recentLines.push(line)
}

function headFromVerification(result: AuditVerificationResult): AuditChainHead | null {
  if (result.chainedRecords > 0 && result.lastSeq !== null && result.headHash !== null) {
    return { seq: result.lastSeq, hash: result.headHash }
  }
  return null
}

function chainBrokenMessage(firstBroken: AuditChainBreak | undefined, segmentName?: string): string {
  const suffix = segmentName === undefined ? '' : ` in ${segmentName}`
  if (firstBroken === undefined) return `access-grants audit: log chain verification failed${suffix}`
  if (firstBroken.reason === 'invalid_json') {
    return `access-grants audit: log contains a corrupt JSON line at line ${String(firstBroken.line)}${suffix}`
  }
  const seqPart = firstBroken.seq === null ? '' : ` (seq ${String(firstBroken.seq)})`
  return `access-grants audit: log chain verification failed at line ${String(firstBroken.line)}${suffix}${seqPart}: ${firstBroken.reason}`
}

/**
 * List canonical sealed segments in ascending numeric order. Names starting
 * with `audit-` are reserved for segments and must match the canonical pattern.
 */
function listAuditSegments(directory: string, activeFileName: string): AuditSegmentListResult {
  let names: string[]
  try {
    names = readdirSync(directory)
  } catch (error: unknown) {
    if (errorCodeOf(error) === 'ENOENT') return { ok: true, entries: [] }
    return { ok: false, error: `unable to list audit directory: ${messageOf(error)}` }
  }
  const entries: AuditSegmentEntry[] = []
  for (const name of names) {
    if (name === activeFileName) continue
    if (!name.startsWith('audit-')) continue
    const segmentNumber = parseAuditSegmentName(name)
    if (segmentNumber === null) {
      return { ok: false, error: `unexpected audit segment name "${name}"` }
    }
    entries.push({ number: segmentNumber, name, filePath: path.join(directory, name) })
  }
  entries.sort((left, right) => left.number - right.number)
  return { ok: true, entries }
}

/**
 * Inspect listed sealed segments and require regular non-symlink files within
 * the per-file read cap.
 */
function inspectAuditSegments(directory: string, activeFileName: string): AuditSegmentScanResult {
  const listed = listAuditSegments(directory, activeFileName)
  if (!listed.ok) return listed
  const segments: AuditSegmentInfo[] = []
  for (const entry of listed.entries) {
    let info
    try {
      info = lstatSync(entry.filePath)
    } catch (error: unknown) {
      return { ok: false, error: `unable to inspect audit segment "${entry.name}": ${messageOf(error)}` }
    }
    if (!isRegularNonSymlink(info)) {
      return { ok: false, error: segmentNotRegularReason(entry.name) }
    }
    if (info.size > MAX_AUDIT_FILE_READ_BYTES) {
      return { ok: false, error: `audit segment "${entry.name}" is too large` }
    }
    segments.push({ ...entry, size: info.size })
  }
  return { ok: true, segments }
}

function enforceAuditRetention(
  directory: string,
  activeFileName: string,
  keepSegments: number,
): AuditOperationResult {
  const scan = inspectAuditSegments(directory, activeFileName)
  if (!scan.ok) return { ok: false, error: `retention failed: ${scan.error}` }
  const excess = scan.segments.length - keepSegments
  if (excess <= 0) return { ok: true }
  for (let index = 0; index < excess; index += 1) {
    const segment = scan.segments[index]
    if (segment === undefined) break
    try {
      const info = lstatSync(segment.filePath)
      if (!isRegularNonSymlink(info)) {
        return { ok: false, error: `retention failed: ${segmentNotRegularReason(segment.name)}` }
      }
    } catch (error: unknown) {
      return {
        ok: false,
        error: `retention failed to inspect audit segment "${segment.name}": ${messageOf(error)}`,
      }
    }
    try {
      unlinkSync(segment.filePath)
    } catch (error: unknown) {
      return {
        ok: false,
        error: `retention failed to remove audit segment "${segment.name}": ${messageOf(error)}`,
      }
    }
  }
  return { ok: true }
}

function readAuditSource(
  filePath: string,
  sourceName: string | null,
  missingIsEmpty: boolean,
  state: AuditHistoryState,
  keepLines: number,
): AuditOperationResult {
  const label = sourceName === null ? 'log file' : `audit segment "${sourceName}"`
  const loaded = readRegularFileSync(filePath, MAX_AUDIT_FILE_READ_BYTES)
  if (!loaded.ok) {
    if (loaded.code === 'not_found') {
      if (missingIsEmpty) return { ok: true }
      return { ok: false, error: auditError(`read failed: ${label} is missing`) }
    }
    if (loaded.code === 'symlink' || loaded.code === 'not_file') {
      return {
        ok: false,
        error: auditError(sourceName === null ? ACTIVE_LOG_INVALID : segmentNotRegularReason(sourceName)),
      }
    }
    if (loaded.code === 'too_large') {
      if (sourceName === null) return { ok: false, error: ACTIVE_LOG_TOO_LARGE_ERROR }
      return { ok: false, error: auditError(`${label} is too large`) }
    }
    return { ok: false, error: auditError(`read failed for ${label}: ${loaded.message}`) }
  }
  state.totalReadBytes += loaded.buffer.length
  if (state.totalReadBytes > MAX_AUDIT_TOTAL_READ_BYTES) {
    return { ok: false, error: TOTAL_READ_LIMIT_ERROR }
  }
  const text = decodeUtf8Strict(loaded.buffer)
  if (text === null) {
    return { ok: false, error: auditError(`${label} is not valid UTF-8`) }
  }
  const lines = text.split('\n').filter(line => line.length > 0)
  const verified = verifyAuditLines(lines, {
    expectedSeq: state.expectedSeq,
    expectedPrevHash: state.expectedPrevHash,
    allowPrunedPrefix: state.allowPrunedPrefix,
  })
  if (verified.status === 'broken') {
    return { ok: false, error: chainBrokenMessage(verified.firstBroken, sourceName ?? undefined) }
  }
  if (verified.status === 'valid_with_pruned_prefix') state.prefixPruned = true
  state.recordsChecked += verified.recordsChecked
  state.legacyRecords += verified.legacyRecords
  state.chainedRecords += verified.chainedRecords
  if (verified.chainedRecords > 0 && verified.lastSeq !== null && verified.headHash !== null) {
    if (state.firstSeq === null) state.firstSeq = verified.firstSeq
    state.lastSeq = verified.lastSeq
    state.headHash = verified.headHash
    state.expectedSeq = verified.lastSeq + 1
    state.expectedPrevHash = verified.headHash
    state.allowPrunedPrefix = false
  }
  appendRecentLines(state.recentLines, lines, keepLines)
  return { ok: true }
}

export class AuditLog {
  private readonly filePath: string
  private readonly directory: string
  private readonly activeFileName: string
  private readonly maxFileBytes: number
  private readonly retentionSegments: number
  private readonly now: () => number
  private readonly logger: LoggerLike | undefined
  private lastErrorMessage: string | null = null
  private headLoaded = false
  private head: AuditChainHead | null = null
  private blockedError: string | null = null

  constructor(options: AuditLogOptions) {
    this.filePath = path.resolve(options.filePath)
    this.directory = path.dirname(this.filePath)
    this.activeFileName = path.basename(this.filePath)
    this.now = options.now ?? (() => Date.now())
    this.logger = options.logger
    this.maxFileBytes = integerAuditOption(
      'maxFileBytes',
      options.maxFileBytes,
      DEFAULT_AUDIT_MAX_FILE_BYTES,
      MIN_AUDIT_MAX_FILE_BYTES,
      MAX_AUDIT_MAX_FILE_BYTES,
    )
    this.retentionSegments = integerAuditOption(
      'retentionSegments',
      options.retentionSegments,
      DEFAULT_AUDIT_RETENTION_SEGMENTS,
      MIN_AUDIT_RETENTION_SEGMENTS,
      MAX_AUDIT_RETENTION_SEGMENTS,
    )
  }

  getFilePath(): string {
    return this.filePath
  }

  lastError(): string | null {
    return this.lastErrorMessage
  }

  /** Append one event as a single JSONL record; failures are reported, never thrown. */
  append(event: Readonly<Record<string, unknown>>): AuditAppendResult {
    try {
      if (this.blockedError !== null) return this.fail(this.blockedError)
      if (typeof event !== 'object' || event === null || Array.isArray(event)) {
        return this.fail('access-grants audit: event must be an object')
      }
      const rawAt = event.at
      const candidateAt = typeof rawAt === 'number' && Number.isFinite(rawAt) && rawAt >= 0 ? rawAt : this.now()
      const at = typeof candidateAt === 'number' && Number.isFinite(candidateAt) && candidateAt >= 0 ? candidateAt : 0
      const redacted = redactValue({ ...event, at }, 0)
      if (typeof redacted !== 'object' || redacted === null || Array.isArray(redacted)) {
        return this.fail('access-grants audit: event is not serializable as one JSON line')
      }
      const redactedRecord = redacted as Record<string, unknown>
      // The plugin owns the chain envelope; ignore any caller-supplied chain.
      if (Object.hasOwn(redactedRecord, 'chain')) delete redactedRecord.chain
      let canonical: string
      try {
        canonical = canonicalAuditEvent(redactedRecord)
      } catch {
        return this.fail('access-grants audit: event is not serializable as one JSON line')
      }
      const directoryError = ensureAuditDirectory(this.directory)
      if (directoryError !== null) {
        return this.blockedFail(`access-grants audit: ${directoryError}`)
      }
      const loaded = this.loadHead()
      if (!loaded.ok) return this.blockedFail(loaded.error)

      const seq = loaded.head === null ? 1 : loaded.head.seq + 1
      const prevHash = loaded.head === null ? AUDIT_CHAIN_GENESIS : loaded.head.hash
      const hash = computeAuditChainHash(seq, prevHash, canonical)
      const chain: AuditChainMeta = { seq, prevHash, hash }
      const line = JSON.stringify({ ...redactedRecord, chain })
      if (typeof line !== 'string' || line.includes('\n')) {
        return this.fail('access-grants audit: event is not serializable as one JSON line')
      }
      const serialized = `${line}\n`
      const lineBytes = Buffer.byteLength(serialized, 'utf8')
      if (lineBytes > this.maxFileBytes) {
        return this.fail(
          `access-grants audit: event line is too large (${String(lineBytes)} bytes exceeds maxFileBytes ${String(this.maxFileBytes)})`,
        )
      }

      let activeExists = false
      let activeSize = 0
      try {
        const existing = lstatSync(this.filePath)
        if (!isRegularNonSymlink(existing)) {
          return this.blockedFail(auditError(ACTIVE_LOG_INVALID))
        }
        activeExists = true
        activeSize = existing.size
      } catch (error: unknown) {
        if (errorCodeOf(error) !== 'ENOENT') throw error
      }
      if (activeExists && activeSize > 0 && activeSize + lineBytes > this.maxFileBytes) {
        const rotation = this.rotateActiveFile()
        if (!rotation.ok) return this.blockedFail(rotation.error)
      }

      try {
        const existing = lstatSync(this.filePath)
        if (!isRegularNonSymlink(existing)) {
          return this.blockedFail(auditError(ACTIVE_LOG_INVALID))
        }
      } catch (error: unknown) {
        if (errorCodeOf(error) !== 'ENOENT') throw error
      }
      const noFollow = typeof constants.O_NOFOLLOW === 'number' ? constants.O_NOFOLLOW : 0
      const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | noFollow
      let fd: number
      try {
        fd = openSync(this.filePath, flags, 0o600)
      } catch (error: unknown) {
        if (errorCodeOf(error) === 'ELOOP') {
          return this.blockedFail(auditError(ACTIVE_LOG_INVALID))
        }
        throw error
      }
      try {
        const info = fstatSync(fd)
        if (!info.isFile()) {
          return this.blockedFail(auditError(ACTIVE_LOG_INVALID))
        }
        writeAllSync(fd, serialized)
      } finally {
        closeSync(fd)
      }
      try {
        chmodSync(this.filePath, 0o600)
      } catch {
        // Best effort on platforms without POSIX mode bits.
      }
      this.head = { seq, hash }
      this.headLoaded = true
      this.lastErrorMessage = null
      return { ok: true }
    } catch (error: unknown) {
      return this.blockedFail(`access-grants audit: write failed: ${messageOf(error)}`)
    }
  }

  /** Read the most recent audit entries for the owner UI; corrupt lines fail closed. */
  readRecent(limit = 100): AuditReadResult {
    if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > 500) {
      return { ok: false, error: 'access-grants audit: limit must be an integer from 1 to 500' }
    }
    try {
      try {
        const directoryInfo = lstatSync(this.directory)
        if (directoryInfo.isSymbolicLink() || !directoryInfo.isDirectory()) {
          return this.readFailure('access-grants audit: directory must be a regular directory, not a symlink')
        }
      } catch (error: unknown) {
        if (errorCodeOf(error) !== 'ENOENT') {
          const message = `access-grants audit: unable to inspect directory: ${messageOf(error)}`
          return this.readFailure(message)
        }
        this.head = null
        this.headLoaded = true
        return { ok: true, entries: [] }
      }
      const loaded = this.readVerifiedHistory(limit)
      if (!loaded.ok) return this.readFailure(loaded.error)
      const parsed: unknown[] = []
      for (const line of loaded.lines) {
        try {
          parsed.push(JSON.parse(line))
        } catch {
          return this.readFailure('access-grants audit: log contains a corrupt JSON line')
        }
      }
      this.head = headFromVerification(loaded.verified)
      this.headLoaded = true
      return { ok: true, entries: parsed }
    } catch (error: unknown) {
      return this.readFailure(`access-grants audit: read failed: ${messageOf(error)}`)
    }
  }

  /** Rotate the non-empty active log into the next sealed segment and enforce retention. */
  private rotateActiveFile(): AuditOperationResult {
    try {
      const activeInfo = lstatSync(this.filePath)
      if (!isRegularNonSymlink(activeInfo)) {
        return {
          ok: false,
          error: auditError(`rotation failed: ${ACTIVE_LOG_INVALID}`),
        }
      }
    } catch (error: unknown) {
      return { ok: false, error: auditError(`rotation failed: ${messageOf(error)}`) }
    }
    const scan = listAuditSegments(this.directory, this.activeFileName)
    if (!scan.ok) {
      return { ok: false, error: auditError(`rotation failed: ${scan.error}`) }
    }
    const lastSegment = scan.entries.length === 0 ? undefined : scan.entries[scan.entries.length - 1]
    const nextNumber = lastSegment === undefined ? 1 : lastSegment.number + 1
    let segmentName: string
    try {
      segmentName = formatAuditSegmentName(nextNumber)
    } catch (error: unknown) {
      return { ok: false, error: `access-grants audit: rotation failed: ${messageOf(error)}` }
    }
    const segmentPath = path.join(this.directory, segmentName)
    try {
      lstatSync(segmentPath)
      return { ok: false, error: `access-grants audit: rotation failed: audit segment "${segmentName}" already exists` }
    } catch (error: unknown) {
      if (errorCodeOf(error) !== 'ENOENT') {
        return { ok: false, error: `access-grants audit: rotation failed: ${messageOf(error)}` }
      }
    }
    try {
      renameSync(this.filePath, segmentPath)
    } catch (error: unknown) {
      return { ok: false, error: `access-grants audit: rotation failed to rename active log: ${messageOf(error)}` }
    }
    try {
      chmodSync(segmentPath, 0o600)
    } catch {
      // Best effort on platforms without POSIX mode bits.
    }
    const retention = enforceAuditRetention(this.directory, this.activeFileName, this.retentionSegments)
    if (!retention.ok) {
      return { ok: false, error: `access-grants audit: ${retention.error}` }
    }
    return { ok: true }
  }

  /** Lazily load and verify the log head; legacy-only logs start a new chain. */
  private loadHead(): AuditHeadLoadResult {
    if (this.headLoaded) return { ok: true, head: this.head }
    const loaded = this.readVerifiedHistory(0)
    if (!loaded.ok) return { ok: false, error: loaded.error }
    this.head = headFromVerification(loaded.verified)
    this.headLoaded = true
    return { ok: true, head: this.head }
  }

  /**
   * Read and verify sealed segments in numeric order followed by the active
   * file, enforcing per-file and total byte caps. Returns the last `keepLines`
   * records when requested; missing active files verify as empty when sealed
   * history exists.
   */
  private readVerifiedHistory(keepLines: number): AuditLinesReadResult {
    const scan = inspectAuditSegments(this.directory, this.activeFileName)
    if (!scan.ok) return { ok: false, error: auditError(scan.error) }
    let activeExists = false
    let activeSize = 0
    try {
      const activeInfo = lstatSync(this.filePath)
      if (!isRegularNonSymlink(activeInfo)) {
        return { ok: false, error: auditError(ACTIVE_LOG_INVALID) }
      }
      if (activeInfo.size > MAX_AUDIT_FILE_READ_BYTES) {
        return { ok: false, error: ACTIVE_LOG_TOO_LARGE_ERROR }
      }
      activeExists = true
      activeSize = activeInfo.size
    } catch (error: unknown) {
      if (errorCodeOf(error) !== 'ENOENT') {
        return { ok: false, error: auditError(`read failed: ${messageOf(error)}`) }
      }
    }
    let declaredBytes = activeSize
    for (const segment of scan.segments) declaredBytes += segment.size
    if (declaredBytes > MAX_AUDIT_TOTAL_READ_BYTES) {
      return { ok: false, error: TOTAL_READ_LIMIT_ERROR }
    }

    const state: AuditHistoryState = {
      recordsChecked: 0,
      chainedRecords: 0,
      legacyRecords: 0,
      firstSeq: null,
      lastSeq: null,
      headHash: null,
      prefixPruned: false,
      expectedSeq: 1,
      expectedPrevHash: AUDIT_CHAIN_GENESIS,
      allowPrunedPrefix: true,
      totalReadBytes: 0,
      recentLines: [],
    }

    for (const segment of scan.segments) {
      const result = readAuditSource(segment.filePath, segment.name, false, state, keepLines)
      if (!result.ok) return { ok: false, error: result.error }
    }
    if (activeExists) {
      const result = readAuditSource(this.filePath, null, true, state, keepLines)
      if (!result.ok) return { ok: false, error: result.error }
    }

    if (state.recordsChecked === 0) {
      return {
        ok: true,
        lines: state.recentLines,
        verified: {
          status: 'empty',
          recordsChecked: 0,
          chainedRecords: 0,
          legacyRecords: 0,
          firstSeq: null,
          lastSeq: null,
          headHash: null,
        },
      }
    }
    return {
      ok: true,
      lines: state.recentLines,
      verified: {
        status: state.prefixPruned ? 'valid_with_pruned_prefix' : 'valid',
        recordsChecked: state.recordsChecked,
        chainedRecords: state.chainedRecords,
        legacyRecords: state.legacyRecords,
        firstSeq: state.firstSeq,
        lastSeq: state.lastSeq,
        headHash: state.headHash,
      },
    }
  }

  private readFailure(error: string): AuditReadResult {
    this.blockWrites(error)
    this.lastErrorMessage = error
    this.logger?.warn(error)
    return { ok: false, error }
  }

  private blockWrites(error: string): void {
    if (this.blockedError === null) this.blockedError = error
  }

  private blockedFail(message: string): AuditAppendResult {
    this.blockWrites(message)
    return this.fail(message)
  }

  private fail(message: string): AuditAppendResult {
    this.lastErrorMessage = message
    this.logger?.warn(message)
    return { ok: false, error: message }
  }
}
