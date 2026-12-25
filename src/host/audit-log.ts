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
 */

import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
} from 'node:fs'
import path from 'node:path'
import type { LoggerLike } from '../dsh-types.ts'
import { writeAllSync } from './atomic-file.ts'
import {
  AUDIT_CHAIN_GENESIS,
  canonicalAuditEvent,
  computeAuditChainHash,
  verifyAuditLines,
} from './audit-chain.ts'
import type { AuditChainBreak, AuditChainMeta, AuditVerificationResult } from './audit-chain.ts'
import { decodeUtf8Strict, readRegularFileSync } from './file-safety.ts'
import { errorCodeOf } from './validation.ts'

const SECRET_KEY_PATTERN = /(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|credential|private[_-]?key)/i
const MAX_STRING_LENGTH = 2000
const MAX_DEPTH = 8
const MAX_AUDIT_BYTES = 16 * 1024 * 1024

interface AuditChainHead {
  readonly seq: number
  readonly hash: string
}

type AuditHeadLoadResult =
  | { readonly ok: true; readonly head: AuditChainHead | null }
  | { readonly ok: false; readonly error: string }

export interface AuditLogOptions {
  readonly filePath: string
  readonly now?: () => number
  readonly logger?: LoggerLike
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
      return `unable to inspect audit directory: ${error instanceof Error ? error.message : String(error)}`
    }
    try {
      mkdirSync(directory, { recursive: true, mode: 0o700 })
      const created = lstatSync(directory)
      if (created.isSymbolicLink() || !created.isDirectory()) {
        return 'audit directory must be a regular directory, not a symlink'
      }
    } catch (createError: unknown) {
      return `unable to create audit directory: ${createError instanceof Error ? createError.message : String(createError)}`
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

function headFromVerification(result: AuditVerificationResult): AuditChainHead | null {
  if (result.chainedRecords > 0 && result.lastSeq !== null && result.headHash !== null) {
    return { seq: result.lastSeq, hash: result.headHash }
  }
  return null
}

function chainBrokenMessage(firstBroken: AuditChainBreak | undefined): string {
  if (firstBroken === undefined) return 'access-grants audit: log chain verification failed'
  if (firstBroken.reason === 'invalid_json') {
    return `access-grants audit: log contains a corrupt JSON line at line ${String(firstBroken.line)}`
  }
  const seqPart = firstBroken.seq === null ? '' : ` (seq ${String(firstBroken.seq)})`
  return `access-grants audit: log chain verification failed at line ${String(firstBroken.line)}${seqPart}: ${firstBroken.reason}`
}

export class AuditLog {
  private readonly filePath: string
  private readonly now: () => number
  private readonly logger: LoggerLike | undefined
  private lastErrorMessage: string | null = null
  private headLoaded = false
  private head: AuditChainHead | null = null
  private blockedError: string | null = null

  constructor(options: AuditLogOptions) {
    this.filePath = path.resolve(options.filePath)
    this.now = options.now ?? (() => Date.now())
    this.logger = options.logger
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
      const directory = path.dirname(this.filePath)
      const directoryError = ensureAuditDirectory(directory)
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

      try {
        const existing = lstatSync(this.filePath)
        if (existing.isSymbolicLink() || !existing.isFile()) {
          return this.blockedFail('access-grants audit: log path must be a regular file, not a symlink or directory')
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
          return this.blockedFail('access-grants audit: log path must be a regular file, not a symlink or directory')
        }
        throw error
      }
      try {
        const info = fstatSync(fd)
        if (!info.isFile()) {
          return this.blockedFail('access-grants audit: log path must be a regular file, not a symlink or directory')
        }
        writeAllSync(fd, `${line}\n`)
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
      const message = error instanceof Error ? error.message : String(error)
      return this.blockedFail(`access-grants audit: write failed: ${message}`)
    }
  }

  /** Read the most recent audit entries for the owner UI; corrupt lines fail closed. */
  readRecent(limit = 100): AuditReadResult {
    if (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > 500) {
      return { ok: false, error: 'access-grants audit: limit must be an integer from 1 to 500' }
    }
    try {
      const directory = path.dirname(this.filePath)
      try {
        const directoryInfo = lstatSync(directory)
        if (directoryInfo.isSymbolicLink() || !directoryInfo.isDirectory()) {
          return this.readFailure('access-grants audit: directory must be a regular directory, not a symlink')
        }
      } catch (error: unknown) {
        if (errorCodeOf(error) !== 'ENOENT') {
          const message = `access-grants audit: unable to inspect directory: ${error instanceof Error ? error.message : String(error)}`
          return this.readFailure(message)
        }
        this.head = null
        this.headLoaded = true
        return { ok: true, entries: [] }
      }
      const loaded = readRegularFileSync(this.filePath, MAX_AUDIT_BYTES)
      if (!loaded.ok) {
        if (loaded.code === 'not_found') {
          this.head = null
          this.headLoaded = true
          return { ok: true, entries: [] }
        }
        let error: string
        if (loaded.code === 'symlink') {
          error = 'access-grants audit: log path must not be a symlink'
        } else if (loaded.code === 'not_file') {
          error = 'access-grants audit: log path is not a regular file'
        } else if (loaded.code === 'too_large') {
          error = 'access-grants audit: log file is too large'
        } else {
          error = `access-grants audit: read failed: ${loaded.message}`
        }
        return this.readFailure(error)
      }
      const text = decodeUtf8Strict(loaded.buffer)
      if (text === null) {
        return this.readFailure('access-grants audit: log file is not valid UTF-8')
      }
      const lines = text.split('\n').filter(line => line.length > 0)
      const verified = verifyAuditLines(lines)
      if (verified.status === 'broken') {
        return this.readFailure(chainBrokenMessage(verified.firstBroken))
      }
      const parsed: unknown[] = []
      for (const line of lines) {
        try {
          parsed.push(JSON.parse(line))
        } catch {
          return this.readFailure('access-grants audit: log contains a corrupt JSON line')
        }
      }
      this.head = headFromVerification(verified)
      this.headLoaded = true
      return { ok: true, entries: parsed.slice(-limit) }
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error)
      return this.readFailure(`access-grants audit: read failed: ${message}`)
    }
  }

  /** Lazily load and verify the active log head; legacy-only logs start a new chain. */
  private loadHead(): AuditHeadLoadResult {
    if (this.headLoaded) return { ok: true, head: this.head }
    const loaded = readRegularFileSync(this.filePath, MAX_AUDIT_BYTES)
    if (!loaded.ok) {
      if (loaded.code === 'not_found') {
        this.head = null
        this.headLoaded = true
        return { ok: true, head: null }
      }
      if (loaded.code === 'symlink' || loaded.code === 'not_file') {
        return { ok: false, error: 'access-grants audit: log path must be a regular file, not a symlink or directory' }
      }
      if (loaded.code === 'too_large') {
        return { ok: false, error: 'access-grants audit: log file is too large' }
      }
      return { ok: false, error: `access-grants audit: read failed: ${loaded.message}` }
    }
    const text = decodeUtf8Strict(loaded.buffer)
    if (text === null) {
      return { ok: false, error: 'access-grants audit: log file is not valid UTF-8' }
    }
    const lines = text.split('\n').filter(line => line.length > 0)
    const verified = verifyAuditLines(lines)
    if (verified.status === 'broken') {
      return { ok: false, error: chainBrokenMessage(verified.firstBroken) }
    }
    this.head = headFromVerification(verified)
    this.headLoaded = true
    return { ok: true, head: this.head }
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
