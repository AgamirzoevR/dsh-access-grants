/**
 * Append-only JSONL audit log owned by the plugin.
 *
 * Writes never use the DSH plugin-record API and never throw to callers: every
 * failure is captured in `lastError()` so the runtime can fail closed while the
 * host process keeps running. Secret-looking keys are redacted recursively.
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
import { decodeUtf8Strict, readRegularFileSync } from './file-safety.ts'
import { errorCodeOf } from './validation.ts'

const SECRET_KEY_PATTERN = /(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|credential|private[_-]?key)/i
const MAX_STRING_LENGTH = 2000
const MAX_DEPTH = 8
const MAX_AUDIT_BYTES = 16 * 1024 * 1024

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

export class AuditLog {
  private readonly filePath: string
  private readonly now: () => number
  private readonly logger: LoggerLike | undefined
  private lastErrorMessage: string | null = null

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
      if (typeof event !== 'object' || event === null || Array.isArray(event)) {
        return this.fail('access-grants audit: event must be an object')
      }
      const rawAt = event.at
      const candidateAt = typeof rawAt === 'number' && Number.isFinite(rawAt) && rawAt >= 0 ? rawAt : this.now()
      const at = typeof candidateAt === 'number' && Number.isFinite(candidateAt) && candidateAt >= 0 ? candidateAt : 0
      const redacted = redactValue({ ...event, at }, 0)
      const line = JSON.stringify(redacted)
      if (typeof line !== 'string' || line.includes('\n')) {
        return this.fail('access-grants audit: event is not serializable as one JSON line')
      }
      const directory = path.dirname(this.filePath)
      const directoryError = ensureAuditDirectory(directory)
      if (directoryError !== null) {
        return this.fail(`access-grants audit: ${directoryError}`)
      }
      try {
        const existing = lstatSync(this.filePath)
        if (existing.isSymbolicLink() || !existing.isFile()) {
          return this.fail('access-grants audit: log path must be a regular file, not a symlink or directory')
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
          return this.fail('access-grants audit: log path must be a regular file, not a symlink or directory')
        }
        throw error
      }
      try {
        const info = fstatSync(fd)
        if (!info.isFile()) {
          return this.fail('access-grants audit: log path must be a regular file, not a symlink or directory')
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
      this.lastErrorMessage = null
      return { ok: true }
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error)
      return this.fail(`access-grants audit: write failed: ${message}`)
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
          return { ok: false, error: 'access-grants audit: directory must be a regular directory, not a symlink' }
        }
      } catch (error: unknown) {
        if (errorCodeOf(error) !== 'ENOENT') {
          return { ok: false, error: `access-grants audit: unable to inspect directory: ${error instanceof Error ? error.message : String(error)}` }
        }
        return { ok: true, entries: [] }
      }
      const loaded = readRegularFileSync(this.filePath, MAX_AUDIT_BYTES)
      if (!loaded.ok) {
        if (loaded.code === 'not_found') return { ok: true, entries: [] }
        if (loaded.code === 'symlink') {
          return { ok: false, error: 'access-grants audit: log path must not be a symlink' }
        }
        if (loaded.code === 'not_file') {
          return { ok: false, error: 'access-grants audit: log path is not a regular file' }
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
      const parsed: unknown[] = []
      for (const line of lines) {
        try {
          parsed.push(JSON.parse(line))
        } catch {
          return { ok: false, error: 'access-grants audit: log contains a corrupt JSON line' }
        }
      }
      return { ok: true, entries: parsed.slice(-limit) }
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error)
      return { ok: false, error: `access-grants audit: read failed: ${message}` }
    }
  }

  private fail(message: string): AuditAppendResult {
    this.lastErrorMessage = message
    this.logger?.warn(message)
    return { ok: false, error: message }
  }
}
