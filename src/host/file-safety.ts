/**
 * Symlink-resistant synchronous file reads for host-managed files (policy,
 * tenant state, audit log). The path is checked with `lstat` before opening
 * and, where the platform supports it, opened with `O_NOFOLLOW`; the opened
 * descriptor is verified with `fstat` and read directly so a concurrent path
 * swap cannot redirect the read to another file.
 */

import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
} from 'node:fs'
import { errorCodeOf, messageOf } from './validation.ts'

export type SafeReadErrorCode = 'not_found' | 'symlink' | 'not_file' | 'too_large' | 'read_failed'

export type SafeReadResult =
  | { readonly ok: true; readonly buffer: Buffer }
  | { readonly ok: false; readonly code: SafeReadErrorCode; readonly message: string }

/** Strict UTF-8 decode used for host-managed state/policy/audit files. */
export function decodeUtf8Strict(buffer: Buffer): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buffer)
  } catch {
    return null
  }
}

/**
 * Read one regular file without following symbolic links, enforcing a byte cap
 * both before and after the read. Never throws.
 */
export function readRegularFileSync(filePath: string, maxBytes: number): SafeReadResult {
  let info
  try {
    info = lstatSync(filePath)
  } catch (error: unknown) {
    const code = errorCodeOf(error)
    if (code === 'ENOENT') {
      return { ok: false, code: 'not_found', message: 'File does not exist' }
    }
    return { ok: false, code: 'read_failed', message: messageOf(error) }
  }
  if (info.isSymbolicLink()) {
    return { ok: false, code: 'symlink', message: 'File must not be a symbolic link' }
  }
  if (!info.isFile()) {
    return { ok: false, code: 'not_file', message: 'Path is not a regular file' }
  }
  if (info.size > maxBytes) {
    return { ok: false, code: 'too_large', message: `File exceeds ${String(maxBytes)} bytes` }
  }

  const noFollow = typeof constants.O_NOFOLLOW === 'number' ? constants.O_NOFOLLOW : 0
  let fd: number
  try {
    fd = openSync(filePath, constants.O_RDONLY | noFollow)
  } catch (error: unknown) {
    const code = errorCodeOf(error)
    if (code === 'ENOENT') return { ok: false, code: 'not_found', message: 'File does not exist' }
    if (code === 'ELOOP') return { ok: false, code: 'symlink', message: 'File must not be a symbolic link' }
    return { ok: false, code: 'read_failed', message: messageOf(error) }
  }
  try {
    const opened = fstatSync(fd)
    if (!opened.isFile()) {
      return { ok: false, code: 'not_file', message: 'Path is not a regular file' }
    }
    if (opened.size > maxBytes) {
      return { ok: false, code: 'too_large', message: `File exceeds ${String(maxBytes)} bytes` }
    }
    const buffer = readFileSync(fd)
    if (buffer.length > maxBytes) {
      return { ok: false, code: 'too_large', message: `File exceeds ${String(maxBytes)} bytes` }
    }
    return { ok: true, buffer }
  } catch (error: unknown) {
    return { ok: false, code: 'read_failed', message: messageOf(error) }
  } finally {
    try { closeSync(fd) } catch { /* ignore */ }
  }
}
