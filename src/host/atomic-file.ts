/**
 * Shared synchronous atomic file helpers for host state, policy and audit.
 * Every write loops until all bytes are written, flushes where supported and
 * renames a same-directory temporary file over the target.
 */

import {
  chmodSync,
  closeSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs'
import path from 'node:path'

let tempCounter = 0

/** Write the complete UTF-8 string to an open file descriptor. */
export function writeAllSync(fd: number, content: string): void {
  const buffer = Buffer.from(content, 'utf8')
  let offset = 0
  while (offset < buffer.length) {
    const written = writeSync(fd, buffer, offset, buffer.length - offset)
    if (!Number.isInteger(written) || written <= 0) {
      throw new Error('short write while persisting data')
    }
    offset += written
  }
}

export interface AtomicWriteOptions {
  readonly ensureDir?: boolean
  readonly mode?: number
}

/** Atomically replace `target` with `content` using temp + fsync + rename. */
/** Refuse to replace a symbolic-link target (missing targets are allowed). */
function assertNotSymlinkTarget(target: string): void {
  try {
    if (lstatSync(target).isSymbolicLink()) {
      throw new Error('refusing to replace a symbolic link')
    }
  } catch (error: unknown) {
    if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'ENOENT') return
    throw error
  }
}

/** Atomically replace `target` with `content` using temp + fsync + rename. */
export function writeAtomicFile(target: string, content: string, options: AtomicWriteOptions = {}): void {
  const directory = path.dirname(target)
  if (options.ensureDir === true) {
    mkdirSync(directory, { recursive: true, mode: 0o700 })
    try {
      chmodSync(directory, 0o700)
    } catch {
      // Best effort on platforms without POSIX permissions (Windows).
    }
  }
  tempCounter += 1
  const temp = path.join(directory, `.${path.basename(target)}.${String(process.pid)}.${String(Date.now())}.${String(tempCounter)}.tmp`)
  const mode = options.mode ?? 0o600
  let fd: number | undefined
  try {
    assertNotSymlinkTarget(target)
    fd = openSync(temp, 'wx', mode)
    writeAllSync(fd, content)
    try {
      fsyncSync(fd)
    } catch {
      // Durability sync may be unsupported on some filesystems; rename remains atomic.
    }
    closeSync(fd)
    fd = undefined
    assertNotSymlinkTarget(target)
    renameSync(temp, target)
    try {
      chmodSync(target, mode)
    } catch {
      // Best effort on platforms without POSIX permissions (Windows).
    }
  } catch (error: unknown) {
    if (fd !== undefined) {
      try { closeSync(fd) } catch { /* ignore */ }
    }
    try { unlinkSync(temp) } catch { /* ignore */ }
    throw error
  }
}
