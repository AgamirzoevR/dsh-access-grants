/**
 * Tenant policy file manager.
 *
 * Reads/writes strict JSON policies only inside the configured policy file
 * location, never inside a workspace, validates them through the pure core,
 * keeps the last valid policy on reload errors and supports manual and polling
 * reload without third-party dependencies.
 */

import { createHash } from 'node:crypto'
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  realpathSync,
  statSync,
  unwatchFile,
  watchFile,
} from 'node:fs'
import path from 'node:path'
import { writeAtomicFile } from './atomic-file.ts'
import { decodeUtf8Strict, readRegularFileSync } from './file-safety.ts'
import {
  MAX_POLICY_TEXT_LENGTH,
  parsePolicyJson,
  type Policy,
  type ValidationIssue,
} from '../core/index.ts'

export const POLICY_FILE_MAX_BYTES = MAX_POLICY_TEXT_LENGTH * 4

export type PolicyHostErrorCode =
  | 'policy.path_invalid'
  | 'policy.path_in_workspace'
  | 'policy.symlink'
  | 'policy.parent_missing'
  | 'policy.outside_allowed_directory'
  | 'policy.read_failed'
  | 'policy.invalid_encoding'
  | 'policy.too_large'
  | 'policy.tenant_mismatch'
  | 'policy.edit_disabled'
  | 'policy.invalid_type'
  | 'policy.write_failed'

export interface PolicyHostError {
  readonly code: PolicyHostErrorCode | string
  readonly message: string
  readonly issues?: readonly ValidationIssue[]
}

export interface PolicyStateSnapshot {
  readonly policy: Policy | null
  readonly text: string | null
  readonly hash: string | null
  readonly loadedAt: number | null
  readonly error: PolicyHostError | null
  readonly errorAt: number | null
  readonly lastSource: 'initial' | 'reload' | 'save' | null
}

export interface PolicyLoadSuccess {
  readonly ok: true
  readonly policy: Policy
  readonly hash: string
  readonly text: string
}

export interface PolicyLoadFailure {
  readonly ok: false
  readonly error: PolicyHostError
  readonly activePolicy: Policy | null
  readonly activeHash: string | null
}

export type PolicyLoadResult = PolicyLoadSuccess | PolicyLoadFailure
export type PolicySaveResult = PolicyLoadSuccess | PolicyLoadFailure

export type PolicyEvent =
  | {
    readonly kind: 'loaded'
    readonly at: number
    readonly source: 'initial' | 'reload' | 'save'
    readonly policy: Policy
    readonly hash: string
  }
  | {
    readonly kind: 'error'
    readonly at: number
    readonly source: 'initial' | 'reload' | 'save'
    readonly error: PolicyHostError
  }

export type PolicyDirectoryEnsureResult =
  | { readonly ok: true; readonly created: boolean }
  | { readonly ok: false; readonly error: PolicyHostError }

export interface PolicyManagerOptions {
  readonly policyPath: string
  readonly tenantId: string
  readonly workspaceRoots: readonly string[]
  readonly workspaceRootsProvider?: () => readonly string[]
  readonly allowPolicyEdit?: boolean
  readonly autoReload?: boolean
  readonly reloadIntervalMs?: number
  readonly now?: () => number
  readonly onEvent?: (event: PolicyEvent) => void
}

function samePath(first: string, second: string): boolean {
  const normalizedFirst = path.resolve(first)
  const normalizedSecond = path.resolve(second)
  return process.platform === 'win32'
    ? normalizedFirst.toLowerCase() === normalizedSecond.toLowerCase()
    : normalizedFirst === normalizedSecond
}

function isErrnoError(error: unknown, code: string): boolean {
  return typeof error === 'object' && error !== null && 'code' in error && (error as { code?: unknown }).code === code
}

export function isInsideRoot(root: string, target: string): boolean {
  const relative = path.relative(path.resolve(root), path.resolve(target))
  if (relative === '') return true
  if (relative === '..') return false
  if (relative.startsWith(`..${path.sep}`)) return false
  return !path.isAbsolute(relative)
}

/** Whether a path (lexical or resolved) lies inside any workspace root. */
export function isPathInsideAnyRoot(target: string, roots: readonly string[]): boolean {
  const lexicalTarget = path.resolve(target)
  const realTarget = realpathLoose(target)
  for (const root of roots) {
    if (isInsideRoot(root, lexicalTarget)) return true
    if (isInsideRoot(realpathLoose(root), realTarget)) return true
  }
  return false
}

export function realpathLoose(target: string): string {
  let current = path.resolve(target)
  const tail: string[] = []
  for (;;) {
    try {
      const real = realpathSync(current)
      return tail.length === 0 ? real : path.join(real, ...tail.reverse())
    } catch {
      const parent = path.dirname(current)
      if (parent === current) return path.resolve(target)
      tail.push(path.basename(current))
      current = parent
    }
  }
}

/** Stable canonical JSON for policy hashing (object keys sorted recursively). */
export function canonicalizePolicy(value: unknown): string {
  return canonicalizeValue(value)
}

function canonicalizeValue(value: unknown): string {
  if (value === null) return 'null'
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return `[${value.map(item => canonicalizeValue(item)).join(',')}]`
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>
    const keys = Object.keys(record).sort()
    const entries: string[] = []
    for (const key of keys) {
      const item = record[key]
      if (item === undefined) continue
      entries.push(`${JSON.stringify(key)}:${canonicalizeValue(item)}`)
    }
    return `{${entries.join(',')}}`
  }
  return JSON.stringify(null)
}

export function hashPolicy(policy: Policy): string {
  const canonical = canonicalizePolicy(policy)
  return `sha256:${createHash('sha256').update(canonical, 'utf8').digest('hex')}`
}

export class PolicyManager {
  private readonly options: PolicyManagerOptions
  private readonly configuredPath: string
  private readonly allowedDir: string
  private readonly now: () => number
  private policy: Policy | null = null
  private text: string | null = null
  private hash: string | null = null
  private loadedAt: number | null = null
  private error: PolicyHostError | null = null
  private errorAt: number | null = null
  private lastSource: 'initial' | 'reload' | 'save' | null = null
  private watchListener: ((curr: unknown, prev: unknown) => void) | null = null
  private watching = false
  private lastObservedMtime = -1
  private lastObservedSize = -1

  constructor(options: PolicyManagerOptions) {
    this.options = options
    this.configuredPath = path.resolve(options.policyPath)
    this.allowedDir = path.dirname(this.configuredPath)
    this.now = options.now ?? (() => Date.now())
  }

  /**
   * Ensure the policy parent directory exists safely for the first save.
   * Never creates policy files, never creates anything inside a workspace and
   * refuses a symlinked/non-directory parent. Missing components are created
   * one by one below the canonical existing ancestor (no recursive mkdir
   * through a symlinked parent). Existing directories are left untouched apart
   * from validation.
   */
  ensureParentDirectory(): PolicyDirectoryEnsureResult {
    if (!path.isAbsolute(this.options.policyPath)) {
      return { ok: false, error: { code: 'policy.path_invalid', message: 'Policy path must be absolute' } }
    }
    const realAllowedDir = realpathLoose(this.allowedDir)
    const containment = this.workspaceContainmentError(realAllowedDir)
    if (containment !== null) return { ok: false, error: containment }

    let existing: ReturnType<typeof lstatSync> | undefined
    try {
      existing = lstatSync(this.allowedDir)
    } catch (error: unknown) {
      if (!isErrnoError(error, 'ENOENT')) {
        const message = error instanceof Error ? error.message : String(error)
        return { ok: false, error: { code: 'policy.read_failed', message: `Unable to inspect policy parent directory: ${message}` } }
      }
    }
    if (existing !== undefined) {
      if (existing.isSymbolicLink()) {
        return { ok: false, error: { code: 'policy.symlink', message: 'Policy parent directory must not be a symbolic link' } }
      }
      if (!existing.isDirectory()) {
        return { ok: false, error: { code: 'policy.path_invalid', message: 'Policy parent path is not a directory' } }
      }
      return { ok: true, created: false }
    }

    const missing: string[] = []
    let current = realAllowedDir
    for (;;) {
      try {
        const info = lstatSync(current)
        if (info.isSymbolicLink()) {
          return { ok: false, error: { code: 'policy.symlink', message: 'Policy parent directory must not be a symbolic link' } }
        }
        if (!info.isDirectory()) {
          return { ok: false, error: { code: 'policy.path_invalid', message: 'Policy parent path is not a directory' } }
        }
        break
      } catch (error: unknown) {
        if (!isErrnoError(error, 'ENOENT')) {
          const message = error instanceof Error ? error.message : String(error)
          return { ok: false, error: { code: 'policy.read_failed', message: `Unable to inspect policy parent directory: ${message}` } }
        }
        const parent = path.dirname(current)
        if (parent === current) {
          return { ok: false, error: { code: 'policy.path_invalid', message: 'Policy parent directory has no existing ancestor' } }
        }
        missing.push(path.basename(current))
        current = parent
      }
    }

    try {
      for (const segment of missing.reverse()) {
        current = path.join(current, segment)
        mkdirSync(current, { mode: 0o700 })
        const created = lstatSync(current)
        if (created.isSymbolicLink()) {
          return { ok: false, error: { code: 'policy.symlink', message: 'Policy parent directory must not be a symbolic link' } }
        }
        if (!created.isDirectory()) {
          return { ok: false, error: { code: 'policy.path_invalid', message: 'Policy parent path is not a directory' } }
        }
        try { chmodSync(current, 0o700) } catch { /* Best effort on Windows. */ }
      }
      const created = lstatSync(this.allowedDir)
      if (created.isSymbolicLink()) {
        return { ok: false, error: { code: 'policy.symlink', message: 'Policy parent directory must not be a symbolic link' } }
      }
      if (!created.isDirectory()) {
        return { ok: false, error: { code: 'policy.path_invalid', message: 'Policy parent path is not a directory' } }
      }
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error)
      return { ok: false, error: { code: 'policy.write_failed', message: `Unable to create policy parent directory: ${message}` } }
    }

    // Re-check after creation in case of a concurrent link swap.
    const finalRealAllowedDir = realpathLoose(this.allowedDir)
    const rechecked = this.workspaceContainmentError(finalRealAllowedDir)
    if (rechecked !== null) return { ok: false, error: rechecked }
    if (!samePath(finalRealAllowedDir, realAllowedDir)) {
      return { ok: false, error: { code: 'policy.symlink', message: 'Policy parent directory resolved unexpectedly' } }
    }
    return { ok: true, created: true }
  }

  /** Load the policy once at startup; failures leave the manager fail-closed. */
  loadInitial(): PolicyLoadResult {
    return this.readFromDisk('initial')
  }

  /** Manual or watcher-triggered reload; failures preserve the last valid policy. */
  reload(source: 'reload' | 'save' = 'reload'): PolicyLoadResult {
    return this.readFromDisk(source)
  }

  save(rawText: unknown): PolicySaveResult {
    const at = this.now()
    if (this.options.allowPolicyEdit === false) {
      return this.failSave({
        code: 'policy.edit_disabled',
        message: 'Policy editing is disabled by plugin configuration',
      }, at)
    }
    if (typeof rawText !== 'string') {
      return this.failSave({
        code: 'policy.invalid_type',
        message: 'Policy text must be a string',
      }, at)
    }
    const parsed = this.parseAndValidate(rawText)
    if (!parsed.ok) return this.failSave(parsed.error, at)

    const safety = this.checkPathSafety('save')
    if (!safety.ok) return this.failSave(safety.error, at)

    try {
      const existing = this.lstatIfExists()
      if (existing !== undefined && existing.isSymbolicLink()) {
        return this.failSave({ code: 'policy.symlink', message: 'Policy path must not be a symbolic link' }, at)
      }
      const content = rawText.endsWith('\n') ? rawText : `${rawText}\n`
      writeAtomicFile(this.configuredPath, content)
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error)
      return this.failSave({ code: 'policy.write_failed', message: `Unable to write policy: ${message}` }, at)
    }
    return this.readFromDisk('save')
  }

  /** Validate policy text without touching state, files or audit events. */
  validate(rawText: unknown): { readonly ok: true; readonly policy: Policy; readonly hash: string } | { readonly ok: false; readonly error: PolicyHostError } {
    if (typeof rawText !== 'string') {
      return { ok: false, error: { code: 'policy.invalid_type', message: 'Policy text must be a string' } }
    }
    return this.parseAndValidate(rawText)
  }

  getState(): PolicyStateSnapshot {
    return {
      policy: this.policy,
      text: this.text,
      hash: this.hash,
      loadedAt: this.loadedAt,
      error: this.error,
      errorAt: this.errorAt,
      lastSource: this.lastSource,
    }
  }

  /** Canonical configured path (for diagnostics/tests; never sent to the model). */
  getPolicyPath(): string {
    return this.configuredPath
  }

  /** Whether a workspace directory contains the configured policy path. */
  isPolicyInsideDirectory(directory: string): boolean {
    const realDirectory = realpathLoose(directory)
    const roots = [directory, realDirectory]
    const targets = [this.configuredPath, realpathLoose(this.configuredPath)]
    for (const root of roots) {
      for (const target of targets) {
        if (isInsideRoot(root, target)) return true
      }
    }
    return false
  }

  startWatching(): void {
    if (this.watching) return
    if (this.options.autoReload === false) return
    this.watching = true
    const initialStat = this.safeStat(this.configuredPath)
    this.lastObservedMtime = initialStat?.mtimeMs ?? -1
    this.lastObservedSize = initialStat?.size ?? -1
    const interval = this.options.reloadIntervalMs ?? 2_000
    this.watchListener = (curr: unknown, prev: unknown) => {
      const current = curr as { mtimeMs?: number; size?: number } | undefined
      const previous = prev as { mtimeMs?: number; size?: number } | undefined
      const mtime = current?.mtimeMs ?? -1
      const size = current?.size ?? -1
      const prevMtime = previous?.mtimeMs ?? -1
      const prevSize = previous?.size ?? -1
      if (mtime === prevMtime && size === prevSize && mtime === this.lastObservedMtime && size === this.lastObservedSize) return
      if (mtime === this.lastObservedMtime && size === this.lastObservedSize) return
      this.lastObservedMtime = mtime
      this.lastObservedSize = size
      this.reload('reload')
    }
    watchFile(this.configuredPath, { interval, persistent: false }, this.watchListener)
  }

  stopWatching(): void {
    if (!this.watching) return
    this.watching = false
    if (this.watchListener !== null) {
      unwatchFile(this.configuredPath, this.watchListener as never)
      this.watchListener = null
    }
  }

  dispose(): void {
    this.stopWatching()
  }

  private readFromDisk(source: 'initial' | 'reload' | 'save'): PolicyLoadResult {
    const at = this.now()
    const safety = this.checkPathSafety('read')
    if (!safety.ok) return this.failLoad(safety.error, source, at)

    const loaded = readRegularFileSync(this.configuredPath, POLICY_FILE_MAX_BYTES)
    if (!loaded.ok) {
      if (loaded.code === 'symlink') {
        return this.failLoad({ code: 'policy.symlink', message: 'Policy path must not be a symbolic link' }, source, at)
      }
      if (loaded.code === 'too_large') {
        return this.failLoad({ code: 'policy.too_large', message: 'Policy file exceeds the maximum allowed size' }, source, at)
      }
      if (loaded.code === 'not_file') {
        return this.failLoad({ code: 'policy.read_failed', message: 'Policy path is not a regular file' }, source, at)
      }
      if (loaded.code === 'not_found') {
        return this.failLoad({ code: 'policy.read_failed', message: 'Unable to read policy: file does not exist' }, source, at)
      }
      return this.failLoad({ code: 'policy.read_failed', message: `Unable to read policy: ${loaded.message}` }, source, at)
    }

    const text = decodeUtf8Strict(loaded.buffer)
    if (text === null) {
      return this.failLoad({ code: 'policy.invalid_encoding', message: 'Policy file is not valid UTF-8' }, source, at)
    }
    const parsed = this.parseAndValidate(text)
    if (!parsed.ok) return this.failLoad(parsed.error, source, at)

    this.policy = parsed.policy
    this.text = text
    this.hash = parsed.hash
    this.loadedAt = at
    this.error = null
    this.errorAt = null
    this.lastSource = source
    this.options.onEvent?.({
      kind: 'loaded',
      at,
      source,
      policy: parsed.policy,
      hash: parsed.hash,
    })
    return { ok: true, policy: parsed.policy, hash: parsed.hash, text }
  }

  private parseAndValidate(text: string): { readonly ok: true; readonly policy: Policy; readonly hash: string } | { readonly ok: false; readonly error: PolicyHostError } {
    const parsed = parsePolicyJson(text)
    if (!parsed.ok) {
      const first = parsed.errors[0]
      return {
        ok: false,
        error: {
          code: first?.code ?? 'policy.invalid_json',
          message: first?.message ?? 'Invalid policy document',
          issues: parsed.errors,
        },
      }
    }
    if (parsed.policy.tenantId !== this.options.tenantId) {
      return {
        ok: false,
        error: {
          code: 'policy.tenant_mismatch',
          message: `Policy tenantId "${parsed.policy.tenantId}" does not match configured tenantId "${this.options.tenantId}"`,
        },
      }
    }
    return { ok: true, policy: parsed.policy, hash: hashPolicy(parsed.policy) }
  }

  private lstatIfExists(): ReturnType<typeof lstatSync> | undefined {
    try {
      return lstatSync(this.configuredPath)
    } catch {
      return undefined
    }
  }

  private safeStat(target: string): { mtimeMs: number; size: number } | undefined {
    try {
      const info = statSync(target)
      return { mtimeMs: info.mtimeMs, size: info.size }
    } catch {
      return undefined
    }
  }

  private workspaceRoots(): readonly string[] {
    const roots = [...this.options.workspaceRoots]
    if (this.options.workspaceRootsProvider !== undefined) {
      for (const root of this.options.workspaceRootsProvider()) roots.push(root)
    }
    return roots
  }

  private workspaceContainmentError(realAllowedDir: string): PolicyHostError | null {
    const roots = this.workspaceRoots()
    const realRoots = roots.map(root => realpathLoose(root))
    const realTarget = path.join(realAllowedDir, path.basename(this.configuredPath))
    if (isPathInsideAnyRoot(this.configuredPath, roots) || isPathInsideAnyRoot(realTarget, realRoots)) {
      return { code: 'policy.path_in_workspace', message: 'Policy path must not be inside a workspace' }
    }
    return null
  }

  private parentDirectoryError(mode: 'read' | 'save'): PolicyHostError | null {
    let info: ReturnType<typeof lstatSync>
    try {
      info = lstatSync(this.allowedDir)
    } catch (error: unknown) {
      if (isErrnoError(error, 'ENOENT')) {
        if (mode === 'save') {
          return { code: 'policy.parent_missing', message: 'Policy parent directory does not exist' }
        }
        return null
      }
      const message = error instanceof Error ? error.message : String(error)
      return { code: 'policy.read_failed', message: `Unable to inspect policy parent directory: ${message}` }
    }
    if (info.isSymbolicLink()) {
      return { code: 'policy.symlink', message: 'Policy parent directory must not be a symbolic link' }
    }
    if (!info.isDirectory()) {
      return { code: 'policy.path_invalid', message: 'Policy parent path is not a directory' }
    }
    return null
  }

  private checkPathSafety(mode: 'read' | 'save'): { readonly ok: true } | { readonly ok: false; readonly error: PolicyHostError } {
    if (!path.isAbsolute(this.options.policyPath)) {
      return { ok: false, error: { code: 'policy.path_invalid', message: 'Policy path must be absolute' } }
    }
    const realAllowedDir = realpathLoose(this.allowedDir)
    const containment = this.workspaceContainmentError(realAllowedDir)
    if (containment !== null) return { ok: false, error: containment }

    const parentError = this.parentDirectoryError(mode)
    if (parentError !== null) return { ok: false, error: parentError }

    const existing = this.lstatIfExists()
    if (existing?.isSymbolicLink()) {
      return { ok: false, error: { code: 'policy.symlink', message: 'Policy path must not be a symbolic link' } }
    }
    if (existing !== undefined && !existing.isFile()) {
      return { ok: false, error: { code: 'policy.path_invalid', message: 'Policy path must be a regular file' } }
    }
    if (existing !== undefined) {
      let realFile: string
      try {
        realFile = realpathSync(this.configuredPath)
      } catch {
        return { ok: false, error: { code: 'policy.read_failed', message: 'Unable to resolve policy path' } }
      }
      const expected = path.join(realpathLoose(this.allowedDir), path.basename(this.configuredPath))
      if (!samePath(realFile, expected) && !samePath(path.dirname(realFile), realpathLoose(this.allowedDir))) {
        return {
          ok: false,
          error: { code: 'policy.outside_allowed_directory', message: 'Policy file resolves outside the allowed policy directory' },
        }
      }
      const realRoots = this.workspaceRoots().map(root => realpathLoose(root))
      for (const root of realRoots) {
        if (isInsideRoot(root, realFile)) {
          return { ok: false, error: { code: 'policy.path_in_workspace', message: 'Policy path must not be inside a workspace' } }
        }
      }
    }
    return { ok: true }
  }

  private failLoad(error: PolicyHostError, source: 'initial' | 'reload' | 'save', at: number): PolicyLoadFailure {
    this.error = error
    this.errorAt = at
    this.options.onEvent?.({ kind: 'error', at, source, error })
    // On initial failure there is no active policy; on reload/save failure the
    // previously loaded policy remains in effect.
    if (source === 'initial' && this.loadedAt === null) {
      this.policy = null
      this.text = null
      this.hash = null
    }
    return {
      ok: false,
      error,
      activePolicy: this.policy,
      activeHash: this.hash,
    }
  }

  private failSave(error: PolicyHostError, at: number): PolicyLoadFailure {
    return this.failLoad(error, 'save', at)
  }
}
