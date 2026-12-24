/**
 * Host path resolution for path-bearing tool capabilities (feature 02).
 *
 * The pure core evaluates capabilities on their lexical paths. This module
 * resolves every path to both its lexical and canonical (realpath) form before
 * evaluation so symlinks/junctions cannot redirect a path outside the policy
 * match. It is deliberately read-only: it inspects metadata with `lstat` and
 * creates canonical paths with `realpath`, never opening or reading files.
 *
 * Contract and decisions:
 * - `capability` is returned as the original lexical capability; `paths`
 *   preserves its order and each entry carries `lexicalPath` as received.
 *   Core-snapshotted capabilities already contain normalized paths; raw
 *   lexical forms are normalized before filesystem resolution. Like
 *   `canonicalizeToolPath`/`extractCapability`, lexical `..` segments are
 *   collapsed before links are followed, so callers must not use this helper
 *   as raw OS-path resolution for unnormalized tool arguments containing both
 *   links and `..`.
 * - `lexicalAbsolute` normalizes the capability path against the optional
 *   session working directory. An absent or empty `cwd` is treated as no
 *   `cwd`: relative paths fail closed, absolute paths resolve with
 *   `realCwd: null`.
 * - A non-empty supplied `cwd` must be absolute and resolvable via realpath;
 *   an invalid or unavailable `cwd` fails closed even for absolute targets,
 *   because `differs`/matching-form containment depends on `realCwd`.
 * - Existing targets (files, directories, links) are resolved with `lstat`
 *   followed by `realpath`; a broken link, symlink loop, permission or other
 *   filesystem error fails closed with `path_resolution_failed`.
 * - A missing target is allowed only as a not-yet-created tail under the
 *   nearest existing directory ancestor. That ancestor is resolved with
 *   `lstat` + `realpath` (so symlink/junction ancestors are followed and
 *   broken/looping ancestors fail closed); the missing tail is appended
 *   lexically without following references. `exists` is `false` for such a
 *   tail and `true` for every existing target.
 * - `realPath` is expressed relative to `realCwd` when `realAbsolute` lies
 *   inside it (case-insensitive comparison on Windows), otherwise it is the
 *   canonical absolute path. `realCapability` keeps `tool`/`effect` and uses
 *   normalized, deduplicated and sorted `realPath` values like
 *   `snapshotCapability`.
 * - `changed` is true when `realPath !== lexicalPath` or
 *   `realAbsolute !== lexicalAbsolute`; `differs` is true when any path
 *   changed.
 * - A pathless capability returns `ok: true` without touching the filesystem
 *   (`realCwd: null`, `differs: false`).
 * - `pathIndex` in failures is the index in the original
 *   `capability.paths` array.
 * - On Windows, only drive-rooted paths (`X:/...`) are accepted as absolute.
 *   UNC/extended-prefix, drive-relative (`C:foo`) and drive-less root-relative
 *   paths (`/foo`, `\foo`) are rejected fail closed because they are ambiguous
 *   or have no root representation in the core's policy path model.
 */

import { lstatSync, realpathSync } from 'node:fs'
import {
  GRANT_LIMITS,
  PATH_LIMITS,
  normalizePath,
  snapshotCapability,
  type GrantCapability,
} from '../core/index.ts'
import { canonicalizeToolPath } from './capability.ts'
import { errorCodeOf, hasOnlyFields, isPlainRecord } from './validation.ts'

const IS_WINDOWS = process.platform === 'win32'

export interface ResolvedCapabilityPath {
  /** Path string from the capability (relative or absolute, as passed). */
  readonly lexicalPath: string
  /** Absolute lexical form normalized against the session cwd. */
  readonly lexicalAbsolute: string
  /** Matching form relative to realCwd when inside it, otherwise absolute. */
  readonly realPath: string
  /** Canonical absolute path from realpath (missing tail appended lexically). */
  readonly realAbsolute: string
  /** Whether realPath/realAbsolute differ from their lexical forms. */
  readonly changed: boolean
  /** False only for a not-yet-created tail under an existing directory. */
  readonly exists: boolean
}

export interface ResolvedCapabilityPaths {
  readonly ok: true
  /** Original lexical capability. */
  readonly capability: GrantCapability
  /** Same tool/effect with normalized, sorted, deduplicated real paths. */
  readonly realCapability: GrantCapability
  readonly paths: readonly ResolvedCapabilityPath[]
  readonly realCwd: string | null
  readonly differs: boolean
}

export type PathResolutionResult =
  | ResolvedCapabilityPaths
  | {
    readonly ok: false
    readonly code: 'path_resolution_failed'
    readonly message: string
    readonly pathIndex?: number
  }

type AbsoluteRoot = '/' | `${string}:/`

interface ParsedAbsolutePath {
  readonly root: AbsoluteRoot
  readonly segments: readonly string[]
}

interface CwdState {
  readonly normalized: string
  readonly real: string
}

type TargetResolution =
  | { readonly ok: true; readonly realAbsolute: string; readonly exists: boolean }
  | { readonly ok: false; readonly message: string }

function pathFailure(message: string, pathIndex?: number): PathResolutionResult {
  if (pathIndex === undefined) {
    return { ok: false, code: 'path_resolution_failed', message }
  }
  return { ok: false, code: 'path_resolution_failed', message, pathIndex }
}

function parseAbsoluteNormalized(value: string): ParsedAbsolutePath | null {
  if (value.startsWith('/')) {
    const rest = value.slice(1)
    return { root: '/', segments: rest === '' ? [] : rest.split('/') }
  }
  const drive = /^([A-Za-z]):\/(.*)$/.exec(value)
  if (drive === null || drive[1] === undefined || drive[2] === undefined) return null
  return {
    root: `${drive[1].toUpperCase()}:/`,
    segments: drive[2] === '' ? [] : drive[2].split('/'),
  }
}

function parseSupportedAbsolute(value: string): ParsedAbsolutePath | null {
  const parsed = parseAbsoluteNormalized(value)
  if (parsed === null) return null
  if (IS_WINDOWS) {
    return parsed.root === '/' ? null : parsed
  }
  return parsed.root === '/' ? parsed : null
}

function formatAbsolute(root: AbsoluteRoot, segments: readonly string[]): string {
  if (root === '/') return segments.length === 0 ? '/' : `/${segments.join('/')}`
  return `${root}${segments.join('/')}`
}

function isUnsupportedUnc(raw: string): boolean {
  return IS_WINDOWS && (raw.startsWith('\\\\') || raw.startsWith('//'))
}

function isAmbiguousWindowsPath(raw: string): boolean {
  if (!IS_WINDOWS) return false
  if (/^[A-Za-z]:(?![\\/])/.test(raw)) return true
  return raw.startsWith('\\') && !raw.startsWith('\\\\')
}

function isRawAbsolute(raw: string): boolean {
  const replaced = raw.replace(/\\/g, '/')
  return replaced.startsWith('/') || /^[A-Za-z]:\//.test(replaced)
}

function normalizeRealPath(target: string): { readonly ok: true; readonly path: string } | { readonly ok: false; readonly message: string } {
  let real: string
  try {
    real = realpathSync.native(target)
  } catch (error: unknown) {
    const code = errorCodeOf(error)
    return { ok: false, message: code === '' ? 'realpath failed' : `realpath failed (${code})` }
  }

  let value = real
  if (IS_WINDOWS) {
    if (value.startsWith('\\\\?\\UNC\\') || value.startsWith('//?/UNC/')) {
      return { ok: false, message: 'UNC real paths are not supported' }
    }
    if (value.startsWith('\\\\?\\')) value = value.slice(4)
    if (value.startsWith('\\\\') || value.startsWith('//')) {
      return { ok: false, message: 'UNC real paths are not supported' }
    }
  }

  const normalized = normalizePath(value)
  if (!normalized.ok) {
    return { ok: false, message: `real path is invalid: ${normalized.message}` }
  }
  if (parseSupportedAbsolute(normalized.path) === null) {
    return { ok: false, message: 'real path must be absolute' }
  }
  return { ok: true, path: normalized.path }
}

function resolveMissingTail(lexicalAbsolute: string): TargetResolution {
  const parsed = parseSupportedAbsolute(lexicalAbsolute)
  if (parsed === null) return { ok: false, message: 'Path must be absolute' }

  const current = [...parsed.segments]
  const tail: string[] = []
  while (current.length > 0) {
    const segment = current.pop()
    if (segment === undefined) break
    tail.push(segment)
    const ancestor = formatAbsolute(parsed.root, current)

    let ancestorExists = true
    try {
      lstatSync(ancestor)
    } catch (error: unknown) {
      const code = errorCodeOf(error)
      if (code === 'ENOENT') {
        ancestorExists = false
      } else {
        return { ok: false, message: `Cannot inspect parent path${code === '' ? '' : ` (${code})`}` }
      }
    }
    if (!ancestorExists) continue

    const realAncestor = normalizeRealPath(ancestor)
    if (!realAncestor.ok) {
      return { ok: false, message: `Cannot resolve parent real path: ${realAncestor.message}` }
    }
    try {
      if (!lstatSync(realAncestor.path).isDirectory()) {
        return { ok: false, message: 'Nearest existing parent is not a directory' }
      }
    } catch (error: unknown) {
      const code = errorCodeOf(error)
      return { ok: false, message: `Cannot inspect resolved parent path${code === '' ? '' : ` (${code})`}` }
    }

    const realParsed = parseAbsoluteNormalized(realAncestor.path)
    if (realParsed === null) {
      return { ok: false, message: 'Resolved parent path must be absolute' }
    }
    const combined = normalizePath(formatAbsolute(realParsed.root, [...realParsed.segments, ...tail.reverse()]))
    if (!combined.ok) {
      return { ok: false, message: `Resolved path is invalid: ${combined.message}` }
    }
    if (parseSupportedAbsolute(combined.path) === null) {
      return { ok: false, message: 'Resolved path must be absolute' }
    }
    return { ok: true, realAbsolute: combined.path, exists: false }
  }
  return { ok: false, message: 'No existing parent directory' }
}

function resolveTarget(lexicalAbsolute: string): TargetResolution {
  try {
    lstatSync(lexicalAbsolute)
  } catch (error: unknown) {
    const code = errorCodeOf(error)
    if (code === 'ENOENT') return resolveMissingTail(lexicalAbsolute)
    return { ok: false, message: `Cannot inspect path${code === '' ? '' : ` (${code})`}` }
  }

  const real = normalizeRealPath(lexicalAbsolute)
  if (!real.ok) return { ok: false, message: `Cannot resolve real path: ${real.message}` }
  return { ok: true, realAbsolute: real.path, exists: true }
}

function resolveLexicalAbsolute(
  rawPath: string,
  cwdState: CwdState | undefined,
): { readonly ok: true; readonly path: string } | { readonly ok: false; readonly message: string } {
  if (rawPath.length === 0) return { ok: false, message: 'Path must not be empty' }
  if (rawPath.length > PATH_LIMITS.maxPathLength * 2) {
    return { ok: false, message: `Path exceeds ${String(PATH_LIMITS.maxPathLength)} characters` }
  }
  if (isUnsupportedUnc(rawPath)) return { ok: false, message: 'UNC paths are not supported' }
  if (isAmbiguousWindowsPath(rawPath)) {
    return { ok: false, message: 'Ambiguous Windows path form is not supported' }
  }

  if (!isRawAbsolute(rawPath)) {
    if (cwdState === undefined) {
      return { ok: false, message: 'Relative path requires a session working directory' }
    }
    const canonical = canonicalizeToolPath(rawPath, cwdState.normalized)
    if (!canonical.ok) return { ok: false, message: `Invalid path: ${canonical.error}` }
    if (parseSupportedAbsolute(canonical.path) !== null) {
      return { ok: true, path: canonical.path }
    }
    const relativeNormalized = normalizePath(canonical.path)
    if (!relativeNormalized.ok) {
      return { ok: false, message: `Invalid path: ${relativeNormalized.message}` }
    }
    const joinedRaw = relativeNormalized.path === '.'
      ? cwdState.normalized
      : cwdState.normalized.endsWith('/')
        ? `${cwdState.normalized}${relativeNormalized.path}`
        : `${cwdState.normalized}/${relativeNormalized.path}`
    const joined = normalizePath(joinedRaw)
    if (!joined.ok) return { ok: false, message: `Invalid path: ${joined.message}` }
    if (parseSupportedAbsolute(joined.path) === null) {
      return { ok: false, message: 'Resolved path must be absolute' }
    }
    return { ok: true, path: joined.path }
  }

  const normalized = normalizePath(rawPath)
  if (!normalized.ok) return { ok: false, message: `Invalid path: ${normalized.message}` }
  if (parseSupportedAbsolute(normalized.path) === null) {
    return { ok: false, message: 'Path must be an absolute drive path' }
  }
  return { ok: true, path: normalized.path }
}

function matchingRealPath(realAbsolute: string, realCwd: string | undefined): string {
  if (realCwd === undefined) return realAbsolute
  const canonical = canonicalizeToolPath(realAbsolute, realCwd)
  return canonical.ok ? canonical.path : realAbsolute
}

/**
 * Resolve a capability's paths to lexical and canonical forms, failing closed
 * on any uncertainty. See the module-level JSDoc for the full contract.
 */
export function resolveCapabilityPaths(capability: GrantCapability, cwd: string | undefined): PathResolutionResult {
  const lexicalCapability = capability
  try {
    if (!isPlainRecord(capability)) return pathFailure('Capability must be an object')
    if (!hasOnlyFields(capability, ['tool', 'effect', 'paths'])) {
      return pathFailure('Capability has unknown fields')
    }
    const base = snapshotCapability({
      tool: capability.tool,
      effect: capability.effect,
      paths: [],
    })
    if (!base.ok) return pathFailure(`Invalid capability: ${base.message}`)

    const rawPaths: unknown = capability.paths
    if (!Array.isArray(rawPaths)) return pathFailure('Capability paths must be an array')
    if (rawPaths.length > GRANT_LIMITS.maxPaths) {
      return pathFailure(`Capability exceeds ${String(GRANT_LIMITS.maxPaths)} paths`)
    }
    const lexicalPaths: string[] = []
    for (let index = 0; index < rawPaths.length; index += 1) {
      const item = rawPaths[index]
      if (typeof item !== 'string') {
        return pathFailure('Capability path must be a string', index)
      }
      lexicalPaths.push(item)
    }
    if (lexicalPaths.length === 0) {
      return {
        ok: true,
        capability: lexicalCapability,
        realCapability: { tool: base.capability.tool, effect: base.capability.effect, paths: [] },
        paths: [],
        realCwd: null,
        differs: false,
      }
    }

    if (cwd !== undefined && typeof cwd !== 'string') {
      return pathFailure('Session working directory must be a string')
    }
    let cwdState: CwdState | undefined
    if (typeof cwd === 'string' && cwd.length > 0) {
      if (isUnsupportedUnc(cwd)) return pathFailure('UNC paths are not supported')
      if (isAmbiguousWindowsPath(cwd)) {
        return pathFailure('Ambiguous Windows path form is not supported')
      }
      const normalized = normalizePath(cwd)
      if (!normalized.ok) {
        return pathFailure(`Invalid session working directory: ${normalized.message}`)
      }
      const parsed = parseSupportedAbsolute(normalized.path)
      if (parsed === null) {
        return pathFailure('Session working directory must be an absolute drive path')
      }
      const real = normalizeRealPath(normalized.path)
      if (!real.ok) {
        return pathFailure(`Cannot resolve session working directory: ${real.message}`)
      }
      cwdState = { normalized: normalized.path, real: real.path }
    }

    const resolvedPaths: ResolvedCapabilityPath[] = []
    for (let index = 0; index < lexicalPaths.length; index += 1) {
      const rawPath = lexicalPaths[index]
      if (typeof rawPath !== 'string') {
        return pathFailure('Capability path must be a string', index)
      }
      const lexical = resolveLexicalAbsolute(rawPath, cwdState)
      if (!lexical.ok) return pathFailure(lexical.message, index)
      const target = resolveTarget(lexical.path)
      if (!target.ok) return pathFailure(target.message, index)

      const realPath = matchingRealPath(target.realAbsolute, cwdState?.real)
      const changed = realPath !== rawPath || target.realAbsolute !== lexical.path
      resolvedPaths.push({
        lexicalPath: rawPath,
        lexicalAbsolute: lexical.path,
        realPath,
        realAbsolute: target.realAbsolute,
        changed,
        exists: target.exists,
      })
    }

    const realSnapshot = snapshotCapability({
      tool: base.capability.tool,
      effect: base.capability.effect,
      paths: resolvedPaths.map(item => item.realPath),
    })
    if (!realSnapshot.ok) {
      return pathFailure(`Resolved capability is invalid: ${realSnapshot.message}`)
    }

    return {
      ok: true,
      capability: lexicalCapability,
      realCapability: realSnapshot.capability,
      paths: resolvedPaths,
      realCwd: cwdState?.real ?? null,
      differs: resolvedPaths.some(item => item.changed),
    }
  } catch {
    return pathFailure('Path resolution failed unexpectedly')
  }
}
