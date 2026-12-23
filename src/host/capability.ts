/**
 * Tool-call capability extraction for the host layer.
 *
 * Maps concrete DSH tool names and their typed arguments to the core's
 * semantic capability (`tool`, `effect`, normalized `paths`) without parsing
 * shell commands or guessing tool semantics. Paths inside the session working
 * directory are expressed relative to it so policy patterns such as
 * `src/**` match consistently; paths outside stay absolute.
 */

import { normalizePath, snapshotCapability, type GrantCapability, type ToolEffect } from '../core/index.ts'

export interface CapabilityExtractionSuccess {
  readonly ok: true
  readonly capability: GrantCapability
}

export interface CapabilityExtractionFailure {
  readonly ok: false
  readonly code: 'tool_arguments_invalid' | 'capability_invalid'
  readonly message: string
}

export type CapabilityExtractionResult = CapabilityExtractionSuccess | CapabilityExtractionFailure

export interface ToolCallShape {
  readonly name: string
  readonly arguments: unknown
  readonly cwd?: string
}

interface PathTokenized {
  readonly root: '' | '/' | `${string}:/`
  readonly absolute: boolean
  readonly tokens: readonly string[]
}

function tokenize(raw: string): PathTokenized | { readonly error: string } {
  if (raw.length === 0) return { error: 'Path must not be empty' }
  for (let index = 0; index < raw.length; index += 1) {
    const code = raw.charCodeAt(index)
    if (code < 0x20 || code === 0x7f) return { error: 'Path contains control characters' }
  }
  const replaced = raw.replace(/\\/g, '/')
  let root: '' | '/' | `${string}:/` = ''
  let rest = replaced
  if (replaced.startsWith('/')) {
    root = '/'
    rest = replaced.slice(1)
  } else {
    const drive = /^([A-Za-z]):\//.exec(replaced)
    if (drive !== null && drive[1] !== undefined) {
      root = `${drive[1].toUpperCase()}:/`
      rest = replaced.slice(3)
    }
  }
  const tokens: string[] = []
  for (const segment of rest.split('/')) {
    if (segment === '' || segment === '.') continue
    tokens.push(segment)
  }
  return { root, absolute: root !== '', tokens }
}

function applyTokens(
  baseSegments: readonly string[],
  tokens: readonly string[],
): { readonly ok: true; readonly segments: string[] } | { readonly ok: false; readonly error: string } {
  const segments = [...baseSegments]
  for (const token of tokens) {
    if (token === '..') {
      if (segments.length === 0) return { ok: false, error: 'Path escapes above its root' }
      segments.pop()
      continue
    }
    segments.push(token)
  }
  return { ok: true, segments }
}

function formatPath(root: '' | '/' | `${string}:/`, segments: readonly string[]): string {
  if (root === '') return segments.length === 0 ? '.' : segments.join('/')
  return `${root}${segments.join('/')}`
}

function parseNormalizedAbsolute(value: string): { readonly root: '/' | `${string}:/`; readonly segments: readonly string[] } | null {
  const normalized = normalizePath(value)
  if (!normalized.ok) return null
  if (normalized.path.startsWith('/')) {
    const rest = normalized.path.slice(1)
    return { root: '/', segments: rest === '' ? [] : rest.split('/') }
  }
  const drive = /^([A-Za-z]):\/(.*)$/.exec(normalized.path)
  if (drive === null || drive[1] === undefined || drive[2] === undefined) return null
  return {
    root: `${drive[1].toUpperCase()}:/`,
    segments: drive[2] === '' ? [] : drive[2].split('/'),
  }
}

function sameSegment(first: string, second: string): boolean {
  return process.platform === 'win32' ? first.toLowerCase() === second.toLowerCase() : first === second
}

function relativizeInsideCwd(
  targetRoot: '/' | `${string}:/`,
  targetSegments: readonly string[],
  cwdRoot: '/' | `${string}:/`,
  cwdSegments: readonly string[],
): string | null {
  if (targetRoot !== cwdRoot && !(process.platform === 'win32' && targetRoot.toLowerCase() === cwdRoot.toLowerCase())) {
    return null
  }
  if (targetSegments.length < cwdSegments.length) return null
  for (let index = 0; index < cwdSegments.length; index += 1) {
    const target = targetSegments[index]
    const cwd = cwdSegments[index]
    if (target === undefined || cwd === undefined || !sameSegment(target, cwd)) return null
  }
  const relativeSegments = targetSegments.slice(cwdSegments.length)
  return relativeSegments.length === 0 ? '.' : relativeSegments.join('/')
}

/**
 * Canonicalize one tool path against an optional session working directory.
 * Relative paths that stay inside the workspace become workspace-relative;
 * paths outside stay absolute; invalid or escaping paths fail closed.
 */
export function canonicalizeToolPath(raw: string, cwd?: string): { readonly ok: true; readonly path: string } | { readonly ok: false; readonly error: string } {
  const parsed = tokenize(raw)
  if ('error' in parsed) return { ok: false, error: parsed.error }

  if (!parsed.absolute) {
    if (cwd === undefined || cwd.length === 0) {
      const normalized = normalizePath(raw)
      if (!normalized.ok) return { ok: false, error: normalized.message }
      return { ok: true, path: normalized.path }
    }
    const cwdNormalized = normalizePath(cwd)
    if (!cwdNormalized.ok) return { ok: false, error: `Invalid session working directory: ${cwdNormalized.message}` }
    const cwdAbsolute = parseNormalizedAbsolute(cwdNormalized.path)
    if (cwdAbsolute === null) return { ok: false, error: 'Session working directory must be absolute' }
    const resolved = applyTokens(cwdAbsolute.segments, parsed.tokens)
    if (!resolved.ok) return { ok: false, error: resolved.error }
    const relative = relativizeInsideCwd(cwdAbsolute.root, resolved.segments, cwdAbsolute.root, cwdAbsolute.segments)
    if (relative !== null) return { ok: true, path: relative }
    const absolute = formatPath(cwdAbsolute.root, resolved.segments)
    const normalized = normalizePath(absolute)
    if (!normalized.ok) return { ok: false, error: normalized.message }
    return { ok: true, path: normalized.path }
  }

  const targetNormalized = normalizePath(raw)
  if (!targetNormalized.ok) return { ok: false, error: targetNormalized.message }
  const targetAbsolute = parseNormalizedAbsolute(targetNormalized.path)
  if (targetAbsolute === null) return { ok: false, error: 'Invalid absolute path' }
  if (cwd !== undefined && cwd.length > 0) {
    const cwdNormalized = normalizePath(cwd)
    if (cwdNormalized.ok) {
      const cwdAbsolute = parseNormalizedAbsolute(cwdNormalized.path)
      if (cwdAbsolute !== null) {
        const relative = relativizeInsideCwd(
          targetAbsolute.root,
          targetAbsolute.segments,
          cwdAbsolute.root,
          cwdAbsolute.segments,
        )
        if (relative !== null) return { ok: true, path: relative }
      }
    }
  }
  return { ok: true, path: targetNormalized.path }
}

interface KnownToolSpec {
  readonly effect: ToolEffect
  readonly kind: 'file' | 'search' | 'patch' | 'opaque'
}

const KNOWN_TOOLS: Readonly<Record<string, KnownToolSpec>> = {
  read: { effect: 'read', kind: 'file' },
  read_image: { effect: 'read', kind: 'file' },
  write: { effect: 'write', kind: 'file' },
  edit: { effect: 'write', kind: 'file' },
  apply_patch: { effect: 'write', kind: 'patch' },
  glob: { effect: 'read', kind: 'search' },
  grep: { effect: 'read', kind: 'search' },
  bash: { effect: 'execute', kind: 'opaque' },
  web_search: { effect: 'network', kind: 'opaque' },
  web_fetch: { effect: 'network', kind: 'opaque' },
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function fail(code: CapabilityExtractionFailure['code'], message: string): CapabilityExtractionFailure {
  return { ok: false, code, message }
}

function pathsFromStrings(values: readonly unknown[], cwd: string | undefined): { readonly ok: true; readonly paths: string[] } | { readonly ok: false; readonly message: string } {
  const paths: string[] = []
  for (const value of values) {
    if (typeof value !== 'string' || value.length === 0) {
      return { ok: false, message: 'Path argument must be a non-empty string' }
    }
    const canonical = canonicalizeToolPath(value, cwd)
    if (!canonical.ok) return { ok: false, message: canonical.error }
    paths.push(canonical.path)
  }
  return { ok: true, paths }
}

function parsePatchPaths(input: string, cwd: string | undefined): { readonly ok: true; readonly paths: string[] } | { readonly ok: false; readonly message: string } {
  const found: string[] = []
  for (const line of input.split('\n')) {
    const trimmed = line.endsWith('\r') ? line.slice(0, -1) : line
    const prefixes = ['*** Add File: ', '*** Update File: ', '*** Delete File: ', '*** Move to: ']
    for (const prefix of prefixes) {
      if (trimmed.startsWith(prefix)) {
        const value = trimmed.slice(prefix.length).trim()
        if (value.length > 0) found.push(value)
        break
      }
    }
  }
  if (found.length === 0) return { ok: true, paths: [] }
  return pathsFromStrings(found, cwd)
}

function extractPathCandidates(args: Record<string, unknown>): readonly unknown[] {
  const candidates: unknown[] = []
  for (const key of ['file_path', 'filePath', 'path']) {
    if (typeof args[key] === 'string') candidates.push(args[key])
  }
  const list = args.paths
  if (Array.isArray(list)) {
    for (const item of list) candidates.push(item)
  } else if (typeof list === 'string') {
    candidates.push(list)
  }
  return candidates
}

/**
 * Extract the semantic capability of one tool call. Unknown tools get effect
 * `unknown` and only their explicitly named common path arguments; opaque
 * tools (`bash`, web tools) never parse command text.
 */
export function extractCapability(call: ToolCallShape): CapabilityExtractionResult {
  const cwd = typeof call.cwd === 'string' && call.cwd.length > 0 ? call.cwd : undefined
  const spec = KNOWN_TOOLS[call.name]
  let effect: ToolEffect
  let rawPaths: { readonly ok: true; readonly paths: string[] } | { readonly ok: false; readonly message: string }

  if (spec === undefined) {
    effect = 'unknown'
    if (!isRecord(call.arguments)) {
      rawPaths = { ok: true, paths: [] }
    } else {
      rawPaths = pathsFromStrings(extractPathCandidates(call.arguments), cwd)
    }
  } else {
    effect = spec.effect
    if (spec.kind === 'opaque') {
      rawPaths = { ok: true, paths: [] }
    } else {
      if (!isRecord(call.arguments)) {
        return fail('tool_arguments_invalid', `Tool "${call.name}" arguments must be an object`)
      }
      const args = call.arguments
      if (spec.kind === 'file') {
        if (typeof args.file_path !== 'string' || args.file_path.length === 0) {
          return fail('tool_arguments_invalid', `Tool "${call.name}" requires a non-empty file_path`)
        }
        rawPaths = pathsFromStrings([args.file_path], cwd)
      } else if (spec.kind === 'search') {
        if (Object.hasOwn(args, 'path') && args.path !== undefined) {
          if (typeof args.path !== 'string' || args.path.length === 0) {
            return fail('tool_arguments_invalid', `Tool "${call.name}" path must be a non-empty string`)
          }
          rawPaths = pathsFromStrings([args.path], cwd)
        } else {
          rawPaths = pathsFromStrings([cwd ?? '.'], cwd)
        }
      } else {
        if (typeof args.input !== 'string') {
          return fail('tool_arguments_invalid', 'Tool "apply_patch" requires a string input')
        }
        rawPaths = parsePatchPaths(args.input, cwd)
      }
    }
  }

  if (!rawPaths.ok) return fail('tool_arguments_invalid', rawPaths.message)
  const snapshot = snapshotCapability({
    tool: call.name,
    effect,
    paths: rawPaths.paths,
  })
  if (!snapshot.ok) return fail('capability_invalid', snapshot.message)
  return { ok: true, capability: snapshot.capability }
}
