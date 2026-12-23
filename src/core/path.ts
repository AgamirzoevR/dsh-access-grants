/**
 * Pure path normalization and safe glob matching for the core.
 *
 * No regular expressions are used for matching: patterns compile into path
 * segments, `*`/`?` match within one segment with an iterative two-pointer
 * scan, and `**` matches whole segments via dynamic programming. Complexity is
 * bounded by the explicit path/pattern limits below.
 */

import { MAX_PATH_LENGTH, MAX_PATH_SEGMENTS, MAX_PATTERN_LENGTH } from './limits.ts'

export const PATH_LIMITS = {
  maxPathLength: MAX_PATH_LENGTH,
  maxPathSegments: MAX_PATH_SEGMENTS,
  maxPatternLength: MAX_PATTERN_LENGTH,
} as const

export type PathErrorCode =
  | 'path.not_string'
  | 'path.empty'
  | 'path.too_long'
  | 'path.invalid_char'
  | 'path.parent_escape'

export type PathResult =
  | { readonly ok: true; readonly path: string }
  | { readonly ok: false; readonly code: PathErrorCode; readonly message: string }

export type PatternErrorCode =
  | 'pattern.not_string'
  | 'pattern.empty'
  | 'pattern.too_long'
  | 'pattern.invalid_char'
  | 'pattern.parent_segment'
  | 'pattern.invalid_wildcard'

export interface CompiledGlob {
  /** Normalized pattern text. */
  readonly source: string
  /** Match a raw or normalized path; invalid paths fail closed. */
  matches(path: string): boolean
}

export type GlobResult =
  | { readonly ok: true; readonly source: string; readonly glob: CompiledGlob }
  | { readonly ok: false; readonly code: PatternErrorCode; readonly message: string }

interface SplitPath {
  readonly root: '' | '/' | `${string}:/`
  readonly segments: readonly string[]
}

function hasInvalidChar(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if (code < 0x20 || code === 0x7f) return true
  }
  return false
}

function splitRoot(value: string): { readonly root: '' | '/' | `${string}:/`; readonly rest: string } {
  if (value.startsWith('/')) return { root: '/', rest: value.slice(1) }
  const drive = /^([A-Za-z]):\//.exec(value)
  if (drive !== null && drive[1] !== undefined) {
    return { root: `${drive[1].toUpperCase()}:/`, rest: value.slice(3) }
  }
  return { root: '', rest: value }
}

function splitNormalizedPath(normalized: string): SplitPath {
  if (normalized === '.') return { root: '', segments: [] }
  const { root, rest } = splitRoot(normalized)
  if (rest === '') return { root, segments: [] }
  return { root, segments: rest.split('/') }
}

/**
 * Normalize a concrete path lexically.
 *
 * Backslashes become `/`, duplicate slashes and `.` segments are removed,
 * `..` pops the previous segment and is rejected when it would escape above
 * the root of the path.
 */
export function normalizePath(raw: unknown): PathResult {
  if (typeof raw !== 'string') {
    return { ok: false, code: 'path.not_string', message: 'Path must be a string' }
  }
  if (raw.length === 0) {
    return { ok: false, code: 'path.empty', message: 'Path must not be empty' }
  }
  if (raw.length > PATH_LIMITS.maxPathLength * 2) {
    return { ok: false, code: 'path.too_long', message: `Path exceeds ${PATH_LIMITS.maxPathLength} characters` }
  }
  if (hasInvalidChar(raw)) {
    return { ok: false, code: 'path.invalid_char', message: 'Path contains control characters' }
  }

  const replaced = raw.replace(/\\/g, '/')
  const { root, rest } = splitRoot(replaced)
  const segments: string[] = []
  for (const segment of rest.split('/')) {
    if (segment === '' || segment === '.') continue
    if (segment === '..') {
      if (segments.length === 0) {
        return { ok: false, code: 'path.parent_escape', message: 'Path escapes above its root' }
      }
      segments.pop()
      continue
    }
    segments.push(segment)
    if (segments.length > PATH_LIMITS.maxPathSegments) {
      return {
        ok: false,
        code: 'path.too_long',
        message: `Path exceeds ${PATH_LIMITS.maxPathSegments} segments`,
      }
    }
  }

  const path = root === '' ? (segments.length === 0 ? '.' : segments.join('/')) : `${root}${segments.join('/')}`
  if (path.length > PATH_LIMITS.maxPathLength) {
    return { ok: false, code: 'path.too_long', message: `Path exceeds ${PATH_LIMITS.maxPathLength} characters` }
  }
  return { ok: true, path }
}

interface CompiledPattern {
  readonly source: string
  readonly root: '' | '/' | `${string}:/`
  readonly segments: readonly string[]
}

function compilePattern(raw: unknown): { readonly ok: true; readonly pattern: CompiledPattern } | { readonly ok: false; readonly code: PatternErrorCode; readonly message: string } {
  if (typeof raw !== 'string') {
    return { ok: false, code: 'pattern.not_string', message: 'Path pattern must be a string' }
  }
  if (raw.length === 0) {
    return { ok: false, code: 'pattern.empty', message: 'Path pattern must not be empty' }
  }
  if (raw.length > PATH_LIMITS.maxPatternLength) {
    return { ok: false, code: 'pattern.too_long', message: `Path pattern exceeds ${PATH_LIMITS.maxPatternLength} characters` }
  }
  if (hasInvalidChar(raw)) {
    return { ok: false, code: 'pattern.invalid_char', message: 'Path pattern contains control characters' }
  }

  const replaced = raw.replace(/\\/g, '/')
  const { root, rest } = splitRoot(replaced)
  const segments: string[] = []
  for (const segment of rest.split('/')) {
    if (segment === '' || segment === '.') continue
    if (segment === '..') {
      return { ok: false, code: 'pattern.parent_segment', message: 'Path pattern must not contain ".." segments' }
    }
    if (segment.includes('**') && segment !== '**') {
      return {
        ok: false,
        code: 'pattern.invalid_wildcard',
        message: '"**" must be a whole path segment in a pattern',
      }
    }
    segments.push(segment)
    if (segments.length > PATH_LIMITS.maxPathSegments) {
      return { ok: false, code: 'pattern.too_long', message: `Path pattern exceeds ${PATH_LIMITS.maxPathSegments} segments` }
    }
  }

  if (root === '' && segments.length === 0) {
    return { ok: false, code: 'pattern.empty', message: 'Path pattern must not be empty' }
  }

  const source = root === '' ? segments.join('/') : `${root}${segments.join('/')}`
  if (source.length > PATH_LIMITS.maxPatternLength) {
    return { ok: false, code: 'pattern.too_long', message: `Path pattern exceeds ${PATH_LIMITS.maxPatternLength} characters` }
  }
  return { ok: true, pattern: { source, root, segments } }
}

function matchSegment(pattern: string, value: string): boolean {
  let patternIndex = 0
  let valueIndex = 0
  let starIndex = -1
  let starValueIndex = 0

  while (valueIndex < value.length) {
    const patternChar = pattern[patternIndex]
    const valueChar = value[valueIndex]
    if (patternIndex < pattern.length && (patternChar === '?' || patternChar === valueChar)) {
      patternIndex += 1
      valueIndex += 1
    } else if (patternChar === '*') {
      starIndex = patternIndex
      starValueIndex = valueIndex
      patternIndex += 1
    } else if (starIndex >= 0) {
      patternIndex = starIndex + 1
      starValueIndex += 1
      valueIndex = starValueIndex
    } else {
      return false
    }
  }

  while (patternIndex < pattern.length && pattern[patternIndex] === '*') {
    patternIndex += 1
  }
  return patternIndex === pattern.length
}

function matchSegments(patternSegments: readonly string[], pathSegments: readonly string[]): boolean {
  const rows = patternSegments.length + 1
  const cols = pathSegments.length + 1
  const dp: boolean[][] = Array.from({ length: rows }, () => new Array<boolean>(cols).fill(false))
  const firstRow = dp[0]
  if (firstRow === undefined) return false
  firstRow[0] = true

  for (let row = 1; row < rows; row += 1) {
    const patternSegment = patternSegments[row - 1]
    const currentRow = dp[row]
    const previousRow = dp[row - 1]
    if (currentRow === undefined || previousRow === undefined || patternSegment === undefined) return false

    if (patternSegment === '**') {
      currentRow[0] = previousRow[0] === true
      for (let column = 1; column < cols; column += 1) {
        currentRow[column] = previousRow[column] === true || currentRow[column - 1] === true
      }
    } else {
      for (let column = 1; column < cols; column += 1) {
        const pathSegment = pathSegments[column - 1]
        if (pathSegment === undefined) continue
        currentRow[column] = previousRow[column - 1] === true && matchSegment(patternSegment, pathSegment)
      }
    }
  }

  return dp[rows - 1]?.[cols - 1] === true
}

/**
 * Compile a validated glob pattern into a safe matcher.
 */
export function compileGlob(raw: unknown): GlobResult {
  const compiled = compilePattern(raw)
  if (!compiled.ok) return compiled
  const { pattern } = compiled

  const glob: CompiledGlob = {
    source: pattern.source,
    matches(path: string): boolean {
      const normalized = normalizePath(path)
      if (!normalized.ok) return false
      const target = splitNormalizedPath(normalized.path)
      if (pattern.root !== '' && target.root !== pattern.root) return false
      return matchSegments(pattern.segments, target.segments)
    },
  }

  return { ok: true, source: pattern.source, glob }
}

/**
 * Convenience matcher: compile and match in one call, failing closed.
 */
export function matchesGlob(pattern: string, path: string): boolean {
  const compiled = compileGlob(pattern)
  if (!compiled.ok) return false
  return compiled.glob.matches(path)
}
