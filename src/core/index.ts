/**
 * Public interface of the pure core (`src/core/`).
 *
 * The core is intentionally free of Node/DSH imports, I/O, clocks and global
 * mutable state; callers pass validated data and `now` explicitly.
 */

export {
  PATH_LIMITS,
  compileGlob,
  matchesGlob,
  normalizePath,
  type CompiledGlob,
  type GlobResult,
  type PathErrorCode,
  type PathResult,
  type PatternErrorCode,
} from './path.ts'
