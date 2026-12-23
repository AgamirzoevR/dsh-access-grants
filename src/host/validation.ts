/**
 * Shared strict validation helpers for host modules and wire boundaries.
 */

import { isControlFree } from '../core/guards.ts'
import { MAX_SESSION_ID_LENGTH } from '../core/limits.ts'

export function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const prototype = Object.getPrototypeOf(value) as unknown
  return prototype === Object.prototype || prototype === null
}

export function hasOnlyFields(obj: Record<string, unknown>, allowed: readonly string[]): boolean {
  const set = new Set(allowed)
  return Object.keys(obj).every(key => set.has(key))
}

export function isValidSessionId(value: unknown): value is string {
  return typeof value === 'string'
    && value.length > 0
    && value.length <= MAX_SESSION_ID_LENGTH
    && isControlFree(value)
}

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

export function errorCodeOf(error: unknown): string {
  if (typeof error !== 'object' || error === null || !('code' in error)) return ''
  const code = (error as { readonly code?: unknown }).code
  return typeof code === 'string' ? code : String(code ?? '')
}
