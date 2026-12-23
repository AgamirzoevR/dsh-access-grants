/**
 * Duration parsing for grant TTL variants.
 *
 * Durations are strict positive integers with a fixed unit suffix; the upper
 * bound protects state and approval cards from unbounded wall-clock grants.
 */

import { MAX_TTL_MS } from './limits.ts'

export { MAX_TTL_MS }

const DURATION_PATTERN = /^([1-9][0-9]{0,8})(ms|s|m|h|d)$/

const UNIT_MS: Readonly<Record<string, number>> = {
  ms: 1,
  s: 1000,
  m: 60 * 1000,
  h: 60 * 60 * 1000,
  d: 24 * 60 * 60 * 1000,
}

/**
 * Parse a duration such as `15m` or `1h` into milliseconds.
 * @returns milliseconds, or `null` when the value is invalid or over the cap.
 */
export function parseDurationMs(value: unknown): number | null {
  if (typeof value !== 'string') return null
  const match = DURATION_PATTERN.exec(value)
  if (match === null) return null
  const amountText = match[1]
  const unit = match[2]
  if (amountText === undefined || unit === undefined) return null
  const factor = UNIT_MS[unit]
  if (factor === undefined) return null
  const amount = Number(amountText)
  const ms = amount * factor
  if (!Number.isSafeInteger(ms) || ms <= 0 || ms > MAX_TTL_MS) return null
  return ms
}
