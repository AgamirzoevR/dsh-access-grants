/**
 * Small shared guards for strict validation inside the pure core.
 */

export type PlainObject = Record<string, unknown>

export function isPlainObject(value: unknown): value is PlainObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function hasValue(obj: PlainObject, key: string): boolean {
  return Object.hasOwn(obj, key) && obj[key] !== undefined
}

export function actualType(value: unknown): string {
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  return typeof value
}

export function preview(value: unknown): string {
  let text: string
  if (typeof value === 'string') text = value
  else if (typeof value === 'number' || typeof value === 'boolean' || value === null) text = String(value)
  else text = actualType(value)
  return text.length > 64 ? `${text.slice(0, 61)}...` : text
}

export function isControlFree(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if (code < 0x20 || code === 0x7f) return false
  }
  return true
}
