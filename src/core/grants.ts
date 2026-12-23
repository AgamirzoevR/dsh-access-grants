/**
 * Pure grant logic: capability snapshots, strict grant shape validation,
 * "not wider than rule" checks, wall-clock TTL/uses, revocation and coverage.
 *
 * No state is mutated here: callers receive new grant objects and persist
 * them atomically in the host layer (Stage 2).
 */

import { parseDurationMs } from './duration.ts'
import { matchesGlob, normalizePath } from './path.ts'
import { isValidRuleId, isValidTenantId, isValidToolName } from './policy.ts'
import { matchesRuleCapability } from './rules.ts'
import type {
  AgentSubject,
  Grant,
  GrantCapability,
  GrantScope,
  GrantSource,
  GrantStatus,
  PolicyRule,
  ToolEffect,
} from './types.ts'

export const GRANT_LIMITS = {
  maxIdLength: 128,
  maxTenantIdLength: 128,
  maxSessionIdLength: 256,
  maxRuleIdLength: 64,
  maxPolicyHashLength: 256,
  maxIssuedByLength: 128,
  maxPaths: 64,
  maxUses: 1_000_000,
  maxRevokeReasonLength: 256,
} as const

const GRANT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/
const TOOL_EFFECTS: ReadonlySet<string> = new Set(['read', 'write', 'delete', 'execute', 'network', 'unknown'])
const GRANT_SOURCES: ReadonlySet<string> = new Set(['approval', 'admin', 'policy'])
const GRANT_SCOPES: ReadonlySet<string> = new Set(['call', 'rule'])

const GRANT_FIELDS: ReadonlySet<string> = new Set([
  'id',
  'tenantId',
  'sessionId',
  'ruleId',
  'policyHash',
  'scope',
  'capability',
  'ttl',
  'issuedAt',
  'expiresAt',
  'maxUses',
  'usesUsed',
  'source',
  'issuedBy',
  'revoked',
  'revokedAt',
  'revokeReason',
])

const CAPABILITY_FIELDS: ReadonlySet<string> = new Set(['tool', 'effect', 'paths'])

export type GrantShapeErrorCode =
  | 'grant.not_object'
  | 'grant.unknown_field'
  | 'grant.missing_field'
  | 'grant.invalid_type'
  | 'grant.invalid_value'
  | 'grant.expiry_mismatch'
  | 'grant.uses_invalid'
  | 'grant.revoked_invalid'

export type GrantShapeResult =
  | { readonly ok: true; readonly grant: Grant }
  | { readonly ok: false; readonly code: GrantShapeErrorCode; readonly path: string; readonly message: string }

export type SnapshotErrorCode =
  | 'capability.not_object'
  | 'capability.unknown_field'
  | 'capability.tool_invalid'
  | 'capability.effect_invalid'
  | 'capability.paths_invalid'
  | 'capability.path_invalid'
  | 'capability.too_many_paths'

export type SnapshotResult =
  | { readonly ok: true; readonly capability: GrantCapability }
  | { readonly ok: false; readonly code: SnapshotErrorCode; readonly message: string }

export type GrantViolationCode =
  | 'grant_malformed'
  | 'rule_not_ask'
  | 'grant_bounds_missing'
  | 'rule_mismatch'
  | 'scope_not_allowed'
  | 'capability_too_wide'
  | 'ttl_not_allowed'
  | 'ttl_exceeds_max'
  | 'uses_exceed_max'

export type GrantCheckResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: GrantViolationCode; readonly message: string }

export type ConsumeGrantResult =
  | { readonly ok: true; readonly grant: Grant }
  | { readonly ok: false; readonly status: Exclude<GrantStatus, 'active'> }

export type RevokeGrantResult =
  | { readonly ok: true; readonly grant: Grant }
  | { readonly ok: false; readonly code: 'grant_malformed' | 'revoke_time_invalid' | 'revoke_reason_invalid' }

type PlainObject = Record<string, unknown>

function isPlainObject(value: unknown): value is PlainObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function hasValue(obj: PlainObject, key: string): boolean {
  return Object.hasOwn(obj, key) && obj[key] !== undefined
}

function isControlFree(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if (code < 0x20 || code === 0x7f) return false
  }
  return true
}

function shapeError(code: GrantShapeErrorCode, path: string, message: string): GrantShapeResult {
  return { ok: false, code, path, message }
}

function readStringField(
  obj: PlainObject,
  key: string,
  path: string,
  options: {
    readonly maxLength: number
    readonly pattern?: RegExp
    readonly allowEmpty?: boolean
  },
): { readonly ok: true; readonly value: string } | { readonly ok: false; readonly result: GrantShapeResult } {
  if (!hasValue(obj, key)) {
    return { ok: false, result: shapeError('grant.missing_field', path, `Missing required field "${key}"`) }
  }
  const value = obj[key]
  if (typeof value !== 'string') {
    return { ok: false, result: shapeError('grant.invalid_type', path, `Expected string for "${key}"`) }
  }
  const allowEmpty = options.allowEmpty === true
  if ((!allowEmpty && value.length === 0) || value.length > options.maxLength || !isControlFree(value)) {
    return { ok: false, result: shapeError('grant.invalid_value', path, `Invalid value for "${key}"`) }
  }
  if (options.pattern !== undefined && !options.pattern.test(value)) {
    return { ok: false, result: shapeError('grant.invalid_value', path, `Invalid value for "${key}"`) }
  }
  return { ok: true, value }
}

function validateCapabilityShape(raw: unknown, base: string): { readonly ok: true; readonly capability: GrantCapability } | { readonly ok: false; readonly code: GrantShapeErrorCode; readonly path: string; readonly message: string } {
  if (!isPlainObject(raw)) {
    return { ok: false, code: 'grant.invalid_value', path: base, message: 'Capability must be an object' }
  }
  for (const key of Object.keys(raw)) {
    if (!CAPABILITY_FIELDS.has(key)) {
      return { ok: false, code: 'grant.unknown_field', path: `${base}.${key}`, message: `Unknown field "${key}"` }
    }
  }
  if (!hasValue(raw, 'tool')) {
    return { ok: false, code: 'grant.missing_field', path: `${base}.tool`, message: 'Missing capability tool' }
  }
  if (!isValidToolName(raw.tool)) {
    return { ok: false, code: 'grant.invalid_value', path: `${base}.tool`, message: 'Invalid capability tool' }
  }
  if (!hasValue(raw, 'effect')) {
    return { ok: false, code: 'grant.missing_field', path: `${base}.effect`, message: 'Missing capability effect' }
  }
  if (typeof raw.effect !== 'string' || !TOOL_EFFECTS.has(raw.effect)) {
    return { ok: false, code: 'grant.invalid_value', path: `${base}.effect`, message: 'Invalid capability effect' }
  }
  if (!hasValue(raw, 'paths')) {
    return { ok: false, code: 'grant.missing_field', path: `${base}.paths`, message: 'Missing capability paths' }
  }
  if (!Array.isArray(raw.paths)) {
    return { ok: false, code: 'grant.invalid_value', path: `${base}.paths`, message: 'Capability paths must be an array' }
  }
  if (raw.paths.length > GRANT_LIMITS.maxPaths) {
    return {
      ok: false,
      code: 'grant.invalid_value',
      path: `${base}.paths`,
      message: `Capability exceeds ${GRANT_LIMITS.maxPaths} paths`,
    }
  }
  const paths: string[] = []
  const seen = new Set<string>()
  let previous: string | undefined
  for (let index = 0; index < raw.paths.length; index += 1) {
    const item = raw.paths[index]
    const itemPath = `${base}.paths[${index}]`
    if (typeof item !== 'string') {
      return { ok: false, code: 'grant.invalid_value', path: itemPath, message: 'Capability path must be a string' }
    }
    const normalized = normalizePath(item)
    if (!normalized.ok || normalized.path !== item) {
      return { ok: false, code: 'grant.invalid_value', path: itemPath, message: 'Capability path must be normalized' }
    }
    if (seen.has(item)) {
      return { ok: false, code: 'grant.invalid_value', path: itemPath, message: 'Duplicate capability path' }
    }
    if (previous !== undefined && item < previous) {
      return { ok: false, code: 'grant.invalid_value', path: itemPath, message: 'Capability paths must be sorted' }
    }
    seen.add(item)
    previous = item
    paths.push(item)
  }
  return {
    ok: true,
    capability: {
      tool: raw.tool,
      effect: raw.effect as ToolEffect,
      paths,
    },
  }
}

/**
 * Strictly validate an untrusted grant record. Unknown fields are rejected.
 */
export function validateGrantShape(raw: unknown): GrantShapeResult {
  if (!isPlainObject(raw)) {
    return shapeError('grant.not_object', '$', 'Grant must be an object')
  }
  for (const key of Object.keys(raw)) {
    if (!GRANT_FIELDS.has(key)) {
      return shapeError('grant.unknown_field', `$.${key}`, `Unknown field "${key}"`)
    }
  }

  const id = readStringField(raw, 'id', '$.id', {
    maxLength: GRANT_LIMITS.maxIdLength,
    pattern: GRANT_ID_PATTERN,
  })
  if (!id.ok) return id.result

  const tenantId = readStringField(raw, 'tenantId', '$.tenantId', {
    maxLength: GRANT_LIMITS.maxTenantIdLength,
  })
  if (!tenantId.ok) return tenantId.result
  if (!isValidTenantId(tenantId.value)) return shapeError('grant.invalid_value', '$.tenantId', 'Invalid tenantId')

  const sessionId = readStringField(raw, 'sessionId', '$.sessionId', {
    maxLength: GRANT_LIMITS.maxSessionIdLength,
  })
  if (!sessionId.ok) return sessionId.result

  const ruleId = readStringField(raw, 'ruleId', '$.ruleId', {
    maxLength: GRANT_LIMITS.maxRuleIdLength,
  })
  if (!ruleId.ok) return ruleId.result
  if (!isValidRuleId(ruleId.value)) return shapeError('grant.invalid_value', '$.ruleId', 'Invalid ruleId')

  const policyHash = readStringField(raw, 'policyHash', '$.policyHash', {
    maxLength: GRANT_LIMITS.maxPolicyHashLength,
  })
  if (!policyHash.ok) return policyHash.result

  const scope = readStringField(raw, 'scope', '$.scope', { maxLength: 16 })
  if (!scope.ok) return scope.result
  if (!GRANT_SCOPES.has(scope.value)) return shapeError('grant.invalid_value', '$.scope', 'Invalid grant scope')

  if (!hasValue(raw, 'capability')) {
    return shapeError('grant.missing_field', '$.capability', 'Missing grant capability')
  }
  const capability = validateCapabilityShape(raw.capability, '$.capability')
  if (!capability.ok) return capability

  const ttl = readStringField(raw, 'ttl', '$.ttl', { maxLength: 16 })
  if (!ttl.ok) return ttl.result
  const ttlMs = ttl.value === 'session' ? null : parseDurationMs(ttl.value)
  if (ttl.value !== 'session' && ttlMs === null) {
    return shapeError('grant.invalid_value', '$.ttl', 'Invalid grant TTL')
  }

  if (!hasValue(raw, 'issuedAt')) {
    return shapeError('grant.missing_field', '$.issuedAt', 'Missing required field "issuedAt"')
  }
  if (typeof raw.issuedAt !== 'number' || !Number.isFinite(raw.issuedAt) || raw.issuedAt < 0) {
    return shapeError('grant.invalid_value', '$.issuedAt', 'issuedAt must be a non-negative finite number')
  }
  const issuedAt = raw.issuedAt

  if (!hasValue(raw, 'expiresAt')) {
    return shapeError('grant.missing_field', '$.expiresAt', 'Missing required field "expiresAt"')
  }
  if (raw.expiresAt !== null) {
    if (typeof raw.expiresAt !== 'number' || !Number.isFinite(raw.expiresAt) || raw.expiresAt < 0) {
      return shapeError('grant.invalid_value', '$.expiresAt', 'expiresAt must be null or a finite timestamp')
    }
  }
  if (ttl.value === 'session') {
    if (raw.expiresAt !== null) {
      return shapeError('grant.expiry_mismatch', '$.expiresAt', 'Session grant must have expiresAt: null')
    }
  } else if (ttlMs !== null) {
    if (typeof raw.expiresAt !== 'number' || raw.expiresAt !== issuedAt + ttlMs) {
      return shapeError('grant.expiry_mismatch', '$.expiresAt', 'expiresAt must equal issuedAt + ttl')
    }
  }

  if (!hasValue(raw, 'maxUses')) {
    return shapeError('grant.missing_field', '$.maxUses', 'Missing required field "maxUses"')
  }
  if (
    typeof raw.maxUses !== 'number'
    || !Number.isInteger(raw.maxUses)
    || raw.maxUses < 1
    || raw.maxUses > GRANT_LIMITS.maxUses
  ) {
    return shapeError('grant.uses_invalid', '$.maxUses', 'maxUses must be an integer from 1 to 1000000')
  }
  const maxUses = raw.maxUses

  if (!hasValue(raw, 'usesUsed')) {
    return shapeError('grant.missing_field', '$.usesUsed', 'Missing required field "usesUsed"')
  }
  if (
    typeof raw.usesUsed !== 'number'
    || !Number.isInteger(raw.usesUsed)
    || raw.usesUsed < 0
    || raw.usesUsed > maxUses
  ) {
    return shapeError('grant.uses_invalid', '$.usesUsed', 'usesUsed must be an integer between 0 and maxUses')
  }
  const usesUsed = raw.usesUsed

  const source = readStringField(raw, 'source', '$.source', { maxLength: 16 })
  if (!source.ok) return source.result
  if (!GRANT_SOURCES.has(source.value)) return shapeError('grant.invalid_value', '$.source', 'Invalid grant source')

  const issuedBy = readStringField(raw, 'issuedBy', '$.issuedBy', {
    maxLength: GRANT_LIMITS.maxIssuedByLength,
  })
  if (!issuedBy.ok) return issuedBy.result

  if (!hasValue(raw, 'revoked')) {
    return shapeError('grant.missing_field', '$.revoked', 'Missing required field "revoked"')
  }
  if (typeof raw.revoked !== 'boolean') {
    return shapeError('grant.revoked_invalid', '$.revoked', 'revoked must be a boolean')
  }
  const revoked = raw.revoked

  if (hasValue(raw, 'revokedAt')) {
    if (typeof raw.revokedAt !== 'number' || !Number.isFinite(raw.revokedAt) || raw.revokedAt < 0) {
      return shapeError('grant.revoked_invalid', '$.revokedAt', 'revokedAt must be a finite timestamp')
    }
  }
  if (revoked && !hasValue(raw, 'revokedAt')) {
    return shapeError('grant.revoked_invalid', '$.revokedAt', 'Revoked grant requires revokedAt')
  }
  if (!revoked && hasValue(raw, 'revokedAt')) {
    return shapeError('grant.revoked_invalid', '$.revokedAt', 'Non-revoked grant must not have revokedAt')
  }
  let revokeReason: string | undefined
  if (hasValue(raw, 'revokeReason')) {
    if (
      typeof raw.revokeReason !== 'string'
      || raw.revokeReason.length > GRANT_LIMITS.maxRevokeReasonLength
      || !isControlFree(raw.revokeReason)
    ) {
      return shapeError('grant.invalid_value', '$.revokeReason', 'Invalid revokeReason')
    }
    revokeReason = raw.revokeReason
  }
  if (!revoked && revokeReason !== undefined) {
    return shapeError('grant.revoked_invalid', '$.revokeReason', 'Non-revoked grant must not have revokeReason')
  }

  const grant: Grant = {
    id: id.value,
    tenantId: tenantId.value,
    sessionId: sessionId.value,
    ruleId: ruleId.value,
    policyHash: policyHash.value,
    scope: scope.value as GrantScope,
    capability: capability.capability,
    ttl: ttl.value,
    issuedAt,
    expiresAt: raw.expiresAt as number | null,
    maxUses,
    usesUsed,
    source: source.value as GrantSource,
    issuedBy: issuedBy.value,
    revoked,
    ...(hasValue(raw, 'revokedAt') ? { revokedAt: raw.revokedAt as number } : {}),
    ...(revokeReason === undefined ? {} : { revokeReason }),
  }
  return { ok: true, grant }
}

/**
 * Snapshot a call capability for grant storage: validate tool/effect and
 * normalize, deduplicate and sort paths.
 */
export function snapshotCapability(raw: unknown): SnapshotResult {
  if (!isPlainObject(raw)) {
    return { ok: false, code: 'capability.not_object', message: 'Capability must be an object' }
  }
  for (const key of Object.keys(raw)) {
    if (!CAPABILITY_FIELDS.has(key)) {
      return { ok: false, code: 'capability.unknown_field', message: `Unknown capability field "${key}"` }
    }
  }
  if (!isValidToolName(raw.tool)) {
    return { ok: false, code: 'capability.tool_invalid', message: 'Invalid capability tool' }
  }
  if (typeof raw.effect !== 'string' || !TOOL_EFFECTS.has(raw.effect)) {
    return { ok: false, code: 'capability.effect_invalid', message: 'Invalid capability effect' }
  }
  if (!Array.isArray(raw.paths)) {
    return { ok: false, code: 'capability.paths_invalid', message: 'Capability paths must be an array' }
  }
  if (raw.paths.length > GRANT_LIMITS.maxPaths) {
    return { ok: false, code: 'capability.too_many_paths', message: `Capability exceeds ${GRANT_LIMITS.maxPaths} paths` }
  }
  const unique = new Set<string>()
  for (const item of raw.paths) {
    const normalized = normalizePath(item)
    if (!normalized.ok) {
      return { ok: false, code: 'capability.path_invalid', message: normalized.message }
    }
    unique.add(normalized.path)
  }
  const paths = Array.from(unique).sort()
  return {
    ok: true,
    capability: {
      tool: raw.tool,
      effect: raw.effect as ToolEffect,
      paths,
    },
  }
}

/**
 * Verify that a grant does not exceed the bounds of its ask rule.
 */
export function checkGrantAgainstRule(grant: Grant, rule: PolicyRule): GrantCheckResult {
  const shape = validateGrantShape(grant)
  if (!shape.ok) {
    return { ok: false, code: 'grant_malformed', message: `${shape.code} at ${shape.path}: ${shape.message}` }
  }
  const validGrant = shape.grant
  if (rule.action !== 'ask') {
    return { ok: false, code: 'rule_not_ask', message: `Rule "${rule.id}" is not an ask rule` }
  }
  if (rule.grant === undefined) {
    return { ok: false, code: 'grant_bounds_missing', message: `Rule "${rule.id}" has no grant bounds` }
  }
  if (validGrant.ruleId !== rule.id) {
    return { ok: false, code: 'rule_mismatch', message: `Grant ruleId "${validGrant.ruleId}" does not match "${rule.id}"` }
  }
  const bounds = rule.grant
  if (!Array.isArray(bounds.scopes) || !bounds.scopes.includes(validGrant.scope)) {
    return { ok: false, code: 'scope_not_allowed', message: `Grant scope "${validGrant.scope}" is not allowed by rule "${rule.id}"` }
  }

  const { match } = rule
  if (validGrant.capability.effect === 'unknown' && match.tools === undefined) {
    return {
      ok: false,
      code: 'capability_too_wide',
      message: 'Unknown tool effect requires a rule with an explicit tools selector',
    }
  }
  if (match.tools !== undefined && !match.tools.includes(validGrant.capability.tool)) {
    return { ok: false, code: 'capability_too_wide', message: 'Grant tool is outside the rule tools selector' }
  }
  if (
    match.effects !== undefined
    && !match.effects.some(effect => effect === validGrant.capability.effect)
  ) {
    return { ok: false, code: 'capability_too_wide', message: 'Grant effect is outside the rule effects selector' }
  }
  if (match.paths !== undefined) {
    if (validGrant.capability.paths.length === 0) {
      return { ok: false, code: 'capability_too_wide', message: 'Path-scoped rule cannot cover a grant without paths' }
    }
    for (const path of validGrant.capability.paths) {
      if (!match.paths.some(pattern => matchesGlob(pattern, path))) {
        return { ok: false, code: 'capability_too_wide', message: `Grant path "${path}" is outside the rule paths selector` }
      }
    }
  }

  if (!Array.isArray(bounds.ttl)) {
    return { ok: false, code: 'ttl_not_allowed', message: 'Rule grant.ttl is invalid' }
  }
  if (validGrant.ttl === 'session') {
    if (!bounds.ttl.includes('session')) {
      return { ok: false, code: 'ttl_not_allowed', message: 'Session TTL is not allowed by the rule' }
    }
  } else {
    const durationMs = parseDurationMs(validGrant.ttl)
    if (durationMs === null || !bounds.ttl.some(ttl => parseDurationMs(ttl) === durationMs)) {
      return { ok: false, code: 'ttl_not_allowed', message: `TTL "${validGrant.ttl}" is not allowed by the rule` }
    }
    if (bounds.maxTtl !== undefined) {
      const maxMs = parseDurationMs(bounds.maxTtl)
      if (maxMs === null || durationMs > maxMs) {
        return { ok: false, code: 'ttl_exceeds_max', message: `TTL "${validGrant.ttl}" exceeds rule maxTtl` }
      }
    } else {
      const durations = bounds.ttl
        .map(ttl => parseDurationMs(ttl))
        .filter((value): value is number => value !== null)
      const maxDuration = durations.length === 0 ? 0 : Math.max(...durations)
      if (durationMs > maxDuration) {
        return { ok: false, code: 'ttl_exceeds_max', message: `TTL "${validGrant.ttl}" exceeds the allowed TTL variants` }
      }
    }
  }

  if (typeof bounds.maxUses !== 'number' || validGrant.maxUses > bounds.maxUses) {
    return { ok: false, code: 'uses_exceed_max', message: 'Grant maxUses exceeds rule bounds' }
  }
  return { ok: true }
}

function statusOfValidGrant(grant: Grant, now: number): GrantStatus {
  if (grant.revoked) return 'revoked'
  if (now < grant.issuedAt) return 'not_yet_valid'
  if (grant.expiresAt !== null && now >= grant.expiresAt) return 'expired'
  if (grant.usesUsed >= grant.maxUses) return 'exhausted'
  return 'active'
}

export function grantStatus(grant: Grant, now: number): GrantStatus {
  if (typeof now !== 'number' || !Number.isFinite(now)) return 'malformed'
  const shape = validateGrantShape(grant)
  if (!shape.ok) return 'malformed'
  return statusOfValidGrant(shape.grant, now)
}

export function isGrantActive(grant: Grant, now: number): boolean {
  return grantStatus(grant, now) === 'active'
}

export function remainingUses(grant: Grant): number {
  const shape = validateGrantShape(grant)
  if (!shape.ok) return 0
  return Math.max(0, shape.grant.maxUses - shape.grant.usesUsed)
}

export function consumeGrantUse(grant: Grant, now: number): ConsumeGrantResult {
  if (typeof now !== 'number' || !Number.isFinite(now)) {
    return { ok: false, status: 'malformed' }
  }
  const shape = validateGrantShape(grant)
  if (!shape.ok) return { ok: false, status: 'malformed' }
  const validGrant = shape.grant
  const status = statusOfValidGrant(validGrant, now)
  if (status !== 'active') return { ok: false, status }
  return { ok: true, grant: { ...validGrant, usesUsed: validGrant.usesUsed + 1 } }
}

export function revokeGrant(grant: Grant, at: number, reason?: string): RevokeGrantResult {
  const shape = validateGrantShape(grant)
  if (!shape.ok) return { ok: false, code: 'grant_malformed' }
  if (typeof at !== 'number' || !Number.isFinite(at) || at < 0) {
    return { ok: false, code: 'revoke_time_invalid' }
  }
  if (reason !== undefined) {
    if (
      typeof reason !== 'string'
      || reason.length > GRANT_LIMITS.maxRevokeReasonLength
      || !isControlFree(reason)
    ) {
      return { ok: false, code: 'revoke_reason_invalid' }
    }
  }
  if (shape.grant.revoked) return { ok: true, grant: shape.grant }
  return {
    ok: true,
    grant: {
      ...shape.grant,
      revoked: true,
      revokedAt: at,
      ...(reason === undefined ? {} : { revokeReason: reason }),
    },
  }
}

/**
 * Check whether a grant's capability coverage allows a concrete request.
 * Rule-scoped grants also require the current rule and agent for a full match.
 */
export function grantCoversCapability(
  grant: Grant,
  capability: GrantCapability,
  rule?: PolicyRule,
  agent?: AgentSubject,
): boolean {
  const shape = validateGrantShape(grant)
  if (!shape.ok) return false
  const validGrant = shape.grant
  const request = snapshotCapability(capability)
  if (!request.ok) return false
  if (validGrant.scope === 'call') {
    if (validGrant.capability.tool !== request.capability.tool) return false
    if (validGrant.capability.effect !== request.capability.effect) return false
    if (validGrant.capability.paths.length === 0) return request.capability.paths.length === 0
    if (request.capability.paths.length === 0) return false
    const snapshotPaths = new Set(validGrant.capability.paths)
    return request.capability.paths.every(path => snapshotPaths.has(path))
  }
  if (rule === undefined || agent === undefined) return false
  if (rule.id !== validGrant.ruleId) return false
  if (!checkGrantAgainstRule(validGrant, rule).ok) return false
  return matchesRuleCapability(rule, request.capability, agent)
}
