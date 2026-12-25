/**
 * Pure UI-form model for issuing an explicit administrator grant through the
 * owner-only `issueGrant` Remote. No React, DOM, DSH or Node APIs live here.
 *
 * The form only offers ask rules that define grant bounds and values inside
 * those bounds; the host revalidates the rule, bounds, capability, policy hash
 * and writes the audit entry. This module never issues or stores grants.
 */

import {
  GRANT_LIMITS,
  isValidToolName,
  normalizePath,
  parseDurationMs,
  type GrantScope,
  type Policy,
  type PolicyRule,
  type ToolEffect,
} from '../core/index.ts'

/** Tool effects offered for an explicit grant capability snapshot. */
export const GRANT_EFFECT_CHOICES: readonly ToolEffect[] = [
  'read',
  'write',
  'delete',
  'execute',
  'network',
  'unknown',
]

const GRANT_EFFECT_SET: ReadonlySet<string> = new Set(GRANT_EFFECT_CHOICES)
const GRANT_SCOPE_SET: ReadonlySet<string> = new Set(['call', 'rule'])

export interface GrantRuleChoices {
  readonly ttl: readonly string[]
  readonly scopes: readonly GrantScope[]
  readonly maxUses: number
  readonly defaultTtl: string
  readonly defaultScope: GrantScope
}

export interface GrantIssueDraft {
  readonly ruleId: string
  readonly ttl: string
  readonly scope: GrantScope
  readonly maxUses: string
  readonly tool: string
  readonly effect: ToolEffect
  readonly pathsText: string
}

export interface GrantIssueRequest {
  readonly sessionId: string
  readonly ruleId: string
  readonly ttl: string
  readonly scope: GrantScope
  readonly maxUses: number
  readonly capability: {
    readonly tool: string
    readonly effect: ToolEffect
    readonly paths: readonly string[]
  }
}

export type GrantIssueValidationCode =
  | 'invalid_session'
  | 'invalid_rule'
  | 'invalid_ttl'
  | 'invalid_scope'
  | 'invalid_max_uses'
  | 'invalid_tool'
  | 'invalid_effect'
  | 'invalid_path'
  | 'too_many_paths'

export type GrantIssueBuildResult =
  | { readonly ok: true; readonly request: GrantIssueRequest }
  | {
    readonly ok: false
    readonly code: GrantIssueValidationCode
    readonly message?: string
    readonly line?: number
    readonly max?: number
  }

export type CapabilityPathsResult =
  | { readonly ok: true; readonly paths: readonly string[] }
  | {
    readonly ok: false
    readonly code: 'invalid_path' | 'too_many_paths'
    readonly message: string
    readonly line?: number
    readonly max?: number
  }

function isControlFree(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if (code < 0x20 || code === 0x7f) return false
  }
  return true
}

function isValidTtl(value: unknown): value is string {
  return typeof value === 'string' && (value === 'session' || parseDurationMs(value) !== null)
}

function isGrantableRule(rule: PolicyRule): boolean {
  return rule.action === 'ask' && rule.grant !== undefined
}

/** Ask rules with grant bounds in policy order; everything else is never offered. */
export function grantableRules(
  policy: Pick<Policy, 'rules'> | null | undefined,
): readonly PolicyRule[] {
  if (policy === null || policy === undefined || !Array.isArray(policy.rules)) return []
  return policy.rules.filter(rule => isGrantableRule(rule))
}

/** TTL options allowed by the rule (`session` and/or valid durations),deduplicated in order. */
export function grantTtlChoices(rule: PolicyRule): readonly string[] {
  if (!isGrantableRule(rule) || rule.grant === undefined) return []
  const result: string[] = []
  const seen = new Set<string>()
  for (const ttl of rule.grant.ttl) {
    if (!isValidTtl(ttl) || seen.has(ttl)) continue
    seen.add(ttl)
    result.push(ttl)
  }
  return result
}

/** Subject scopes allowed by the rule, deduplicated in order. */
export function grantScopeChoices(rule: PolicyRule): readonly GrantScope[] {
  if (!isGrantableRule(rule) || rule.grant === undefined) return []
  const result: GrantScope[] = []
  const seen = new Set<string>()
  for (const scope of rule.grant.scopes) {
    if (!GRANT_SCOPE_SET.has(scope) || seen.has(scope)) continue
    seen.add(scope)
    result.push(scope)
  }
  return result
}

/** Valid maximum uses from the rule bounds, or 0 when the bounds are unusable. */
export function grantMaxUsesLimit(rule: PolicyRule): number {
  if (!isGrantableRule(rule) || rule.grant === undefined) return 0
  const maxUses = rule.grant.maxUses
  if (
    typeof maxUses !== 'number'
    || !Number.isInteger(maxUses)
    || maxUses < 1
    || maxUses > GRANT_LIMITS.maxUses
  ) {
    return 0
  }
  return maxUses
}

function ttlRank(ttl: string): number {
  if (ttl === 'session') return Number.POSITIVE_INFINITY
  return parseDurationMs(ttl) ?? Number.POSITIVE_INFINITY
}

/** Bound options and safe defaults for a grantable rule; null when the rule cannot issue. */
export function grantRuleChoices(rule: PolicyRule): GrantRuleChoices | null {
  const ttl = grantTtlChoices(rule)
  const scopes = grantScopeChoices(rule)
  const maxUses = grantMaxUsesLimit(rule)
  if (ttl.length === 0 || scopes.length === 0 || maxUses === 0) return null
  let defaultTtl = ttl[0]
  if (defaultTtl === undefined) return null
  for (const candidate of ttl) {
    if (ttlRank(candidate) < ttlRank(defaultTtl) || (ttlRank(candidate) === ttlRank(defaultTtl) && candidate < defaultTtl)) {
      defaultTtl = candidate
    }
  }
  const firstScope = scopes[0]
  if (firstScope === undefined) return null
  const defaultScope: GrantScope = scopes.includes('call') ? 'call' : firstScope
  return { ttl, scopes, maxUses, defaultTtl, defaultScope }
}

function defaultEffect(rule: PolicyRule): ToolEffect {
  const effects = rule.match.effects ?? []
  if (effects.length === 0) return 'read'
  if (effects.includes('read')) return 'read'
  return effects[0] ?? 'read'
}

/** Safe initial draft for the form: shortest TTL, call scope when allowed, rule maxUses. */
export function defaultGrantIssueDraft(rule: PolicyRule): GrantIssueDraft | null {
  const choices = grantRuleChoices(rule)
  if (choices === null) return null
  const tools = rule.match.tools ?? []
  const tool = tools.length === 1 && typeof tools[0] === 'string' ? tools[0] : ''
  return {
    ruleId: rule.id,
    ttl: choices.defaultTtl,
    scope: choices.defaultScope,
    maxUses: String(choices.maxUses),
    tool,
    effect: defaultEffect(rule),
    pathsText: '',
  }
}

/** Normalize capability paths typed one per line into sorted unique concrete paths. */
export function normalizeCapabilityPaths(text: string): CapabilityPathsResult {
  if (typeof text !== 'string') {
    return { ok: false, code: 'invalid_path', message: 'Paths must be text', line: 1 }
  }
  const unique = new Set<string>()
  const lines = text.replace(/\r\n?/g, '\n').split('\n')
  for (let index = 0; index < lines.length; index += 1) {
    const trimmed = (lines[index] ?? '').trim()
    if (trimmed.length === 0) continue
    const normalized = normalizePath(trimmed)
    if (!normalized.ok) {
      return {
        ok: false,
        code: 'invalid_path',
        message: normalized.message,
        line: index + 1,
      }
    }
    unique.add(normalized.path)
    if (unique.size > GRANT_LIMITS.maxPaths) {
      return {
        ok: false,
        code: 'too_many_paths',
        message: `Capability exceeds ${String(GRANT_LIMITS.maxPaths)} paths`,
        max: GRANT_LIMITS.maxPaths,
      }
    }
  }
  return { ok: true, paths: Array.from(unique).sort() }
}

/**
 * Build the exact `Runtime.issueGrant` request object. Missing, unknown-free
 * fields are never added; every value is validated fail closed against both
 * the shape rules and the selected rule grant bounds.
 */
export function buildGrantIssueRequest(
  sessionId: string,
  draft: GrantIssueDraft,
  rule: PolicyRule,
): GrantIssueBuildResult {
  if (
    typeof sessionId !== 'string'
    || sessionId.length === 0
    || sessionId.length > GRANT_LIMITS.maxSessionIdLength
    || sessionId.trim().length === 0
    || !isControlFree(sessionId)
  ) {
    return { ok: false, code: 'invalid_session' }
  }
  if (!isGrantableRule(rule) || rule.grant === undefined || rule.id !== draft.ruleId) {
    return { ok: false, code: 'invalid_rule' }
  }
  const choices = grantRuleChoices(rule)
  if (choices === null) return { ok: false, code: 'invalid_rule' }

  if (typeof draft.ttl !== 'string' || !choices.ttl.includes(draft.ttl)) {
    return { ok: false, code: 'invalid_ttl' }
  }
  if (typeof draft.scope !== 'string' || !choices.scopes.includes(draft.scope)) {
    return { ok: false, code: 'invalid_scope' }
  }

  const rawMaxUses = typeof draft.maxUses === 'string' ? draft.maxUses.trim() : ''
  if (!/^[0-9]{1,10}$/.test(rawMaxUses)) {
    return { ok: false, code: 'invalid_max_uses', max: choices.maxUses }
  }
  const maxUses = Number(rawMaxUses)
  if (
    !Number.isSafeInteger(maxUses)
    || maxUses < 1
    || maxUses > choices.maxUses
    || maxUses > GRANT_LIMITS.maxUses
  ) {
    return { ok: false, code: 'invalid_max_uses', max: choices.maxUses }
  }

  const tool = typeof draft.tool === 'string' ? draft.tool.trim() : ''
  if (!isValidToolName(tool)) {
    return { ok: false, code: 'invalid_tool' }
  }
  if (typeof draft.effect !== 'string' || !GRANT_EFFECT_SET.has(draft.effect)) {
    return { ok: false, code: 'invalid_effect' }
  }
  const effect = draft.effect as ToolEffect

  const paths = normalizeCapabilityPaths(draft.pathsText)
  if (!paths.ok) {
    return {
      ok: false,
      code: paths.code,
      message: paths.message,
      ...(paths.line === undefined ? {} : { line: paths.line }),
      ...(paths.max === undefined ? {} : { max: paths.max }),
    }
  }

  return {
    ok: true,
    request: {
      sessionId,
      ruleId: rule.id,
      ttl: draft.ttl,
      scope: draft.scope,
      maxUses,
      capability: {
        tool,
        effect,
        paths: paths.paths,
      },
    },
  }
}
