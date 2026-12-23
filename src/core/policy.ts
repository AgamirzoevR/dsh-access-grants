/**
 * Strict JSON policy v1 parser and validator.
 *
 * The validator never throws for malformed input: it either returns a
 * normalized `Policy` (defaults applied, patterns canonicalized) or a list of
 * field-addressed issues with stable English codes and localization params.
 */

import { actualType, hasValue, isPlainObject, preview, type PlainObject } from './guards.ts'
import {
  MAX_AGENTS_PER_MATCH,
  MAX_EFFECTS_PER_MATCH,
  MAX_GRANT_TTLS,
  MAX_PATHS_PER_MATCH,
  MAX_POLICY_TEXT_LENGTH,
  MAX_PRESET_LENGTH,
  MAX_PROFILE_ID_LENGTH,
  MAX_PROFILES,
  MAX_PROFILE_RULES,
  MAX_RULE_ID_LENGTH,
  MAX_RULES,
  MAX_TENANT_ID_LENGTH,
  MAX_TITLE_LENGTH,
  MAX_TOOLS_PER_MATCH,
  MAX_TOOL_NAME_LENGTH,
  MAX_TTL_MS,
  MAX_USES,
} from './limits.ts'
import { compileGlob } from './path.ts'
import { parseDurationMs } from './duration.ts'
import type {
  Action,
  AgentSelector,
  GrantBounds,
  GrantScope,
  LocalizedText,
  PolicyEffect,
  PolicyMatch,
  PolicyParseResult,
  PolicyRule,
  PolicyValidationCode,
  RuleTightening,
  SessionProfile,
  ValidationIssue,
  ValidationParams,
} from './types.ts'

export const POLICY_LIMITS = {
  maxTextLength: MAX_POLICY_TEXT_LENGTH,
  maxRules: MAX_RULES,
  maxProfiles: MAX_PROFILES,
  maxProfileRules: MAX_PROFILE_RULES,
  maxTools: MAX_TOOLS_PER_MATCH,
  maxEffects: MAX_EFFECTS_PER_MATCH,
  maxPaths: MAX_PATHS_PER_MATCH,
  maxAgents: MAX_AGENTS_PER_MATCH,
  maxGrantTtls: MAX_GRANT_TTLS,
  maxUses: MAX_USES,
  maxTtlMs: MAX_TTL_MS,
  maxRuleIdLength: MAX_RULE_ID_LENGTH,
  maxProfileIdLength: MAX_PROFILE_ID_LENGTH,
  maxTenantIdLength: MAX_TENANT_ID_LENGTH,
  maxToolNameLength: MAX_TOOL_NAME_LENGTH,
  maxTitleLength: MAX_TITLE_LENGTH,
} as const

export const ACTION_STRICTNESS: Readonly<Record<Action, number>> = {
  allow: 1,
  ask: 2,
  deny: 3,
}

const ACTIONS: ReadonlySet<string> = new Set(['allow', 'ask', 'deny'])
const POLICY_EFFECTS: ReadonlySet<string> = new Set(['read', 'write', 'delete', 'execute', 'network'])
const GRANT_SCOPES: ReadonlySet<string> = new Set(['call', 'rule'])

const TENANT_ID_PATTERN = new RegExp(`^[A-Za-z0-9][A-Za-z0-9._-]{0,${MAX_TENANT_ID_LENGTH - 1}}$`)
const RULE_ID_PATTERN = new RegExp(`^[A-Za-z0-9][A-Za-z0-9._-]{0,${MAX_RULE_ID_LENGTH - 1}}$`)
const PROFILE_ID_PATTERN = new RegExp(`^[A-Za-z0-9][A-Za-z0-9._-]{0,${MAX_PROFILE_ID_LENGTH - 1}}$`)
const TOOL_NAME_PATTERN = new RegExp(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,${MAX_TOOL_NAME_LENGTH - 1}}$`)
const PRESET_SELECTOR_PATTERN = new RegExp(`^preset:[A-Za-z0-9][A-Za-z0-9._-]{0,${MAX_PRESET_LENGTH - 1}}$`)

const ROOT_FIELDS: ReadonlySet<string> = new Set(['version', 'tenantId', 'defaultAction', 'rules', 'sessionProfiles'])
const RULE_FIELDS: ReadonlySet<string> = new Set(['id', 'match', 'action', 'grant'])
const MATCH_FIELDS: ReadonlySet<string> = new Set(['tools', 'effects', 'paths', 'agents'])
const GRANT_FIELDS: ReadonlySet<string> = new Set(['ttl', 'maxTtl', 'maxUses', 'subagents', 'agents', 'scopes'])
const PROFILE_FIELDS: ReadonlySet<string> = new Set(['id', 'title', 'defaultAction', 'rules'])
const TIGHTENING_FIELDS: ReadonlySet<string> = new Set(['ruleId', 'action'])
const TITLE_FIELDS: ReadonlySet<string> = new Set(['en', 'ru'])

export function strictestAction(first: Action, second: Action): Action {
  return ACTION_STRICTNESS[first] >= ACTION_STRICTNESS[second] ? first : second
}

export function isAction(value: unknown): value is Action {
  return typeof value === 'string' && ACTIONS.has(value)
}

export function isValidTenantId(value: unknown): boolean {
  return typeof value === 'string' && TENANT_ID_PATTERN.test(value)
}

export function isValidRuleId(value: unknown): boolean {
  return typeof value === 'string' && RULE_ID_PATTERN.test(value)
}

export function isValidAgentSelector(value: unknown): value is AgentSelector {
  return typeof value === 'string'
    && (value === 'main' || value === 'subagent' || PRESET_SELECTOR_PATTERN.test(value))
}

export function isValidToolName(value: unknown): value is string {
  return typeof value === 'string' && TOOL_NAME_PATTERN.test(value)
}

function childPath(base: string, key: string): string {
  return base === '$' ? `$.${key}` : `${base}.${key}`
}

function indexPath(base: string, index: number): string {
  return `${base}[${index}]`
}

function addIssue(
  issues: ValidationIssue<PolicyValidationCode>[],
  path: string,
  code: PolicyValidationCode,
  message: string,
  params?: ValidationParams,
): void {
  issues.push(params === undefined ? { path, code, message } : { path, code, params, message })
}

function checkUnknownFields(
  obj: PlainObject,
  allowed: ReadonlySet<string>,
  base: string,
  issues: ValidationIssue<PolicyValidationCode>[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      addIssue(issues, childPath(base, key), 'policy.unknown_field', `Unknown field "${key}"`, { field: key })
    }
  }
}

interface ArrayOptions {
  readonly required: boolean
  readonly nonEmpty: boolean
  readonly max: number
}

interface ArrayReadResult {
  readonly present: boolean
  readonly items: readonly unknown[] | null
}

function readArray(
  obj: PlainObject,
  key: string,
  base: string,
  issues: ValidationIssue<PolicyValidationCode>[],
  options: ArrayOptions,
): ArrayReadResult {
  const path = childPath(base, key)
  if (!hasValue(obj, key)) {
    if (options.required) {
      addIssue(issues, path, 'policy.missing_field', `Missing required field "${key}"`, { field: key })
    }
    return { present: false, items: null }
  }
  const value = obj[key]
  if (!Array.isArray(value)) {
    addIssue(issues, path, 'policy.invalid_type', `Expected array, got ${actualType(value)}`, {
      expected: 'array',
      actual: actualType(value),
    })
    return { present: true, items: null }
  }
  if (value.length === 0 && options.nonEmpty) {
    addIssue(issues, path, 'array.empty', `Array "${key}" must not be empty`, { field: key })
    return { present: true, items: value }
  }
  if (value.length > options.max) {
    addIssue(issues, path, 'policy.too_many_items', `Array "${key}" exceeds ${options.max} items`, { max: options.max })
  }
  return { present: true, items: value }
}

function readAction(
  obj: PlainObject,
  key: string,
  base: string,
  issues: ValidationIssue<PolicyValidationCode>[],
  required: boolean,
): Action | null {
  const path = childPath(base, key)
  if (!hasValue(obj, key)) {
    if (required) {
      addIssue(issues, path, 'policy.missing_field', `Missing required field "${key}"`, { field: key })
    }
    return null
  }
  const value = obj[key]
  if (typeof value !== 'string') {
    addIssue(issues, path, 'policy.invalid_type', `Expected string, got ${actualType(value)}`, {
      expected: 'string',
      actual: actualType(value),
    })
    return null
  }
  if (!isAction(value)) {
    addIssue(issues, path, 'action.invalid', `Invalid action "${preview(value)}"`, { value: preview(value) })
    return null
  }
  return value
}

function readTitle(
  value: unknown,
  base: string,
  issues: ValidationIssue<PolicyValidationCode>[],
): LocalizedText | null {
  if (!isPlainObject(value)) {
    addIssue(issues, base, 'policy.invalid_type', `Expected object, got ${actualType(value)}`, {
      expected: 'object',
      actual: actualType(value),
    })
    return null
  }
  checkUnknownFields(value, TITLE_FIELDS, base, issues)
  let ok = true
  let en: string | undefined
  let ru: string | undefined
  for (const locale of ['en', 'ru'] as const) {
    const path = childPath(base, locale)
    if (!hasValue(value, locale)) {
      addIssue(issues, path, 'policy.missing_field', `Missing required field "${locale}"`, { field: locale })
      ok = false
      continue
    }
    const text = value[locale]
    if (typeof text !== 'string') {
      addIssue(issues, path, 'policy.invalid_type', `Expected string, got ${actualType(text)}`, {
        expected: 'string',
        actual: actualType(text),
      })
      ok = false
      continue
    }
    if (text.length === 0) {
      addIssue(issues, path, 'string.empty', 'String must not be empty')
      ok = false
      continue
    }
    if (text.length > POLICY_LIMITS.maxTitleLength) {
      addIssue(issues, path, 'string.too_long', `String exceeds ${POLICY_LIMITS.maxTitleLength} characters`, {
        max: POLICY_LIMITS.maxTitleLength,
      })
      ok = false
      continue
    }
    if (locale === 'en') en = text
    else ru = text
  }
  if (!ok || en === undefined || ru === undefined) return null
  return { en, ru }
}

function validateAgentList(
  raw: readonly unknown[],
  base: string,
  max: number,
  issues: ValidationIssue<PolicyValidationCode>[],
): readonly AgentSelector[] | null {
  const limit = Math.min(raw.length, max)
  const result: AgentSelector[] = []
  const seen = new Set<string>()
  let ok = true
  for (let index = 0; index < limit; index += 1) {
    const item = raw[index]
    const path = indexPath(base, index)
    if (typeof item !== 'string') {
      addIssue(issues, path, 'policy.invalid_type', `Expected string, got ${actualType(item)}`, {
        expected: 'string',
        actual: actualType(item),
      })
      ok = false
      continue
    }
    if (!isValidAgentSelector(item)) {
      addIssue(issues, path, 'agent.invalid', `Invalid agent selector "${preview(item)}"`, { value: preview(item) })
      ok = false
      continue
    }
    if (seen.has(item)) {
      addIssue(issues, path, 'agent.duplicate', `Duplicate agent selector "${item}"`, { value: item })
      ok = false
      continue
    }
    seen.add(item)
    result.push(item)
  }
  return ok ? result : null
}

function validateMatch(
  raw: unknown,
  base: string,
  issues: ValidationIssue<PolicyValidationCode>[],
): PolicyMatch | null {
  if (!isPlainObject(raw)) {
    addIssue(issues, base, 'policy.invalid_type', `Expected object, got ${actualType(raw)}`, {
      expected: 'object',
      actual: actualType(raw),
    })
    return null
  }
  checkUnknownFields(raw, MATCH_FIELDS, base, issues)

  let ok = true
  let selectorCount = 0
  let tools: readonly string[] | null = null
  let effects: readonly PolicyEffect[] | null = null
  let paths: readonly string[] | null = null
  let agents: readonly AgentSelector[] | null = null

  if (hasValue(raw, 'tools')) {
    selectorCount += 1
    const read = readArray(raw, 'tools', base, issues, {
      required: true,
      nonEmpty: true,
      max: POLICY_LIMITS.maxTools,
    })
    if (read.items === null) {
      ok = false
    } else {
      const list: string[] = []
      const seen = new Set<string>()
      const toolBase = childPath(base, 'tools')
      const limit = Math.min(read.items.length, POLICY_LIMITS.maxTools)
      let listOk = read.items.length <= POLICY_LIMITS.maxTools
      for (let index = 0; index < limit; index += 1) {
        const item = read.items[index]
        const path = indexPath(toolBase, index)
        if (typeof item !== 'string') {
          addIssue(issues, path, 'policy.invalid_type', `Expected string, got ${actualType(item)}`, {
            expected: 'string',
            actual: actualType(item),
          })
          listOk = false
          continue
        }
        if (item.length > POLICY_LIMITS.maxToolNameLength || !isValidToolName(item)) {
          addIssue(issues, path, 'tool.invalid_name', `Invalid tool name "${preview(item)}"`, { value: preview(item) })
          listOk = false
          continue
        }
        if (seen.has(item)) {
          addIssue(issues, path, 'tool.duplicate', `Duplicate tool name "${item}"`, { tool: item })
          listOk = false
          continue
        }
        seen.add(item)
        list.push(item)
      }
      if (listOk) tools = list
      else ok = false
    }
  }

  if (hasValue(raw, 'effects')) {
    selectorCount += 1
    const read = readArray(raw, 'effects', base, issues, {
      required: true,
      nonEmpty: true,
      max: POLICY_LIMITS.maxEffects,
    })
    if (read.items === null) {
      ok = false
    } else {
      const list: PolicyEffect[] = []
      const seen = new Set<string>()
      const effectBase = childPath(base, 'effects')
      const limit = Math.min(read.items.length, POLICY_LIMITS.maxEffects)
      let listOk = read.items.length <= POLICY_LIMITS.maxEffects
      for (let index = 0; index < limit; index += 1) {
        const item = read.items[index]
        const path = indexPath(effectBase, index)
        if (typeof item !== 'string') {
          addIssue(issues, path, 'policy.invalid_type', `Expected string, got ${actualType(item)}`, {
            expected: 'string',
            actual: actualType(item),
          })
          listOk = false
          continue
        }
        if (!POLICY_EFFECTS.has(item)) {
          addIssue(issues, path, 'effect.invalid', `Invalid policy effect "${preview(item)}"`, { value: preview(item) })
          listOk = false
          continue
        }
        if (seen.has(item)) {
          addIssue(issues, path, 'effect.duplicate', `Duplicate effect "${item}"`, { value: item })
          listOk = false
          continue
        }
        seen.add(item)
        list.push(item as PolicyEffect)
      }
      if (listOk) effects = list
      else ok = false
    }
  }

  if (hasValue(raw, 'paths')) {
    selectorCount += 1
    const read = readArray(raw, 'paths', base, issues, {
      required: true,
      nonEmpty: true,
      max: POLICY_LIMITS.maxPaths,
    })
    if (read.items === null) {
      ok = false
    } else {
      const list: string[] = []
      const seen = new Set<string>()
      const pathBase = childPath(base, 'paths')
      const limit = Math.min(read.items.length, POLICY_LIMITS.maxPaths)
      let listOk = read.items.length <= POLICY_LIMITS.maxPaths
      for (let index = 0; index < limit; index += 1) {
        const item = read.items[index]
        const path = indexPath(pathBase, index)
        const compiled = compileGlob(item)
        if (!compiled.ok) {
          addIssue(issues, path, 'pattern.invalid', compiled.message, { reason: compiled.code })
          listOk = false
          continue
        }
        if (seen.has(compiled.source)) {
          addIssue(issues, path, 'pattern.duplicate', `Duplicate path pattern "${compiled.source}"`, {
            pattern: compiled.source,
          })
          listOk = false
          continue
        }
        seen.add(compiled.source)
        list.push(compiled.source)
      }
      if (listOk) paths = list
      else ok = false
    }
  }

  if (hasValue(raw, 'agents')) {
    selectorCount += 1
    const read = readArray(raw, 'agents', base, issues, {
      required: true,
      nonEmpty: true,
      max: POLICY_LIMITS.maxAgents,
    })
    if (read.items === null) {
      ok = false
    } else {
      const list = validateAgentList(read.items, childPath(base, 'agents'), POLICY_LIMITS.maxAgents, issues)
      if (list !== null) agents = list
      else ok = false
    }
  }

  if (selectorCount === 0) {
    addIssue(issues, base, 'rule.match_empty', 'Rule match must contain at least one selector', { field: 'match' })
    ok = false
  }

  if (!ok) return null
  return {
    ...(tools === null ? {} : { tools }),
    ...(effects === null ? {} : { effects }),
    ...(paths === null ? {} : { paths }),
    ...(agents === null ? {} : { agents }),
  }
}

function validateGrantBounds(
  raw: unknown,
  base: string,
  issues: ValidationIssue<PolicyValidationCode>[],
): GrantBounds | null {
  const path = childPath(base, 'grant')
  if (!isPlainObject(raw)) {
    addIssue(issues, path, 'policy.invalid_type', `Expected object, got ${actualType(raw)}`, {
      expected: 'object',
      actual: actualType(raw),
    })
    return null
  }
  checkUnknownFields(raw, GRANT_FIELDS, path, issues)

  let ok = true
  const ttls: string[] = []
  const seenTtls: { readonly value: string; readonly ms: number | null }[] = []
  const ttlRead = readArray(raw, 'ttl', path, issues, {
    required: true,
    nonEmpty: true,
    max: POLICY_LIMITS.maxGrantTtls,
  })
  if (ttlRead.items === null) {
    ok = false
  } else {
    const ttlBase = childPath(path, 'ttl')
    const limit = Math.min(ttlRead.items.length, POLICY_LIMITS.maxGrantTtls)
    let ttlOk = ttlRead.items.length <= POLICY_LIMITS.maxGrantTtls
    for (let index = 0; index < limit; index += 1) {
      const item = ttlRead.items[index]
      const itemPath = indexPath(ttlBase, index)
      if (typeof item !== 'string') {
        addIssue(issues, itemPath, 'policy.invalid_type', `Expected string, got ${actualType(item)}`, {
          expected: 'string',
          actual: actualType(item),
        })
        ttlOk = false
        continue
      }
      const ms = item === 'session' ? null : parseDurationMs(item)
      if (item !== 'session' && ms === null) {
        addIssue(issues, itemPath, 'grant.ttl_invalid', `Invalid grant TTL "${preview(item)}"`, { value: preview(item) })
        ttlOk = false
        continue
      }
      if (seenTtls.some(entry => entry.value === item || (entry.ms !== null && ms !== null && entry.ms === ms))) {
        addIssue(issues, itemPath, 'grant.ttl_duplicate', `Duplicate grant TTL "${item}"`, { value: item })
        ttlOk = false
        continue
      }
      seenTtls.push({ value: item, ms })
      ttls.push(item)
    }
    if (ttlOk) {
      // ttls is valid
    } else {
      ok = false
    }
  }

  let maxTtl: string | null = null
  let maxTtlMs: number | null = null
  if (hasValue(raw, 'maxTtl')) {
    const maxTtlPath = childPath(path, 'maxTtl')
    const value = raw.maxTtl
    if (typeof value !== 'string') {
      addIssue(issues, maxTtlPath, 'policy.invalid_type', `Expected string, got ${actualType(value)}`, {
        expected: 'string',
        actual: actualType(value),
      })
      ok = false
    } else {
      const parsed = parseDurationMs(value)
      if (parsed === null) {
        addIssue(issues, maxTtlPath, 'grant.max_ttl_invalid', `Invalid maxTtl "${preview(value)}"`, {
          value: preview(value),
        })
        ok = false
      } else {
        maxTtl = value
        maxTtlMs = parsed
      }
    }
  }

  if (maxTtlMs !== null) {
    for (const entry of seenTtls) {
      if (entry.ms !== null && entry.ms > maxTtlMs) {
        addIssue(
          issues,
          childPath(path, 'maxTtl'),
          'grant.max_ttl_too_small',
          `maxTtl "${maxTtl ?? ''}" is smaller than TTL "${entry.value}"`,
          { ttl: entry.value, maxTtl: maxTtl ?? '' },
        )
        ok = false
        break
      }
    }
  }

  let maxUses: number | null = null
  if (!hasValue(raw, 'maxUses')) {
    addIssue(issues, childPath(path, 'maxUses'), 'policy.missing_field', 'Missing required field "maxUses"', {
      field: 'maxUses',
    })
    ok = false
  } else {
    const value = raw.maxUses
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > POLICY_LIMITS.maxUses) {
      addIssue(issues, childPath(path, 'maxUses'), 'grant.max_uses_invalid', 'maxUses must be an integer from 1 to 1000000', {
        value: preview(value),
      })
      ok = false
    } else {
      maxUses = value
    }
  }

  let subagents: boolean | null = null
  if (!hasValue(raw, 'subagents')) {
    addIssue(issues, childPath(path, 'subagents'), 'policy.missing_field', 'Missing required field "subagents"', {
      field: 'subagents',
    })
    ok = false
  } else if (typeof raw.subagents !== 'boolean') {
    addIssue(issues, childPath(path, 'subagents'), 'grant.subagents_invalid', 'subagents must be a boolean')
    ok = false
  } else {
    subagents = raw.subagents
  }

  let agents: readonly AgentSelector[] | null = null
  if (hasValue(raw, 'agents')) {
    const read = readArray(raw, 'agents', path, issues, {
      required: true,
      nonEmpty: true,
      max: POLICY_LIMITS.maxAgents,
    })
    if (read.items === null) {
      ok = false
    } else {
      const list = validateAgentList(read.items, childPath(path, 'agents'), POLICY_LIMITS.maxAgents, issues)
      if (list !== null) agents = list
      else ok = false
    }
  }

  let scopes: readonly GrantScope[] = ['call']
  if (hasValue(raw, 'scopes')) {
    const read = readArray(raw, 'scopes', path, issues, {
      required: true,
      nonEmpty: true,
      max: 2,
    })
    if (read.items === null) {
      ok = false
    } else {
      const scopeBase = childPath(path, 'scopes')
      const list: GrantScope[] = []
      const seen = new Set<string>()
      const limit = Math.min(read.items.length, 2)
      let scopeOk = read.items.length <= 2
      for (let index = 0; index < limit; index += 1) {
        const item = read.items[index]
        const itemPath = indexPath(scopeBase, index)
        if (typeof item !== 'string') {
          addIssue(issues, itemPath, 'policy.invalid_type', `Expected string, got ${actualType(item)}`, {
            expected: 'string',
            actual: actualType(item),
          })
          scopeOk = false
          continue
        }
        if (!GRANT_SCOPES.has(item)) {
          addIssue(issues, itemPath, 'grant.scope_invalid', `Invalid grant scope "${preview(item)}"`, {
            value: preview(item),
          })
          scopeOk = false
          continue
        }
        if (seen.has(item)) {
          addIssue(issues, itemPath, 'grant.scope_duplicate', `Duplicate grant scope "${item}"`, { value: item })
          scopeOk = false
          continue
        }
        seen.add(item)
        list.push(item as GrantScope)
      }
      if (scopeOk && list.length > 0) scopes = list
      else ok = false
    }
  }

  if (!ok || maxUses === null || subagents === null) return null
  return {
    ttl: ttls,
    ...(maxTtl === null ? {} : { maxTtl }),
    maxUses,
    subagents,
    ...(agents === null ? {} : { agents }),
    scopes,
  }
}

function validateRule(
  raw: unknown,
  index: number,
  issues: ValidationIssue<PolicyValidationCode>[],
  rulesById: Map<string, PolicyRule>,
): PolicyRule | null {
  const base = indexPath('$.rules', index)
  if (!isPlainObject(raw)) {
    addIssue(issues, base, 'policy.invalid_type', `Expected object, got ${actualType(raw)}`, {
      expected: 'object',
      actual: actualType(raw),
    })
    return null
  }
  checkUnknownFields(raw, RULE_FIELDS, base, issues)

  let ok = true
  let id: string | null = null
  if (!hasValue(raw, 'id')) {
    addIssue(issues, childPath(base, 'id'), 'policy.missing_field', 'Missing required field "id"', { field: 'id' })
    ok = false
  } else if (typeof raw.id !== 'string') {
    addIssue(issues, childPath(base, 'id'), 'policy.invalid_type', `Expected string, got ${actualType(raw.id)}`, {
      expected: 'string',
      actual: actualType(raw.id),
    })
    ok = false
  } else if (!RULE_ID_PATTERN.test(raw.id)) {
    addIssue(issues, childPath(base, 'id'), 'rule.id_invalid', `Invalid rule id "${preview(raw.id)}"`, {
      value: preview(raw.id),
    })
    ok = false
  } else if (rulesById.has(raw.id)) {
    addIssue(issues, childPath(base, 'id'), 'rule.duplicate_id', `Duplicate rule id "${raw.id}"`, { id: raw.id })
    ok = false
  } else {
    id = raw.id
  }

  let action: Action | null = null
  action = readAction(raw, 'action', base, issues, true)
  if (action === null) ok = false

  let match: PolicyMatch | null = null
  if (!hasValue(raw, 'match')) {
    addIssue(issues, childPath(base, 'match'), 'policy.missing_field', 'Missing required field "match"', {
      field: 'match',
    })
    ok = false
  } else {
    match = validateMatch(raw.match, childPath(base, 'match'), issues)
    if (match === null) ok = false
  }

  let grant: GrantBounds | null = null
  if (hasValue(raw, 'grant')) {
    if (action !== null && action !== 'ask') {
      addIssue(
        issues,
        childPath(base, 'grant'),
        'rule.grant_not_allowed',
        'A grant block is only allowed on ask rules',
        { action },
      )
      ok = false
    }
    grant = validateGrantBounds(raw.grant, base, issues)
    if (grant === null) ok = false
  }

  if (!ok || id === null || action === null || match === null) return null
  const rule: PolicyRule = {
    id,
    match,
    action,
    ...(grant === null ? {} : { grant }),
  }
  rulesById.set(rule.id, rule)
  return rule
}

function validateProfile(
  raw: unknown,
  index: number,
  issues: ValidationIssue<PolicyValidationCode>[],
  rulesById: ReadonlyMap<string, PolicyRule>,
  policyDefault: Action,
  profileIds: Set<string>,
): SessionProfile | null {
  const base = indexPath('$.sessionProfiles', index)
  if (!isPlainObject(raw)) {
    addIssue(issues, base, 'policy.invalid_type', `Expected object, got ${actualType(raw)}`, {
      expected: 'object',
      actual: actualType(raw),
    })
    return null
  }
  checkUnknownFields(raw, PROFILE_FIELDS, base, issues)

  let ok = true
  let id: string | null = null
  if (!hasValue(raw, 'id')) {
    addIssue(issues, childPath(base, 'id'), 'policy.missing_field', 'Missing required field "id"', { field: 'id' })
    ok = false
  } else if (typeof raw.id !== 'string') {
    addIssue(issues, childPath(base, 'id'), 'policy.invalid_type', `Expected string, got ${actualType(raw.id)}`, {
      expected: 'string',
      actual: actualType(raw.id),
    })
    ok = false
  } else if (!PROFILE_ID_PATTERN.test(raw.id)) {
    addIssue(issues, childPath(base, 'id'), 'profile.id_invalid', `Invalid profile id "${preview(raw.id)}"`, {
      value: preview(raw.id),
    })
    ok = false
  } else if (profileIds.has(raw.id)) {
    addIssue(issues, childPath(base, 'id'), 'profile.duplicate_id', `Duplicate profile id "${raw.id}"`, {
      id: raw.id,
    })
    ok = false
  } else {
    id = raw.id
  }

  let title: LocalizedText | null = null
  if (hasValue(raw, 'title')) {
    title = readTitle(raw.title, childPath(base, 'title'), issues)
    if (title === null) ok = false
  }

  let defaultAction: Action | null = null
  if (hasValue(raw, 'defaultAction')) {
    const read = readAction(raw, 'defaultAction', base, issues, false)
    if (read === null) {
      ok = false
    } else {
      if (ACTION_STRICTNESS[read] < ACTION_STRICTNESS[policyDefault]) {
        addIssue(
          issues,
          childPath(base, 'defaultAction'),
          'profile.default_action_loosen',
          `Profile action "${read}" is weaker than policy defaultAction "${policyDefault}"`,
          { policyAction: policyDefault, action: read },
        )
        ok = false
      } else {
        defaultAction = read
      }
    }
  }

  const rules: RuleTightening[] = []
  const read = readArray(raw, 'rules', base, issues, {
    required: false,
    nonEmpty: false,
    max: POLICY_LIMITS.maxProfileRules,
  })
  if (read.present && read.items === null) ok = false
  if (read.items !== null) {
    const rulesBase = childPath(base, 'rules')
    const limit = Math.min(read.items.length, POLICY_LIMITS.maxProfileRules)
    const seenRules = new Set<string>()
    let rulesOk = read.items.length <= POLICY_LIMITS.maxProfileRules
    for (let ruleIndex = 0; ruleIndex < limit; ruleIndex += 1) {
      const item = read.items[ruleIndex]
      const itemBase = indexPath(rulesBase, ruleIndex)
      if (!isPlainObject(item)) {
        addIssue(issues, itemBase, 'policy.invalid_type', `Expected object, got ${actualType(item)}`, {
          expected: 'object',
          actual: actualType(item),
        })
        rulesOk = false
        continue
      }
      checkUnknownFields(item, TIGHTENING_FIELDS, itemBase, issues)
      let itemOk = true
      let ruleId: string | null = null
      if (!hasValue(item, 'ruleId')) {
        addIssue(issues, childPath(itemBase, 'ruleId'), 'policy.missing_field', 'Missing required field "ruleId"', {
          field: 'ruleId',
        })
        itemOk = false
      } else if (typeof item.ruleId !== 'string') {
        addIssue(
          issues,
          childPath(itemBase, 'ruleId'),
          'policy.invalid_type',
          `Expected string, got ${actualType(item.ruleId)}`,
          { expected: 'string', actual: actualType(item.ruleId) },
        )
        itemOk = false
      } else if (!RULE_ID_PATTERN.test(item.ruleId)) {
        addIssue(issues, childPath(itemBase, 'ruleId'), 'rule.id_invalid', `Invalid rule id "${preview(item.ruleId)}"`, {
          value: preview(item.ruleId),
        })
        itemOk = false
      } else if (!rulesById.has(item.ruleId)) {
        addIssue(
          issues,
          childPath(itemBase, 'ruleId'),
          'profile.rule_unknown',
          `Unknown rule id "${item.ruleId}"`,
          { ruleId: item.ruleId },
        )
        itemOk = false
      } else if (seenRules.has(item.ruleId)) {
        addIssue(
          issues,
          childPath(itemBase, 'ruleId'),
          'profile.rule_duplicate',
          `Duplicate rule tightening "${item.ruleId}"`,
          { ruleId: item.ruleId },
        )
        itemOk = false
      } else {
        ruleId = item.ruleId
      }

      const action = readAction(item, 'action', itemBase, issues, true)
      if (action === null) itemOk = false
      if (ruleId !== null && action !== null) {
        const policyRule = rulesById.get(ruleId)
        if (policyRule !== undefined && ACTION_STRICTNESS[action] < ACTION_STRICTNESS[policyRule.action]) {
          addIssue(
            issues,
            childPath(itemBase, 'action'),
            'profile.tightening_loosen',
            `Profile action "${action}" is weaker than policy action "${policyRule.action}" for rule "${ruleId}"`,
            { ruleId, policyAction: policyRule.action, action },
          )
          itemOk = false
        }
      }

      if (itemOk && ruleId !== null && action !== null) {
        seenRules.add(ruleId)
        rules.push({ ruleId, action })
      } else {
        rulesOk = false
      }
    }
    if (!rulesOk) ok = false
  }

  if (!ok || id === null) return null
  const profile: SessionProfile = {
    id,
    ...(title === null ? {} : { title }),
    ...(defaultAction === null ? {} : { defaultAction }),
    rules,
  }
  profileIds.add(profile.id)
  return profile
}

/**
 * Validate a parsed JSON policy document and return a normalized `Policy`.
 */
export function validatePolicy(raw: unknown): PolicyParseResult {
  const issues: ValidationIssue<PolicyValidationCode>[] = []
  if (!isPlainObject(raw)) {
    addIssue(issues, '$', 'policy.not_object', `Policy must be an object, got ${actualType(raw)}`)
    return { ok: false, errors: issues }
  }
  checkUnknownFields(raw, ROOT_FIELDS, '$', issues)

  if (!hasValue(raw, 'version')) {
    addIssue(issues, '$.version', 'policy.missing_field', 'Missing required field "version"', { field: 'version' })
  } else if (typeof raw.version !== 'number') {
    addIssue(issues, '$.version', 'policy.invalid_type', `Expected number, got ${actualType(raw.version)}`, {
      expected: 'number',
      actual: actualType(raw.version),
    })
  } else if (raw.version !== 1) {
    addIssue(issues, '$.version', 'policy.unsupported_version', `Unsupported policy version ${raw.version}`, {
      version: raw.version,
    })
  }

  let tenantId: string | null = null
  if (!hasValue(raw, 'tenantId')) {
    addIssue(issues, '$.tenantId', 'policy.missing_field', 'Missing required field "tenantId"', {
      field: 'tenantId',
    })
  } else if (typeof raw.tenantId !== 'string') {
    addIssue(issues, '$.tenantId', 'policy.invalid_type', `Expected string, got ${actualType(raw.tenantId)}`, {
      expected: 'string',
      actual: actualType(raw.tenantId),
    })
  } else if (!TENANT_ID_PATTERN.test(raw.tenantId)) {
    addIssue(issues, '$.tenantId', 'tenant.invalid', `Invalid tenantId "${preview(raw.tenantId)}"`, {
      value: preview(raw.tenantId),
    })
  } else {
    tenantId = raw.tenantId
  }

  const defaultAction = readAction(raw, 'defaultAction', '$', issues, false) ?? 'deny'

  const rules: PolicyRule[] = []
  const rulesById = new Map<string, PolicyRule>()
  let rulesOk = true
  const rulesRead = readArray(raw, 'rules', '$', issues, {
    required: true,
    nonEmpty: false,
    max: POLICY_LIMITS.maxRules,
  })
  if (rulesRead.items === null) {
    if (rulesRead.present) rulesOk = false
    else rulesOk = false
  } else {
    const limit = Math.min(rulesRead.items.length, POLICY_LIMITS.maxRules)
    let listOk = rulesRead.items.length <= POLICY_LIMITS.maxRules
    for (let index = 0; index < limit; index += 1) {
      const rule = validateRule(rulesRead.items[index], index, issues, rulesById)
      if (rule === null) listOk = false
      else rules.push(rule)
    }
    if (!listOk) rulesOk = false
  }
  if (!rulesOk) {
    // errors already collected for the array or its items
  }

  const sessionProfiles: SessionProfile[] = []
  const profileIds = new Set<string>()
  let profilesOk = true
  if (hasValue(raw, 'sessionProfiles')) {
    const read = readArray(raw, 'sessionProfiles', '$', issues, {
      required: false,
      nonEmpty: false,
      max: POLICY_LIMITS.maxProfiles,
    })
    if (read.items === null) {
      profilesOk = false
    } else {
      const limit = Math.min(read.items.length, POLICY_LIMITS.maxProfiles)
      let listOk = read.items.length <= POLICY_LIMITS.maxProfiles
      for (let index = 0; index < limit; index += 1) {
        const profile = validateProfile(read.items[index], index, issues, rulesById, defaultAction, profileIds)
        if (profile === null) listOk = false
        else sessionProfiles.push(profile)
      }
      if (!listOk) profilesOk = false
    }
  }
  if (!profilesOk) {
    // errors already collected for the array or its items
  }

  if (issues.length > 0 || tenantId === null || !rulesOk || !profilesOk) {
    return { ok: false, errors: issues }
  }
  return {
    ok: true,
    policy: {
      version: 1,
      tenantId,
      defaultAction,
      rules,
      sessionProfiles,
    },
  }
}

/**
 * Parse policy JSON text (`JSON.parse` only) and validate it.
 */
export function parsePolicyJson(text: unknown): PolicyParseResult {
  if (typeof text !== 'string') {
    const actual = actualType(text)
    return {
      ok: false,
      errors: [{
        path: '$',
        code: 'policy.invalid_type',
        params: { expected: 'string', actual },
        message: `Policy JSON must be a string, got ${actual}`,
      }],
    }
  }
  if (text.length > POLICY_LIMITS.maxTextLength) {
    return {
      ok: false,
      errors: [{
        path: '$',
        code: 'policy.too_large',
        params: { max: POLICY_LIMITS.maxTextLength },
        message: `Policy JSON exceeds ${POLICY_LIMITS.maxTextLength} characters`,
      }],
    }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return {
      ok: false,
      errors: [{
        path: '$',
        code: 'policy.invalid_json',
        message: 'Policy JSON is not valid JSON',
      }],
    }
  }
  return validatePolicy(parsed)
}
