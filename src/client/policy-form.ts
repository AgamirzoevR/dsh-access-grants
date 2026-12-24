/**
 * Pure UI-form model for the policy v1 editor: lossless conversion between
 * validated `Policy` documents and editable form state, canonical JSON
 * serialization and validation-issue path mapping. No React, DOM, DSH or Node
 * APIs live here, and this module does not duplicate core validation.
 */

import type {
  Action,
  AgentSelector,
  GrantBounds,
  GrantScope,
  LocalizedText,
  Policy,
  PolicyEffect,
  PolicyMatch,
  PolicyRule,
  SessionProfile,
  ValidationIssue,
} from '../core/index.ts'

export interface MatchFormState {
  readonly tools: readonly string[]
  readonly effects: readonly PolicyEffect[]
  readonly paths: readonly string[]
  readonly agents: readonly AgentSelector[]
}

export interface GrantFormState {
  readonly ttl: readonly string[]
  readonly maxTtl?: string
  readonly maxUses: number
  readonly subagents: boolean
  readonly agents?: readonly AgentSelector[]
  readonly scopes: readonly GrantScope[]
}

export interface RuleFormState {
  readonly id: string
  readonly action: Action
  readonly match: MatchFormState
  readonly grant?: GrantFormState
}

export interface TighteningFormState {
  readonly ruleId: string
  readonly action: Action
}

export interface ProfileFormState {
  readonly id: string
  readonly titleEn: string
  readonly titleRu: string
  readonly defaultAction?: Action
  readonly rules: readonly TighteningFormState[]
}

export interface PolicyFormState {
  /** Read-only tenant from the config/snapshot; `policyFromForm` takes it from its argument. */
  readonly tenantId: string
  readonly defaultAction: Action
  readonly rules: readonly RuleFormState[]
  readonly sessionProfiles: readonly ProfileFormState[]
}

export type PolicyIssueTarget = 'defaultAction' | 'rule' | 'profile'

export interface PolicyIssueLocation {
  readonly target: PolicyIssueTarget
  readonly index?: number
  readonly field?: string
  readonly itemIndex?: number
}

function cleanStrings<T extends string>(values: readonly T[]): T[] {
  const cleaned: T[] = []
  for (const value of values) {
    const trimmed = value.trim()
    if (trimmed.length > 0) cleaned.push(trimmed as T)
  }
  return cleaned
}

function grantFormFromBounds(grant: GrantBounds): GrantFormState {
  return {
    ttl: [...grant.ttl],
    ...(grant.maxTtl === undefined ? {} : { maxTtl: grant.maxTtl }),
    maxUses: grant.maxUses,
    subagents: grant.subagents,
    ...(grant.agents === undefined ? {} : { agents: [...grant.agents] }),
    scopes: [...grant.scopes],
  }
}

function ruleFormFromPolicy(rule: PolicyRule): RuleFormState {
  return {
    id: rule.id,
    action: rule.action,
    match: {
      tools: [...(rule.match.tools ?? [])],
      effects: [...(rule.match.effects ?? [])],
      paths: [...(rule.match.paths ?? [])],
      agents: [...(rule.match.agents ?? [])],
    },
    ...(rule.grant === undefined ? {} : { grant: grantFormFromBounds(rule.grant) }),
  }
}

function profileFormFromPolicy(profile: SessionProfile): ProfileFormState {
  return {
    id: profile.id,
    titleEn: profile.title?.en ?? '',
    titleRu: profile.title?.ru ?? '',
    ...(profile.defaultAction === undefined ? {} : { defaultAction: profile.defaultAction }),
    rules: profile.rules.map(tightening => ({
      ruleId: tightening.ruleId,
      action: tightening.action,
    })),
  }
}

/** Build editable form state from a validated policy without mutating it. */
export function policyFormFromPolicy(policy: Policy): PolicyFormState {
  return {
    tenantId: policy.tenantId,
    defaultAction: policy.defaultAction,
    rules: policy.rules.map(rule => ruleFormFromPolicy(rule)),
    sessionProfiles: policy.sessionProfiles.map(profile => profileFormFromPolicy(profile)),
  }
}

function matchFromForm(match: MatchFormState): PolicyMatch {
  const tools = cleanStrings(match.tools)
  const effects = cleanStrings(match.effects)
  const paths = cleanStrings(match.paths)
  const agents = cleanStrings(match.agents)
  return {
    ...(tools.length === 0 ? {} : { tools }),
    ...(effects.length === 0 ? {} : { effects }),
    ...(paths.length === 0 ? {} : { paths }),
    ...(agents.length === 0 ? {} : { agents }),
  }
}

function grantFromForm(grant: GrantFormState): GrantBounds {
  const ttl = cleanStrings(grant.ttl)
  const maxTtl = grant.maxTtl === undefined ? '' : grant.maxTtl.trim()
  const agents: AgentSelector[] = grant.agents === undefined ? [] : cleanStrings(grant.agents)
  const scopes = cleanStrings(grant.scopes)
  return {
    ttl,
    ...(maxTtl.length === 0 ? {} : { maxTtl }),
    maxUses: grant.maxUses,
    subagents: grant.subagents,
    ...(agents.length === 0 ? {} : { agents }),
    scopes,
  }
}

function ruleFromForm(rule: RuleFormState): PolicyRule {
  const grant = rule.action === 'ask' && rule.grant !== undefined ? grantFromForm(rule.grant) : null
  return {
    id: rule.id.trim(),
    match: matchFromForm(rule.match),
    action: rule.action,
    ...(grant === null ? {} : { grant }),
  }
}

function profileFromForm(profile: ProfileFormState): SessionProfile {
  const en = profile.titleEn.trim()
  const ru = profile.titleRu.trim()
  const title: LocalizedText | null = en.length === 0 && ru.length === 0 ? null : { en, ru }
  return {
    id: profile.id.trim(),
    ...(title === null ? {} : { title }),
    ...(profile.defaultAction === undefined ? {} : { defaultAction: profile.defaultAction }),
    rules: profile.rules.map(tightening => ({
      ruleId: tightening.ruleId.trim(),
      action: tightening.action,
    })),
  }
}

/**
 * Serialize form state into a strict policy v1 document. Trimmed empty list
 * items and optional fields are omitted; the tenantId argument is authoritative.
 */
export function policyFromForm(form: PolicyFormState, tenantId: string): Policy {
  return {
    version: 1,
    tenantId,
    defaultAction: form.defaultAction,
    rules: form.rules.map(rule => ruleFromForm(rule)),
    sessionProfiles: form.sessionProfiles.map(profile => profileFromForm(profile)),
  }
}

/** Canonical deterministic JSON for a form state, ending with a newline. */
export function policyJsonFromForm(form: PolicyFormState, tenantId: string): string {
  return `${JSON.stringify(policyFromForm(form, tenantId), null, 2)}\n`
}

type FormFieldKind = 'single' | 'list'

const RULE_FORM_FIELDS: ReadonlyMap<string, FormFieldKind> = new Map([
  ['id', 'single'],
  ['action', 'single'],
  ['match', 'single'],
  ['match.tools', 'list'],
  ['match.effects', 'list'],
  ['match.paths', 'list'],
  ['match.agents', 'list'],
  ['grant', 'single'],
  ['grant.ttl', 'list'],
  ['grant.maxTtl', 'single'],
  ['grant.maxUses', 'single'],
  ['grant.subagents', 'single'],
  ['grant.agents', 'list'],
  ['grant.scopes', 'list'],
])

const PROFILE_FORM_FIELDS: ReadonlyMap<string, FormFieldKind> = new Map([
  ['id', 'single'],
  ['title', 'single'],
  ['title.en', 'single'],
  ['title.ru', 'single'],
  ['defaultAction', 'single'],
  ['rules', 'list'],
  ['rules.ruleId', 'list'],
  ['rules.action', 'list'],
])

interface ParsedIndexedPath {
  readonly index: number | null
  readonly field: string
  readonly itemIndex: number | null
}

function parseNonNegativeInteger(raw: string): number | null {
  if (!/^[0-9]+$/.test(raw)) return null
  const value = Number(raw)
  return Number.isSafeInteger(value) ? value : null
}

function parseIndexedPath(path: string, root: 'rules' | 'sessionProfiles'): ParsedIndexedPath | null {
  const prefix = `$.${root}`
  if (path === prefix) return { index: null, field: '', itemIndex: null }
  if (!path.startsWith(`${prefix}[`)) return null
  const close = path.indexOf(']', prefix.length + 1)
  if (close < 0) return null
  const index = parseNonNegativeInteger(path.slice(prefix.length + 1, close))
  if (index === null) return null
  let rest = path.slice(close + 1)
  if (rest === '') return { index, field: '', itemIndex: null }
  if (!rest.startsWith('.')) return null
  rest = rest.slice(1)
  if (rest.length === 0) return null

  const names: string[] = []
  let itemIndex: number | null = null
  for (const segment of rest.split('.')) {
    let name = segment
    const bracket = segment.indexOf('[')
    if (bracket >= 0) {
      if (!segment.endsWith(']')) return null
      const closeInner = segment.indexOf(']', bracket + 1)
      if (closeInner !== segment.length - 1) return null
      if (itemIndex !== null) return null
      const parsedItem = parseNonNegativeInteger(segment.slice(bracket + 1, closeInner))
      if (parsedItem === null) return null
      itemIndex = parsedItem
      name = segment.slice(0, bracket)
    }
    if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(name)) return null
    names.push(name)
  }
  return { index, field: names.join('.'), itemIndex }
}

function locationFromParsed(
  target: 'rule' | 'profile',
  parsed: ParsedIndexedPath,
  fields: ReadonlyMap<string, FormFieldKind>,
): PolicyIssueLocation | null {
  const base: PolicyIssueLocation = {
    target,
    ...(parsed.index === null ? {} : { index: parsed.index }),
  }
  if (parsed.field === '') return base
  const kind = fields.get(parsed.field)
  if (kind === undefined) return null
  if (parsed.itemIndex !== null && kind !== 'list') return null
  return {
    ...base,
    field: parsed.field,
    ...(parsed.itemIndex === null ? {} : { itemIndex: parsed.itemIndex }),
  }
}

/**
 * Map a core validation issue path to the rule/profile/field location in form
 * state. Unrecognized or non-editable paths return null and stay in the issue list.
 */
export function mapPolicyIssueToForm(issue: ValidationIssue): PolicyIssueLocation | null {
  const path = issue.path
  if (path === '$.defaultAction') return { target: 'defaultAction' }
  const rulePath = parseIndexedPath(path, 'rules')
  if (rulePath !== null) return locationFromParsed('rule', rulePath, RULE_FORM_FIELDS)
  const profilePath = parseIndexedPath(path, 'sessionProfiles')
  if (profilePath !== null) return locationFromParsed('profile', profilePath, PROFILE_FORM_FIELDS)
  return null
}
