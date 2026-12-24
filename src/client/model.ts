/**
 * Pure browser-side model helpers: grant summaries, EN/RU formatting,
 * validation-error localization, approval option projection and session
 * settings drafts. No React, DOM, DSH or Node APIs live here.
 */

import { ACTION_STRICTNESS, isAction, POLICY_LIMITS } from '../core/index.ts'
import type {
  Action,
  AgentSelector,
  Grant,
  GrantScope,
  GrantSource,
  GrantStatus,
  Policy,
  PolicyEffect,
  SessionProfile,
  SessionSettings,
  ValidationIssue,
} from '../core/index.ts'
import type {
  GrantFormState,
  PolicyFormState,
  ProfileFormState,
  RuleFormState,
} from './policy-form.ts'
import { policyFormFromPolicy, policyJsonFromForm } from './policy-form.ts'
import {
  ACCESS_GRANTS_APPROVAL_ID,
  isApprovalMetadata,
  type ApprovalChoiceKind,
  type ApprovalQuestionMetadata,
} from '../shared/approval.ts'

/** Browser translation function shape (matches `ctx.locale.bind`). */
export type Translate = (key: string, params?: Record<string, unknown>) => string

export interface GrantView extends Grant {
  readonly status: GrantStatus
  readonly remainingUses: number
}

export interface PolicyHostErrorLike {
  readonly code: string
  readonly message: string
  readonly issues?: readonly ValidationIssue[]
}

export interface PolicyView {
  readonly ok: boolean
  readonly hash: string | null
  readonly loadedAt: number | null
  readonly text: string | null
  readonly policy: Policy | null
  readonly error: PolicyHostErrorLike | null
  readonly errorAt: number | null
}

export interface RuntimeSnapshotView {
  readonly plugin: 'dsh-access-grants'
  readonly tenantId: string
  readonly locale: 'en' | 'ru'
  readonly policy: PolicyView
  readonly grants: readonly GrantView[]
  readonly settings: SessionSettings | null
  readonly errors: {
    readonly policy: PolicyHostErrorLike | null
    readonly storage: { readonly code: string; readonly message: string } | null
    readonly audit: string | null
  }
}

export interface GrantSummary {
  readonly activeCount: number
  readonly expiringSoon: boolean
  readonly active: readonly GrantView[]
}

export interface ApprovalChoiceView {
  readonly kind: ApprovalChoiceKind
  readonly ttl?: string
  /** Localized label shown by our card. */
  readonly label: string
  /** Exact option label the host expects in the answer. */
  readonly hostLabel: string
}

export interface ApprovalQuestionLike {
  readonly id?: unknown
  readonly options?: readonly { readonly label?: unknown }[]
  readonly accessGrantsApproval?: unknown
}

export interface ApprovalCardData {
  readonly metadata: ApprovalQuestionMetadata
  readonly choices: readonly ApprovalChoiceView[]
  readonly defaultKind: ApprovalChoiceKind
}

export interface SettingsDraft {
  readonly profileId: string
  readonly tightenings: Readonly<Record<string, Action | ''>>
}

const EXPIRING_SOON_MS = 5 * 60_000
const ACTIONS: readonly Action[] = ['allow', 'ask', 'deny']
const DURATION_PATTERN = /^([1-9][0-9]{0,8})(ms|s|m|h|d)$/

/** Default-action choices in the order shown by the visual editor (safest first). */
export const DEFAULT_ACTION_CHOICES: readonly Action[] = ['deny', 'ask', 'allow']
/** Policy-level effects offered as checkboxes in the rule editor. */
export const POLICY_EFFECT_CHOICES: readonly PolicyEffect[] = ['read', 'write', 'delete', 'execute', 'network']
/** Known DSH tool names offered as quick suggestions; arbitrary names remain editable. */
export const DSH_TOOL_SUGGESTIONS: readonly string[] = [
  'read',
  'read_image',
  'write',
  'edit',
  'apply_patch',
  'glob',
  'grep',
  'bash',
  'run_code',
  'web_search',
  'web_fetch',
]
/** Common grant TTL presets; any valid duration can still be typed manually. */
export const GRANT_TTL_PRESETS: readonly string[] = ['15m', '1h', 'session']

/** Safe deny-by-default draft for the first-run policy editor (never auto-saved). */
export function defaultPolicyDraft(tenantId: string): string {
  const tenant = tenantId.trim().length > 0 ? tenantId : 'personal'
  return `${JSON.stringify({
    version: 1,
    tenantId: tenant,
    defaultAction: 'deny',
    rules: [],
    sessionProfiles: [],
  }, null, 2)}\n`
}

function isFirstRunPolicyView(view: Pick<PolicyView, 'text' | 'policy' | 'error'>): boolean {
  return view.text === null
    && view.policy === null
    && (view.error === null || view.error.code === 'policy.read_failed')
}

/** Initial editor text: loaded text, or a safe deny-by-default first-run draft. */
export function initialPolicyEditorText(
  view: Pick<PolicyView, 'text' | 'policy' | 'error'>,
  tenantId: string,
): string {
  const source = view.text ?? ''
  if (source === '' && isFirstRunPolicyView(view)) {
    return defaultPolicyDraft(tenantId)
  }
  return source
}

function sanitizeIdBase(raw: string, fallback: string): string {
  const cleaned = raw.trim().replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[^A-Za-z0-9]+/, '')
  return cleaned.length > 0 ? cleaned : fallback
}

/** Build a unique copy id by appending `-copy`, `-copy-2`, ... within the id limit. */
export function nextCopyId(
  baseId: string,
  existingIds: readonly string[],
  maxLength: number = POLICY_LIMITS.maxRuleIdLength,
): string {
  const existing = new Set(existingIds.map(id => id.trim()))
  const baseFull = sanitizeIdBase(baseId, 'copy')
  for (let counter = 1; ; counter += 1) {
    const suffix = counter === 1 ? '-copy' : `-copy-${String(counter)}`
    const room = Math.max(1, maxLength - suffix.length)
    const base = baseFull.slice(0, room).replace(/[._-]+$/, '') || 'c'
    const candidate = `${base}${suffix}`
    if (!existing.has(candidate)) return candidate
  }
}

function nextNumberedId(prefix: string, existingIds: readonly string[], maxLength: number): string {
  const existing = new Set(existingIds.map(id => id.trim()))
  for (let counter = 1; ; counter += 1) {
    const suffix = `-${String(counter)}`
    const base = prefix.slice(0, Math.max(1, maxLength - suffix.length))
    const candidate = `${base}${suffix}`
    if (!existing.has(candidate)) return candidate
  }
}

function cloneGrantForm(grant: GrantFormState): GrantFormState {
  return {
    ttl: [...grant.ttl],
    ...(grant.maxTtl === undefined ? {} : { maxTtl: grant.maxTtl }),
    maxUses: grant.maxUses,
    subagents: grant.subagents,
    ...(grant.agents === undefined ? {} : { agents: [...grant.agents] }),
    scopes: [...grant.scopes],
  }
}

/** Conservative default grant bounds when a grant block is first enabled on an ask rule. */
export function defaultGrantForm(): GrantFormState {
  return { ttl: ['15m'], maxUses: 1, subagents: false, scopes: ['call'] }
}

/** New rule draft: deny by default until the owner explicitly chooses another action. */
export function newRuleForm(existingRules: readonly RuleFormState[]): RuleFormState {
  return {
    id: nextNumberedId('rule', existingRules.map(rule => rule.id), POLICY_LIMITS.maxRuleIdLength),
    action: 'deny',
    match: { tools: [], effects: [], paths: [], agents: [] },
  }
}

/** Deep-clone a rule under a unique id; grant bounds are preserved only for ask rules. */
export function duplicateRuleForm(
  rule: RuleFormState,
  existingRules: readonly RuleFormState[],
): RuleFormState {
  const id = nextCopyId(rule.id, existingRules.map(item => item.id), POLICY_LIMITS.maxRuleIdLength)
  const match = {
    tools: [...rule.match.tools],
    effects: [...rule.match.effects],
    paths: [...rule.match.paths],
    agents: [...rule.match.agents],
  }
  return {
    id,
    action: rule.action,
    match,
    ...(rule.action === 'ask' && rule.grant !== undefined ? { grant: cloneGrantForm(rule.grant) } : {}),
  }
}

/** Change a rule action; grant bounds are allowed only on ask rules and cleared otherwise. */
export function changeRuleAction(rule: RuleFormState, action: Action): RuleFormState {
  if (action === 'ask' && rule.grant !== undefined) {
    return { id: rule.id, action, match: rule.match, grant: rule.grant }
  }
  return { id: rule.id, action, match: rule.match }
}

/** Enable (with safe defaults) or remove the grant block of an ask rule. */
export function withRuleGrant(rule: RuleFormState, enabled: boolean): RuleFormState {
  if (rule.action !== 'ask') return rule
  if (enabled) {
    return rule.grant === undefined
      ? { id: rule.id, action: rule.action, match: rule.match, grant: defaultGrantForm() }
      : rule
  }
  return { id: rule.id, action: rule.action, match: rule.match }
}

/** New session profile draft with an empty title and no tightenings. */
export function newProfileForm(existingProfiles: readonly ProfileFormState[]): ProfileFormState {
  return {
    id: nextNumberedId('profile', existingProfiles.map(profile => profile.id), POLICY_LIMITS.maxProfileIdLength),
    titleEn: '',
    titleRu: '',
    rules: [],
  }
}

/** Deep-clone a session profile under a unique id. */
export function duplicateProfileForm(
  profile: ProfileFormState,
  existingProfiles: readonly ProfileFormState[],
): ProfileFormState {
  return {
    id: nextCopyId(profile.id, existingProfiles.map(item => item.id), POLICY_LIMITS.maxProfileIdLength),
    titleEn: profile.titleEn,
    titleRu: profile.titleRu,
    ...(profile.defaultAction === undefined ? {} : { defaultAction: profile.defaultAction }),
    rules: profile.rules.map(tightening => ({ ruleId: tightening.ruleId, action: tightening.action })),
  }
}

/** Next stricter action for a rule tightening; a deny rule has no stricter action. */
export function nextTighteningAction(action: Action): Action {
  return ruleActionChoices(action).find(candidate => candidate !== action) ?? action
}

/** Display title for an editable session profile in the active UI locale. */
export function profileFormDisplayTitle(
  profile: Pick<ProfileFormState, 'id' | 'titleEn' | 'titleRu'>,
  locale: 'en' | 'ru',
): string {
  const selected = locale === 'ru' ? profile.titleRu : profile.titleEn
  if (selected.trim().length > 0) return selected
  const fallback = locale === 'ru' ? profile.titleEn : profile.titleRu
  if (fallback.trim().length > 0) return fallback
  return profile.id.length > 0 ? profile.id : '—'
}

export interface AgentSelectorParts {
  readonly main: boolean
  readonly subagent: boolean
  readonly other: readonly string[]
}

/** Split fixed agent role checkboxes from free-form preset selectors. */
export function splitAgentSelectors(agents: readonly string[]): AgentSelectorParts {
  return {
    main: agents.includes('main'),
    subagent: agents.includes('subagent'),
    other: agents.filter(value => value !== 'main' && value !== 'subagent'),
  }
}

/** Toggle the fixed `main`/`subagent` selector while preserving other selectors. */
export function toggleAgentSelector(
  agents: readonly AgentSelector[],
  selector: 'main' | 'subagent',
  checked: boolean,
): readonly AgentSelector[] {
  const present = agents.includes(selector)
  if (checked) return present ? agents : [...agents, selector]
  return present ? agents.filter(value => value !== selector) : agents
}

/** Compose agent selectors from role checkboxes and one-selector-per-line text. */
export function composeAgentSelectors(
  main: boolean,
  subagent: boolean,
  otherText: string,
): readonly AgentSelector[] {
  const result: AgentSelector[] = []
  if (main) result.push('main')
  if (subagent) result.push('subagent')
  if (otherText.length > 0) {
    for (const line of otherText.replace(/\r\n?/g, '\n').split('\n')) {
      const trimmed = line.trim()
      if (trimmed === 'main' || trimmed === 'subagent') continue
      result.push(trimmed as AgentSelector)
    }
  }
  return result
}

/** Localized one-line summary of a rule's match selectors for the rules list. */
export function ruleConditionSummary(rule: RuleFormState, t: Translate): string {
  const parts: string[] = []
  const tools = rule.match.tools.map(value => value.trim()).filter(value => value.length > 0)
  const effects = rule.match.effects.filter(value => typeof value === 'string' && value.length > 0)
  const paths = rule.match.paths.map(value => value.trim()).filter(value => value.length > 0)
  const agents = rule.match.agents.map(value => value.trim()).filter(value => value.length > 0)
  if (tools.length > 0) parts.push(t('policy.summary.tools', { value: tools.join(', ') }))
  if (effects.length > 0) {
    parts.push(t('policy.summary.effects', { value: effects.map(effect => effectLabel(effect, t)).join(', ') }))
  }
  if (paths.length > 0) parts.push(t('policy.summary.paths', { value: paths.join(', ') }))
  if (agents.length > 0) parts.push(t('policy.summary.agents', { value: agents.join(', ') }))
  return parts.length === 0 ? t('policy.summary.none') : parts.join(' · ')
}

export type PolicyEditorMode = 'form' | 'json'

export interface InitialPolicyEditorState {
  readonly mode: PolicyEditorMode
  readonly form: PolicyFormState | null
  readonly text: string
  readonly firstRunDraft: boolean
  readonly baseline: string
}

/**
 * Initial shared editor state for the visual policy editor and JSON fallback:
 * a valid loaded policy or the first-run deny-by-default draft opens in form
 * mode, while an unreadable/invalid policy stays in the JSON editor.
 */
export function initialPolicyEditorState(
  view: Pick<PolicyView, 'text' | 'policy' | 'error'>,
  tenantId: string,
): InitialPolicyEditorState {
  const initialText = initialPolicyEditorText(view, tenantId)
  if (view.policy !== null) {
    const form = policyFormFromPolicy(view.policy)
    const tenant = tenantId.trim().length > 0 ? tenantId : view.policy.tenantId
    const text = policyJsonFromForm(form, tenant)
    return { mode: 'form', form, text, firstRunDraft: false, baseline: text }
  }
  const firstRunDraft = isFirstRunPolicyView(view) && initialText.trim().length > 0
  if (firstRunDraft) {
    const tenant = tenantId.trim().length > 0 ? tenantId : 'personal'
    return {
      mode: 'form',
      form: {
        tenantId: tenant,
        defaultAction: 'deny',
        rules: [],
        sessionProfiles: [],
      },
      text: initialText,
      firstRunDraft: true,
      baseline: initialText,
    }
  }
  return { mode: 'json', form: null, text: initialText, firstRunDraft: false, baseline: initialText }
}

/** Remaining uses of a grant, preferring the host-computed snapshot value. */
export function grantRemainingUses(grant: GrantView): number {
  if (typeof grant.remainingUses === 'number' && Number.isFinite(grant.remainingUses)) {
    return Math.max(0, grant.remainingUses)
  }
  return Math.max(0, grant.maxUses - grant.usesUsed)
}

/** Whether a grant is active at client wall-clock time (fail closed on malformed status). */
export function grantIsActiveAt(grant: GrantView, now: number): boolean {
  if (typeof now !== 'number' || !Number.isFinite(now) || now < 0) return false
  if (grant.revoked) return false
  if (grant.status !== 'active') return false
  if (!Number.isFinite(grant.issuedAt) || now < grant.issuedAt) return false
  if (grant.expiresAt !== null && (!Number.isFinite(grant.expiresAt) || now >= grant.expiresAt)) return false
  if (!Number.isInteger(grant.usesUsed) || !Number.isInteger(grant.maxUses)) return false
  return grantRemainingUses(grant) > 0 && grant.usesUsed < grant.maxUses
}

/** Whether the grant is active and close to expiry or exhaustion. */
export function grantIsExpiringSoon(grant: GrantView, now: number, thresholdMs = EXPIRING_SOON_MS): boolean {
  if (!grantIsActiveAt(grant, now)) return false
  if (grant.expiresAt !== null && grant.expiresAt - now <= thresholdMs) return true
  return grantRemainingUses(grant) <= 1
}

/** Count and sort the session's active grants for the header chip and panel. */
export function summarizeGrants(grants: readonly GrantView[], now: number): GrantSummary {
  const active = grants
    .filter(grant => grantIsActiveAt(grant, now))
    .slice()
    .sort((left, right) => {
      if (left.expiresAt === null && right.expiresAt !== null) return 1
      if (left.expiresAt !== null && right.expiresAt === null) return -1
      if (left.expiresAt !== null && right.expiresAt !== null && left.expiresAt !== right.expiresAt) {
        return left.expiresAt - right.expiresAt
      }
      return left.id < right.id ? -1 : left.id > right.id ? 1 : 0
    })
  return {
    activeCount: active.length,
    expiringSoon: active.some(grant => grantIsExpiringSoon(grant, now)),
    active,
  }
}

interface ParsedDuration {
  readonly amount: number
  readonly unit: 'ms' | 's' | 'm' | 'h' | 'd'
}

function parseDuration(ttl: string): ParsedDuration | null {
  const match = DURATION_PATTERN.exec(ttl)
  if (match === null || match[1] === undefined || match[2] === undefined) return null
  return {
    amount: Number(match[1]),
    unit: match[2] as ParsedDuration['unit'],
  }
}

function formatUnit(amount: number, unit: ParsedDuration['unit'], t: Translate): string {
  return t(`unit.${unit}`, { count: amount })
}

/** Format a grant TTL option (`15m`, `session`, ...) in the active UI locale. */
export function formatTtl(ttl: string, t: Translate): string {
  if (ttl === 'session') return t('ttl.session')
  const parsed = parseDuration(ttl)
  if (parsed === null) return ttl
  return formatUnit(parsed.amount, parsed.unit, t)
}

/** Format a positive millisecond duration with the largest whole-ish unit. */
export function formatDurationMs(ms: number, t: Translate): string {
  if (!Number.isFinite(ms) || ms <= 0) return formatUnit(0, 's', t)
  if (ms >= 86_400_000) return formatUnit(Math.ceil(ms / 86_400_000), 'd', t)
  if (ms >= 3_600_000) return formatUnit(Math.ceil(ms / 3_600_000), 'h', t)
  if (ms >= 60_000) return formatUnit(Math.ceil(ms / 60_000), 'm', t)
  if (ms >= 1000) return formatUnit(Math.ceil(ms / 1000), 's', t)
  return formatUnit(Math.ceil(ms), 'ms', t)
}

/** Format remaining grant lifetime; null expiry means end of session. */
export function formatRemaining(expiresAt: number | null, now: number, t: Translate): string {
  if (expiresAt === null) return t('ttl.session')
  if (!Number.isFinite(expiresAt) || !Number.isFinite(now) || expiresAt <= now) return t('time.expired')
  return t('time.remaining', { time: formatDurationMs(expiresAt - now, t) })
}

/** Localized short date/time for grant and audit timestamps. */
export function formatDateTime(timestamp: number, locale: 'en' | 'ru'): string {
  if (typeof timestamp !== 'number' || !Number.isFinite(timestamp)) return '—'
  const tag = locale === 'ru' ? 'ru-RU' : 'en-US'
  try {
    return new Intl.DateTimeFormat(tag, { dateStyle: 'short', timeStyle: 'short' }).format(new Date(timestamp))
  } catch {
    return new Date(timestamp).toLocaleString()
  }
}

function localizedOr(key: string, fallback: string, t: Translate): string {
  const localized = t(key)
  return localized === key ? fallback : localized
}

/** Localize an effect code while keeping unknown future effects readable. */
export function effectLabel(effect: string, t: Translate): string {
  return localizedOr(`effect.${effect}`, effect, t)
}

/** Localize a rule action code. */
export function actionLabel(action: Action, t: Translate): string {
  return localizedOr(`action.${action}`, action, t)
}

/** Localize a grant source code. */
export function sourceLabel(source: GrantSource, t: Translate): string {
  return localizedOr(`source.${source}`, source, t)
}

/** Localize a grant status code. */
export function statusLabel(status: GrantStatus, t: Translate): string {
  return localizedOr(`status.${status}`, status, t)
}

/** Localize a grant scope code. */
export function scopeLabel(scope: GrantScope, t: Translate): string {
  return localizedOr(`scope.${scope}`, scope, t)
}

/** Localize a grant/audit actor identifier (`owner`), keeping unknown actors readable. */
export function actorLabel(actor: string, t: Translate): string {
  return localizedOr(`actor.${actor}`, actor, t)
}

/** Localize an audit event type. */
export function auditTypeLabel(type: string, t: Translate): string {
  return localizedOr(`audit.type.${type}`, type, t)
}

function hasUnresolvedPlaceholder(text: string): boolean {
  return /\{[A-Za-z0-9_]+\}/.test(text)
}

/** Localize one core validation issue by code; unknown codes keep the server message. */
export function localizeIssue(issue: ValidationIssue, t: Translate): string {
  const key = `error.${issue.code}`
  const params: Record<string, unknown> = { ...(issue.params ?? {}) }
  const localized = t(key, params)
  if (localized !== key && !hasUnresolvedPlaceholder(localized)) return localized
  return issue.message.length > 0 ? issue.message : issue.code
}

/** Localize a host policy error (with issues when present) and keep diagnostics. */
export function localizePolicyError(error: PolicyHostErrorLike, t: Translate): string {
  if (error.issues !== undefined && error.issues.length > 0) {
    return error.issues
      .map(issue => `${issue.path}: ${localizeIssue(issue, t)}`)
      .join('; ')
  }
  const key = `error.${error.code}`
  const localized = t(key)
  const usable = localized !== key && !hasUnresolvedPlaceholder(localized)
  if (!usable) return error.message.length > 0 ? error.message : error.code
  if (error.message.length > 0 && error.message !== localized) {
    return `${localized} (${error.message})`
  }
  return localized
}

/** Whether a rule can be tightened to the given action. */
export function ruleActionChoices(action: Action): readonly Action[] {
  return ACTIONS.filter(candidate => ACTION_STRICTNESS[candidate] >= ACTION_STRICTNESS[action])
}

/** Display title for a session profile in the active UI locale. */
export function profileDisplayTitle(profile: SessionProfile, locale: 'en' | 'ru'): string {
  if (profile.title !== undefined) {
    const selected = profile.title[locale]
    if (typeof selected === 'string' && selected.length > 0) return selected
    if (profile.title.en.length > 0) return profile.title.en
  }
  return profile.id
}

/** Build the editable session-settings draft from stored settings. */
export function settingsDraftFrom(settings: SessionSettings | null, policy: Policy | null): SettingsDraft {
  const tightenings: Record<string, Action | ''> = {}
  if (settings !== null && Array.isArray(settings.tightenings)) {
    for (const tightening of settings.tightenings) {
      if (typeof tightening?.ruleId === 'string' && isAction(tightening.action)) {
        tightenings[tightening.ruleId] = tightening.action
      }
    }
  }
  if (policy !== null) {
    for (const ruleId of Object.keys(tightenings)) {
      if (!policy.rules.some(rule => rule.id === ruleId)) delete tightenings[ruleId]
    }
  }
  return {
    profileId: settings?.profileId ?? '',
    tightenings,
  }
}

/** Build the owner-only `setSessionSettings` request payload; empty draft clears settings. */
export function buildSessionSettingsUpdate(
  sessionId: string,
  draft: SettingsDraft,
  policy: Policy,
): { readonly sessionId: string; readonly settings: Omit<SessionSettings, 'sessionId'> | null } {
  const profileId = draft.profileId.trim()
  const tightenings: { readonly ruleId: string; readonly action: Action }[] = []
  for (const rule of policy.rules) {
    const chosen = draft.tightenings[rule.id]
    if (chosen === undefined || chosen === '') continue
    if (!isAction(chosen)) continue
    if (chosen === rule.action) continue
    if (!ruleActionChoices(rule.action).includes(chosen)) continue
    tightenings.push({ ruleId: rule.id, action: chosen })
  }
  if (profileId.length === 0 && tightenings.length === 0) {
    return { sessionId, settings: null }
  }
  return {
    sessionId,
    settings: {
      ...(profileId.length === 0 ? {} : { profileId }),
      ...(tightenings.length === 0 ? {} : { tightenings }),
    },
  }
}

/** Map one approval metadata choice to its localized label. */
export function approvalChoiceLabel(kind: ApprovalChoiceKind, ttl: string | undefined, t: Translate): string {
  if (kind === 'deny') return t('approval.deny')
  if (kind === 'once') return t('approval.once')
  if (ttl === 'session' || ttl === undefined) return t('approval.ttlSession')
  return t('approval.ttl', { duration: formatTtl(ttl, t) })
}

/**
 * Whether a user-question item is a plugin-owned approval question whose
 * metadata matches the offered option labels. Any mismatch means the generic
 * DSH question card must handle it instead.
 */
export function isAccessGrantsApprovalQuestion(question: ApprovalQuestionLike): boolean {
  if (question.id !== ACCESS_GRANTS_APPROVAL_ID) return false
  if (!isApprovalMetadata(question.accessGrantsApproval)) return false
  const metadata = question.accessGrantsApproval
  const offered = question.options ?? []
  if (offered.length !== metadata.options.length) return false
  return metadata.options.every((option, index) => offered[index]?.label === option.label)
}

/**
 * Validate and project an approval question for the dedicated card.
 * Returns null whenever the question is not ours or metadata does not match
 * the offered option labels, letting DSH's generic card handle it instead.
 */
export function approvalChoices(question: ApprovalQuestionLike, t: Translate): ApprovalChoiceView[] | null {
  if (!isAccessGrantsApprovalQuestion(question)) return null
  if (!isApprovalMetadata(question.accessGrantsApproval)) return null
  const metadata = question.accessGrantsApproval
  return metadata.options.map((option): ApprovalChoiceView => ({
    kind: option.kind,
    label: approvalChoiceLabel(option.kind, option.ttl, t),
    hostLabel: option.label,
    ...(option.ttl === undefined ? {} : { ttl: option.ttl }),
  }))
}

/** Build full card data or null when the approval question must fall back to the generic card. */
export function buildApprovalCardData(question: ApprovalQuestionLike, t: Translate): ApprovalCardData | null {
  const choices = approvalChoices(question, t)
  if (choices === null) return null
  if (!isApprovalMetadata(question.accessGrantsApproval)) return null
  return {
    metadata: question.accessGrantsApproval,
    choices,
    defaultKind: defaultApprovalChoice(question.accessGrantsApproval),
  }
}

/** Safe default choice: `once` whenever offered, otherwise `deny` (fail closed). */
export function defaultApprovalChoice(metadata: ApprovalQuestionMetadata): ApprovalChoiceKind {
  return metadata.options.some(option => option.kind === 'once') ? 'once' : 'deny'
}

/** Extract a compact string field from an unknown audit entry. */
export function auditField(entry: unknown, field: string): string {
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return ''
  const value = (entry as Record<string, unknown>)[field]
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return ''
}

/** Extract the raw audit object for JSON detail rendering. */
export function auditDetailText(entry: unknown): string {
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return String(entry)
  const omitted = new Set([
    'at', 'type', 'code', 'action', 'tool', 'ruleId', 'sessionId', 'grantId', 'agentRole', 'phase', 'source', 'callId',
    'reasonCode', 'explanation',
  ])
  const rest: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(entry as Record<string, unknown>)) {
    if (!omitted.has(key) && value !== undefined) rest[key] = value
  }
  if (Object.keys(rest).length === 0) return ''
  try {
    return JSON.stringify(rest)
  } catch {
    return ''
  }
}

export function safeMessage(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message.length > 0) return error.message
  if (typeof error === 'string' && error.length > 0) return error
  if (typeof error === 'object' && error !== null && 'message' in error) {
    const message = (error as { readonly message?: unknown }).message
    if (typeof message === 'string' && message.length > 0) return message
  }
  return fallback
}

function translateErrorCode(code: string, params: Record<string, unknown>, t: Translate): string | null {
  const keys = [`error.${code}`, `error.${code.toLowerCase()}`]
  for (const key of keys) {
    const localized = t(key, params)
    if (localized !== key && !hasUnresolvedPlaceholder(localized)) return localized
  }
  return null
}

/** Localize a thrown client/Remote error by its machine code, keeping the detail. */
export function errorText(error: unknown, t: Translate): string {
  const record = typeof error === 'object' && error !== null ? error as Record<string, unknown> : undefined
  const code = record !== undefined && typeof record.code === 'string' ? record.code : ''
  const message = safeMessage(error, '')
  if (code.length > 0) {
    const localized = translateErrorCode(code, { message }, t)
    if (localized !== null) {
      return message.length > 0 && !localized.includes(message) ? `${localized} (${message})` : localized
    }
  }
  const detail = message.length > 0 ? message : (code.length > 0 ? code : t('common.unknown'))
  return t('error.request_failed', { message: detail })
}
