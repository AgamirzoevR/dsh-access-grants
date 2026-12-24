/**
 * Host runtime: turns tool executions into policy decisions, runs the
 * owner approval flow, persists grants/settings through the tenant store,
 * enforces monotonic guards and writes every outcome to the audit log.
 *
 * Every failure path is fail-closed: unknown identity, unavailable/invalid
 * policy, unsafe workspace paths, corrupt storage, absent answerer, approval
 * errors, expired/revoked grants and audit failures all resolve to deny.
 */

import { randomUUID } from 'node:crypto'
import {
  ACTION_STRICTNESS,
  checkGrantAgainstRule,
  evaluate,
  grantStatus,
  parseDurationMs,
  remainingUses,
  snapshotCapability,
  validateGrantShape,
  validateSessionSettings,
  type Action,
  type AgentRole,
  type AgentSubject,
  type Decision,
  type Grant,
  type GrantCapability,
  type GrantStatus,
  type LineageNode,
  type MatchedRule,
  type Policy,
  type PolicyRule,
  type SessionSettings,
  type ValidationIssue,
} from '../core/index.ts'
import { isControlFree } from '../core/guards.ts'
import { MAX_USES } from '../core/limits.ts'
import type {
  AgentLike,
  AskUserQuestionAnswer,
  AskUserQuestionItem,
  AskUserQuestionRequest,
  PreToolDecision,
  SessionHeader,
  ToolExecution,
  UserQuestionsService,
} from '../dsh-types.ts'
import { askBlockingQuestion, classifyUserQuestionError } from '../compat/dsh.ts'
import {
  ACCESS_GRANTS_APPROVAL_ID,
  ACCESS_GRANTS_APPROVAL_KIND,
  type ApprovalQuestionMetadata,
} from '../shared/approval.ts'
import type { ResolvedHostConfig, HostLocale } from './config.ts'
import type { AuditLog } from './audit-log.ts'
import type { PolicyEvent, PolicyHostError, PolicyLoadResult, PolicyManager, PolicySaveResult } from './policy-manager.ts'
import { isInsideRoot, realpathLoose } from './policy-manager.ts'
import type { StoreError, TenantStore } from './tenant-store.ts'
import { extractCapability } from './capability.ts'
import { resolveCapabilityPaths, type ResolvedCapabilityPaths } from './path-resolution.ts'
import { hasOnlyFields, isPlainRecord, isValidSessionId as validSessionId, messageOf } from './validation.ts'

const PLUGIN_ID = 'dsh-access-grants' as const
const MAX_LINEAGE_DEPTH = 32
const ONE_TIME_TTL_MS = 60_000
const MAX_ONE_TIME_MARKERS = 1024
const MAX_REASON_LENGTH = 500
const MAX_CWD_LENGTH = 4096
const MAX_PRESET_HEADER_LENGTH = 128

export interface RuntimeOptions {
  readonly config: ResolvedHostConfig
  readonly policy: PolicyManager
  readonly store: TenantStore
  readonly audit: AuditLog
  readonly now?: () => number
  readonly headerOf: (sessionId: string) => SessionHeader | undefined
  readonly coldHeaderOf?: (sessionId: string) => Promise<SessionHeader | undefined>
  readonly rememberHeader?: (header: SessionHeader) => void
  readonly hasLiveClient?: () => boolean
  readonly askQuestions?: () => UserQuestionsService | undefined
}

export type RuntimeFailure = {
  readonly ok: false
  readonly code: string
  readonly message: string
  readonly issues?: readonly ValidationIssue[]
}

export type RuntimeResult<T> = ({ readonly ok: true } & T) | RuntimeFailure

export interface GrantView extends Grant {
  readonly status: GrantStatus
  readonly remainingUses: number
}

export interface RuntimeSnapshot {
  readonly plugin: typeof PLUGIN_ID
  readonly tenantId: string
  readonly locale: HostLocale
  readonly policy: {
    readonly ok: boolean
    readonly hash: string | null
    readonly loadedAt: number | null
    readonly text: string | null
    readonly policy: Policy | null
    readonly error: PolicyHostError | null
    readonly errorAt: number | null
  }
  readonly grants: readonly GrantView[]
  readonly settings: SessionSettings | null
  readonly errors: {
    readonly policy: PolicyHostError | null
    readonly storage: StoreError | null
    readonly audit: string | null
  }
}

interface ResolvedIdentity {
  readonly header: SessionHeader
  readonly role: Extract<AgentRole, 'main' | 'subagent'>
  readonly sessionId: string
  readonly preset?: string
  readonly lineage: readonly LineageNode[]
}

interface EvaluationContext {
  readonly decision: Decision
  readonly policy: Policy
  readonly policyHash: string
  readonly identity: ResolvedIdentity
  readonly capability: GrantCapability
  readonly resolution: ResolvedCapabilityPaths | null
  readonly agent: AgentSubject
  readonly lineage: readonly LineageNode[]
  readonly grants: readonly Grant[]
  readonly settings: SessionSettings | undefined
}

type EvaluationOutcome =
  | ({ readonly ok: true } & EvaluationContext)
  | {
    readonly ok: false
    readonly code: string
    readonly message: string
    readonly identity?: ResolvedIdentity
  }

interface OneTimeMarker {
  readonly sessionId: string
  readonly capabilityKey: string
  readonly realCapabilityKey: string | null
  readonly expiresAt: number
  readonly tool: string
}

interface ApprovalOption {
  readonly label: string
  readonly kind: 'deny' | 'once' | 'ttl'
  readonly ttl?: string
}

export function auditPolicyEvent(audit: AuditLog, event: PolicyEvent): void {
  if (event.kind === 'loaded') {
    audit.append({
      type: 'policy_loaded',
      code: 'policy_loaded',
      at: event.at,
      source: event.source,
      policyHash: event.hash,
      rules: event.policy.rules.length,
      profiles: event.policy.sessionProfiles.length,
    })
    return
  }
  audit.append({
    type: 'policy_error',
    code: event.error.code,
    at: event.at,
    source: event.source,
    message: event.error.message,
    ...(event.error.issues === undefined ? {} : { issues: event.error.issues }),
  })
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isAbsoluteCwd(value: string): boolean {
  if (value.startsWith('/')) return true
  if (/^[A-Za-z]:[\\/]/.test(value)) return true
  // Windows UNC path: \\server\share...
  return /^\\\\[^\\]+\\[^\\]+/.test(value)
}

function validHeader(value: unknown): value is SessionHeader {
  if (!isRecord(value)) return false
  if (!validSessionId(value.id)) return false
  if (typeof value.version !== 'number' || !Number.isInteger(value.version) || value.version < 1) return false
  if (typeof value.createdAt !== 'number' || !Number.isFinite(value.createdAt) || value.createdAt < 0) return false
  if (typeof value.isSeeded !== 'boolean') return false
  if (value.origin !== undefined && value.origin !== 'subagent' && value.origin !== 'side' && value.origin !== 'rewind') {
    return false
  }
  if (value.parentSession !== undefined && !validSessionId(value.parentSession)) {
    return false
  }
  if (
    value.cwd !== undefined
    && (
      typeof value.cwd !== 'string'
      || value.cwd.length === 0
      || value.cwd.length > MAX_CWD_LENGTH
      || !isControlFree(value.cwd)
      || !isAbsoluteCwd(value.cwd)
    )
  ) {
    return false
  }
  if (
    value.agentPreset !== undefined
    && (
      typeof value.agentPreset !== 'string'
      || value.agentPreset.length === 0
      || value.agentPreset.length > MAX_PRESET_HEADER_LENGTH
      || !isControlFree(value.agentPreset)
    )
  ) {
    return false
  }
  if (value.delegationDepth !== undefined && (typeof value.delegationDepth !== 'number' || !Number.isInteger(value.delegationDepth) || value.delegationDepth < 0)) {
    return false
  }
  return true
}

/** Follow `subagent` parents from `start`, stopping at non-subagents or gaps. */
function walkSubagentHeaders(
  start: SessionHeader,
  parentOf: (sessionId: string) => SessionHeader | undefined,
): SessionHeader[] {
  const chain: SessionHeader[] = [start]
  const seen = new Set<string>([start.id])
  let current = start
  let depth = 0
  while (current.origin === 'subagent' && depth < MAX_LINEAGE_DEPTH) {
    const parentId = current.parentSession
    if (typeof parentId !== 'string' || parentId.length === 0 || seen.has(parentId)) break
    const parent = parentOf(parentId)
    if (parent === undefined) break
    chain.push(parent)
    seen.add(parentId)
    depth += 1
    if (parent.origin !== 'subagent') break
    current = parent
  }
  return chain
}

function sanitizeReason(text: string): string {
  let cleaned = ''
  for (const char of text) {
    const code = char.charCodeAt(0)
    cleaned += code < 0x20 || code === 0x7f ? ' ' : char
  }
  const trimmed = cleaned.trim()
  return trimmed.length > MAX_REASON_LENGTH ? `${trimmed.slice(0, MAX_REASON_LENGTH - 3)}...` : trimmed
}

function denialDecision(code: string, message?: string): PreToolDecision {
  const suffix = message === undefined || message.length === 0 ? '' : `: ${sanitizeReason(message)}`
  return {
    kind: 'deny',
    reason: `Access grants denied (${code})${suffix}`,
    info: { name: 'AccessGrantsDenied', code },
  }
}

function guardDenial(code: string, message?: string): string {
  const suffix = message === undefined || message.length === 0 ? '' : `: ${sanitizeReason(message)}`
  return `Access grants denied (${code})${suffix}`
}

function decisionDenialText(decision: Decision): string {
  const rule = decision.ruleId === undefined ? '' : ` (rule ${decision.ruleId})`
  const grant = decision.grantId === undefined ? '' : ` (grant ${decision.grantId})`
  return `${decision.reason.code}${rule}${grant}`
}

function runtimeFailure(code: string, message: string, issues?: readonly ValidationIssue[]): RuntimeFailure {
  return {
    ok: false,
    code,
    message,
    ...(issues === undefined ? {} : { issues }),
  }
}

function capabilityKey(capability: GrantCapability): string {
  return JSON.stringify([capability.tool, capability.effect, capability.paths])
}

function differsFromLexical(resolution: ResolvedCapabilityPaths | null): boolean {
  return resolution !== null && resolution.differs
}

function realCapabilityKeyFor(resolution: ResolvedCapabilityPaths | null): string | null {
  if (resolution === null || !resolution.differs) return null
  return capabilityKey(resolution.realCapability)
}

function changedResolvedPaths(resolution: ResolvedCapabilityPaths | null): string[] {
  if (resolution === null || !resolution.differs) return []
  return resolution.paths.filter(item => item.changed).map(item => {
    const real = item.realPath === item.lexicalPath ? item.realAbsolute : item.realPath
    return `${item.lexicalPath} -> ${real}`
  })
}

function resolvedPathNote(resolution: ResolvedCapabilityPaths | null): string | null {
  const entries = changedResolvedPaths(resolution)
  return entries.length === 0 ? null : `Resolved real paths: ${entries.join(', ')}`
}

function appendResolvedNote(text: string, resolution: ResolvedCapabilityPaths | null): string {
  const note = resolvedPathNote(resolution)
  return note === null ? text : `${text}. ${note}`
}

const DECISION_SOURCE_PRIORITY: Readonly<Record<Decision['source'], number>> = {
  error: 4,
  rule: 3,
  grant: 2,
  default: 1,
}

function chooseTiedDecision(lexical: Decision, real: Decision): Decision {
  const lexicalPriority = DECISION_SOURCE_PRIORITY[lexical.source]
  const realPriority = DECISION_SOURCE_PRIORITY[real.source]
  if (lexicalPriority !== realPriority) return realPriority > lexicalPriority ? real : lexical
  if (lexical.source === 'rule' && real.source === 'rule') {
    const lexicalRuleId = lexical.ruleId ?? ''
    const realRuleId = real.ruleId ?? ''
    if (lexicalRuleId !== realRuleId) return realRuleId < lexicalRuleId ? real : lexical
  }
  if (lexical.source === 'grant' && real.source === 'grant') {
    const lexicalGrantId = lexical.grantId ?? ''
    const realGrantId = real.grantId ?? ''
    if (lexicalGrantId !== realGrantId) return realGrantId < lexicalGrantId ? real : lexical
  }
  return lexical
}

function mergeMatchedRules(
  first: readonly MatchedRule[],
  second: readonly MatchedRule[],
): MatchedRule[] {
  const seen = new Set<string>()
  const merged: MatchedRule[] = []
  for (const rule of [...first, ...second]) {
    const key = `${rule.ruleId}\u0000${rule.path ?? ''}\u0000${rule.policyAction}\u0000${rule.effectiveAction}`
    if (seen.has(key)) continue
    seen.add(key)
    merged.push(rule)
  }
  merged.sort((left, right) => {
    if (left.ruleId < right.ruleId) return -1
    if (left.ruleId > right.ruleId) return 1
    const leftPath = left.path ?? ''
    const rightPath = right.path ?? ''
    if (leftPath < rightPath) return -1
    if (leftPath > rightPath) return 1
    return 0
  })
  return merged
}

function combineDecisions(
  lexical: Decision,
  real: Decision,
  resolution: ResolvedCapabilityPaths,
): Decision {
  const note = resolvedPathNote(resolution)
  if (lexical.action !== real.action) {
    const strictest = ACTION_STRICTNESS[real.action] > ACTION_STRICTNESS[lexical.action] ? real : lexical
    return {
      ...strictest,
      explanation: note === null ? strictest.explanation : `${strictest.explanation}. ${note}`,
    }
  }
  const base = chooseTiedDecision(lexical, real)
  const explanation = lexical.explanation === real.explanation
    ? lexical.explanation
    : `Lexical path: ${lexical.explanation}; real path: ${real.explanation}`
  return {
    ...base,
    matchedRules: mergeMatchedRules(lexical.matchedRules, real.matchedRules),
    explanation: note === null ? explanation : `${explanation}. ${note}`,
  }
}

function suppressedTtlLabels(
  locale: HostLocale,
  policy: Policy,
  decision: Decision,
  primaryRule: PolicyRule | undefined,
): ReadonlySet<string> {
  const labels = approvalLabels(locale)
  const suppressed = new Set<string>()
  const seen = new Set<string>()
  const addRule = (rule: PolicyRule | undefined): void => {
    if (rule === undefined || seen.has(rule.id)) return
    seen.add(rule.id)
    if (rule.action !== 'ask' || rule.grant === undefined) return
    for (const ttl of rule.grant.ttl) suppressed.add(labels.ttl(ttl))
  }
  addRule(primaryRule)
  for (const matched of decision.matchedRules) {
    addRule(policy.rules.find(rule => rule.id === matched.ruleId))
  }
  return suppressed
}

function formatDuration(ttl: string, locale: HostLocale): string {
  if (ttl === 'session') return locale === 'ru' ? 'до конца сессии' : 'until end of session'
  const match = /^([1-9][0-9]{0,8})(ms|s|m|h|d)$/.exec(ttl)
  if (match === null || match[1] === undefined || match[2] === undefined) return ttl
  const amount = Number(match[1])
  const unit = match[2]
  if (unit === 'ms') return locale === 'ru' ? `${String(amount)} мс` : `${String(amount)} ms`
  if (locale === 'ru') {
    const forms: Record<string, readonly [string, string, string]> = {
      ms: ['миллисекунда', 'миллисекунды', 'миллисекунд'],
      s: ['секунда', 'секунды', 'секунд'],
      m: ['минута', 'минуты', 'минут'],
      h: ['час', 'часа', 'часов'],
      d: ['день', 'дня', 'дней'],
    }
    const triple = forms[unit] ?? [unit, unit, unit]
    return `${String(amount)} ${pluralRu(amount, triple)}`
  }
  const forms: Record<string, readonly [string, string]> = {
    ms: ['millisecond', 'milliseconds'],
    s: ['second', 'seconds'],
    m: ['minute', 'minutes'],
    h: ['hour', 'hours'],
    d: ['day', 'days'],
  }
  const pair = forms[unit] ?? [unit, unit]
  return `${String(amount)} ${amount === 1 ? pair[0] : pair[1]}`
}

function pluralRu(amount: number, forms: readonly [string, string, string]): string {
  const mod100 = amount % 100
  const mod10 = amount % 10
  if (mod100 >= 11 && mod100 <= 19) return forms[2]
  if (mod10 === 1) return forms[0]
  if (mod10 >= 2 && mod10 <= 4) return forms[1]
  return forms[2]
}

function approvalLabels(locale: HostLocale): {
  readonly deny: string
  readonly once: string
  readonly ttl: (ttl: string) => string
} {
  if (locale === 'ru') {
    return {
      deny: 'Запретить',
      once: 'Разрешить один раз',
      ttl: ttl => ttl === 'session' ? 'Разрешить до конца сессии' : `Разрешить на ${formatDuration(ttl, 'ru')}`,
    }
  }
  return {
    deny: 'Deny',
    once: 'Allow once',
    ttl: ttl => ttl === 'session' ? 'Allow until end of session' : `Allow for ${formatDuration(ttl, 'en')}`,
  }
}

function buildApprovalQuestion(
  locale: HostLocale,
  tool: string,
  rule: PolicyRule | undefined,
  capability: GrantCapability,
  resolution: ResolvedCapabilityPaths | null,
): { readonly question: AskUserQuestionItem; readonly options: readonly ApprovalOption[] } {
  const labels = approvalLabels(locale)
  const options: ApprovalOption[] = [
    { label: labels.deny, kind: 'deny' },
    { label: labels.once, kind: 'once' },
  ]
  if (!differsFromLexical(resolution) && rule !== undefined && rule.action === 'ask' && rule.grant !== undefined) {
    for (const ttl of rule.grant.ttl) {
      const label = labels.ttl(ttl)
      if (!options.some(option => option.label === label)) {
        options.push({ label, kind: 'ttl', ttl })
      }
    }
  }
  const paths = capability.paths.length === 0 ? '' : capability.paths.join(', ')
  const resolvedPaths = changedResolvedPaths(resolution).join(', ')
  const resolvedEn = resolvedPaths === '' ? '' : `. Resolved paths: ${resolvedPaths}`
  const resolvedRu = resolvedPaths === '' ? '' : `. Реальные пути: ${resolvedPaths}`
  const detailEn = `Rule: ${rule?.id ?? 'default'}. Tool: ${tool} (${capability.effect})${paths === '' ? '' : `. Paths: ${paths}`}${resolvedEn}`
  const detailRu = `Правило: ${rule?.id ?? 'default'}. Инструмент: ${tool} (${capability.effect})${paths === '' ? '' : `. Пути: ${paths}`}${resolvedRu}`
  const questionText = locale === 'ru' ? `Разрешить выполнение ${tool}?` : `Allow ${tool} to run?`
  const detail = locale === 'ru' ? detailRu : detailEn
  const metadata: ApprovalQuestionMetadata = {
    version: 1,
    kind: ACCESS_GRANTS_APPROVAL_KIND,
    tool,
    effect: capability.effect,
    paths: [...capability.paths],
    ruleId: rule?.id ?? null,
    options: options.map(option => ({
      kind: option.kind,
      label: option.label,
      ...(option.ttl === undefined ? {} : { ttl: option.ttl }),
    })),
  }
  return {
    question: {
      id: ACCESS_GRANTS_APPROVAL_ID,
      header: locale === 'ru' ? 'Права доступа' : 'Access grants',
      question: questionText,
      detail,
      options: options.map(option => ({ label: option.label })),
      accessGrantsApproval: metadata,
    },
    options,
  }
}

export class Runtime {
  private readonly config: ResolvedHostConfig
  private readonly policy: PolicyManager
  private readonly store: TenantStore
  private readonly audit: AuditLog
  private readonly now: () => number
  private readonly headerOf: (sessionId: string) => SessionHeader | undefined
  private readonly coldHeaderOf: ((sessionId: string) => Promise<SessionHeader | undefined>) | undefined
  private readonly rememberHeader: ((header: SessionHeader) => void) | undefined
  private readonly hasLiveClient: (() => boolean) | undefined
  private readonly askQuestions: (() => UserQuestionsService | undefined) | undefined
  private readonly oneTime = new Map<string, OneTimeMarker>()

  constructor(options: RuntimeOptions) {
    this.config = options.config
    this.policy = options.policy
    this.store = options.store
    this.audit = options.audit
    this.now = options.now ?? (() => Date.now())
    this.headerOf = options.headerOf
    this.coldHeaderOf = options.coldHeaderOf
    this.rememberHeader = options.rememberHeader
    this.hasLiveClient = options.hasLiveClient
    this.askQuestions = options.askQuestions
  }

  async preExecute(
    exec: ToolExecution,
    next: () => Promise<PreToolDecision>,
  ): Promise<PreToolDecision> {
    const clock = this.readClock()
    if (!clock.ok) {
      this.auditDenial(exec, 0, 'pre-execute', 'CLOCK_INVALID', 'Runtime clock returned an invalid timestamp')
      return denialDecision('CLOCK_INVALID', 'Runtime clock returned an invalid timestamp')
    }
    let at = clock.at
    try {
      this.pruneOneTime(at)
      await this.cacheColdAncestors(exec)
      const refreshed = this.readClock()
      if (!refreshed.ok) {
        this.auditDenial(exec, at, 'pre-execute', 'CLOCK_INVALID', 'Runtime clock returned an invalid timestamp')
        return denialDecision('CLOCK_INVALID', 'Runtime clock returned an invalid timestamp')
      }
      at = refreshed.at
      this.pruneOneTime(at)
      const outcome = this.evaluateExec(exec, at)
      if (!outcome.ok) {
        this.auditDenial(exec, at, 'pre-execute', outcome.code, outcome.message, outcome.identity)
        return denialDecision(outcome.code, outcome.message)
      }
      const { decision } = outcome
      if (decision.action === 'deny') {
        this.auditDecision(exec, at, 'pre-execute', 'deny', decision, outcome)
        return denialDecision('ACCESS_GRANTS_DENIED', decisionDenialText(decision))
      }
      if (decision.action === 'allow') {
        const audited = this.auditDecision(exec, at, 'pre-execute', 'allow', decision, outcome)
        if (!audited) {
          this.auditDenial(exec, at, 'pre-execute', 'AUDIT_WRITE_FAILED', 'Audit log write failed', outcome.identity)
          return denialDecision('AUDIT_WRITE_FAILED', 'Audit log write failed')
        }
        return await this.callNext(exec, at, outcome, next)
      }
      return await this.handleAsk(exec, outcome, next, at)
    } catch (error: unknown) {
      const message = messageOf(error)
      this.audit.append({
        type: 'decision',
        code: 'ACCESS_GRANTS_INTERNAL',
        reasonCode: 'ACCESS_GRANTS_INTERNAL',
        at,
        phase: 'pre-execute',
        action: 'deny',
        source: 'error',
        tool: exec.name,
        ...(exec.callId === undefined ? {} : { callId: exec.callId }),
        message: sanitizeReason(message),
      })
      return denialDecision('ACCESS_GRANTS_INTERNAL', message)
    }
  }

  guard(exec: ToolExecution): string | undefined {
    const clock = this.readClock()
    if (!clock.ok) {
      this.auditDenial(exec, 0, 'guard', 'CLOCK_INVALID', 'Runtime clock returned an invalid timestamp')
      return guardDenial('CLOCK_INVALID', 'Runtime clock returned an invalid timestamp')
    }
    const at = clock.at
    try {
      this.pruneOneTime(at)
      const outcome = this.evaluateExec(exec, at)
      if (!outcome.ok) {
        this.auditDenial(exec, at, 'guard', outcome.code, outcome.message, outcome.identity)
        return guardDenial(outcome.code, outcome.message)
      }
      const { decision } = outcome
      if (decision.action === 'deny') {
        this.auditDecision(exec, at, 'guard', 'deny', decision, outcome)
        return guardDenial('ACCESS_GRANTS_DENIED', decisionDenialText(decision))
      }
      if (decision.action === 'allow') {
        if (decision.source === 'grant' && decision.grantId !== undefined) {
          const consumed = this.store.consumeGrantUse(decision.grantId, at)
          if (!consumed.ok) {
            this.auditDenial(exec, at, 'guard', 'GRANT_NOT_ACTIVE', consumed.code ?? 'grant_not_found', outcome.identity)
            return guardDenial('GRANT_NOT_ACTIVE', `Grant is no longer active (${consumed.code ?? 'unknown'})`)
          }
          const audited = this.auditDecision(exec, at, 'guard', 'allow', decision, outcome)
          const usageAudited = this.audit.append({
            type: 'grant_used',
            code: 'grant_used',
            at,
            phase: 'guard',
            grantId: consumed.grant.id,
            sessionId: consumed.grant.sessionId,
            ruleId: consumed.grant.ruleId,
            tool: exec.name,
            remainingUses: consumed.grant.maxUses - consumed.grant.usesUsed,
            ...(exec.callId === undefined ? {} : { callId: exec.callId }),
          }).ok
          this.clearOneTime(exec, outcome.identity.sessionId)
          if (!audited || !usageAudited) {
            this.auditDenial(exec, at, 'guard', 'AUDIT_WRITE_FAILED', 'Audit log write failed', outcome.identity)
            return guardDenial('AUDIT_WRITE_FAILED', 'Audit log write failed')
          }
          return undefined
        }
        const audited = this.auditDecision(exec, at, 'guard', 'allow', decision, outcome)
        this.clearOneTime(exec, outcome.identity.sessionId)
        if (!audited) {
          this.auditDenial(exec, at, 'guard', 'AUDIT_WRITE_FAILED', 'Audit log write failed', outcome.identity)
          return guardDenial('AUDIT_WRITE_FAILED', 'Audit log write failed')
        }
        return undefined
      }
      // ask: only a single-use approval marker created by pre-execute may pass.
      const marker = this.takeOneTime(
        exec,
        outcome.identity.sessionId,
        outcome.capability,
        outcome.resolution,
        at,
      )
      if (marker === null) {
        this.audit.append({
          type: 'decision',
          code: 'APPROVAL_NOT_COMPLETED',
          reasonCode: 'APPROVAL_NOT_COMPLETED',
          at,
          phase: 'guard',
          action: 'deny',
          source: 'rule',
          tool: exec.name,
          sessionId: outcome.identity.sessionId,
          agentRole: outcome.identity.role,
          ...(exec.callId === undefined ? {} : { callId: exec.callId }),
          ...(decision.ruleId === undefined ? {} : { ruleId: decision.ruleId }),
          explanation: decision.explanation,
        })
        return guardDenial('APPROVAL_NOT_COMPLETED', 'No completed approval exists for this call')
      }
      const audited = this.audit.append({
        type: 'decision',
        code: 'approval_once',
        reasonCode: 'approval_once',
        at,
        phase: 'guard',
        action: 'allow',
        source: 'approval',
        tool: exec.name,
        sessionId: marker.sessionId,
        agentRole: outcome.identity.role,
        ...(exec.callId === undefined ? {} : { callId: exec.callId }),
        ...(decision.ruleId === undefined ? {} : { ruleId: decision.ruleId }),
        explanation: appendResolvedNote('One-time approval consumed by guard', outcome.resolution),
      }).ok
      if (!audited) {
        this.auditDenial(exec, at, 'guard', 'AUDIT_WRITE_FAILED', 'Audit log write failed', outcome.identity)
        return guardDenial('AUDIT_WRITE_FAILED', 'Audit log write failed')
      }
      return undefined
    } catch (error: unknown) {
      const message = messageOf(error)
      this.audit.append({
        type: 'decision',
        code: 'ACCESS_GRANTS_INTERNAL',
        reasonCode: 'ACCESS_GRANTS_INTERNAL',
        at,
        phase: 'guard',
        action: 'deny',
        source: 'error',
        tool: exec.name,
        ...(exec.callId === undefined ? {} : { callId: exec.callId }),
        message: sanitizeReason(message),
      })
      return guardDenial('ACCESS_GRANTS_INTERNAL', message)
    }
  }

  snapshot(sessionId?: string): RuntimeSnapshot {
    const policyState = this.policy.getState()
    const storeError = this.store.getError()
    let grants: GrantView[] = []
    let settings: SessionSettings | null = null
    if (storeError === null && typeof sessionId === 'string' && sessionId.length > 0) {
      try {
        const at = this.now()
        grants = this.store.getGrants(sessionId).map(grant => ({
          ...grant,
          status: grantStatus(grant, at),
          remainingUses: remainingUses(grant),
        }))
        settings = this.store.getSettings(sessionId) ?? null
      } catch {
        grants = []
        settings = null
      }
    }
    return {
      plugin: PLUGIN_ID,
      tenantId: this.config.tenantId,
      locale: this.config.locale,
      policy: {
        ok: policyState.policy !== null,
        hash: policyState.hash,
        loadedAt: policyState.loadedAt,
        text: policyState.text,
        policy: policyState.policy,
        error: policyState.error,
        errorAt: policyState.errorAt,
      },
      grants,
      settings,
      errors: {
        policy: policyState.error,
        storage: storeError,
        audit: this.audit.lastError(),
      },
    }
  }

  validatePolicy(rawText: unknown): { readonly ok: true; readonly policy: Policy; readonly hash: string } | { readonly ok: false; readonly error: PolicyHostError } {
    return this.policy.validate(rawText)
  }

  savePolicy(rawText: unknown): PolicySaveResult {
    return this.policy.save(rawText)
  }

  reloadPolicy(): PolicyLoadResult {
    return this.policy.reload('reload')
  }

  listAudit(limit: unknown): RuntimeResult<{ readonly entries: readonly unknown[] }> {
    if (typeof limit !== 'number') {
      return runtimeFailure('audit_read_failed', 'Audit limit must be a number')
    }
    const result = this.audit.readRecent(limit)
    if (!result.ok) return runtimeFailure('audit_read_failed', result.error)
    return { ok: true, entries: result.entries }
  }

  cleanupExpired(): RuntimeResult<{ readonly removed: readonly Grant[] }> {
    const clock = this.readClock()
    if (!clock.ok) return runtimeFailure('clock_invalid', 'Runtime clock returned an invalid timestamp')
    const at = clock.at
    const result = this.store.cleanupExpired(at)
    if (!result.ok) return runtimeFailure(result.code, result.message ?? 'Cleanup failed')
    let auditFailed = false
    for (const grant of result.removed) {
      const status = grantStatus(grant, at)
      const appended = this.audit.append({
        type: 'grant_expired',
        code: 'grant_expired',
        at,
        grantId: grant.id,
        sessionId: grant.sessionId,
        ruleId: grant.ruleId,
        status,
      }).ok
      if (!appended) auditFailed = true
    }
    if (auditFailed) return runtimeFailure('AUDIT_WRITE_FAILED', 'Audit log write failed')
    return { ok: true, removed: result.removed }
  }

  issueGrant(rawRequest: unknown): RuntimeResult<{ readonly grant: Grant }> {
    if (!isPlainRecord(rawRequest) || !hasOnlyFields(rawRequest, ['sessionId', 'ruleId', 'ttl', 'scope', 'maxUses', 'capability'])) {
      return runtimeFailure('invalid_request', 'issueGrant request has unknown or missing fields')
    }
    const request = rawRequest
    if (!validSessionId(request.sessionId)) return runtimeFailure('invalid_request', 'Invalid sessionId')
    if (typeof request.ruleId !== 'string' || request.ruleId.length === 0) return runtimeFailure('invalid_request', 'Invalid ruleId')
    if (typeof request.ttl !== 'string' || request.ttl.length === 0) return runtimeFailure('invalid_request', 'Invalid ttl')
    const scope = request.scope === undefined ? 'call' : request.scope
    if (scope !== 'call' && scope !== 'rule') return runtimeFailure('invalid_request', 'Invalid scope')
    const policyState = this.policy.getState()
    if (policyState.policy === null || policyState.hash === null) {
      return runtimeFailure('policy_unavailable', policyState.error?.message ?? 'Policy is not loaded')
    }
    const policy = policyState.policy
    const rule = policy.rules.find(candidate => candidate.id === request.ruleId)
    if (rule === undefined) return runtimeFailure('rule_unknown', `Unknown rule "${request.ruleId}"`)
    if (rule.action !== 'ask' || rule.grant === undefined) {
      return runtimeFailure('rule_not_ask', `Rule "${rule.id}" is not an ask rule with grant bounds`)
    }
    const snapshot = snapshotCapability(request.capability)
    if (!snapshot.ok) return runtimeFailure('capability_invalid', snapshot.message)
    const ttlMs = request.ttl === 'session' ? null : parseDurationMs(request.ttl)
    if (request.ttl !== 'session' && ttlMs === null) return runtimeFailure('ttl_invalid', 'Invalid ttl duration')
    let maxUses = rule.grant.maxUses
    if (request.maxUses !== undefined) {
      if (
        typeof request.maxUses !== 'number'
        || !Number.isInteger(request.maxUses)
        || request.maxUses < 1
        || request.maxUses > MAX_USES
      ) {
        return runtimeFailure('invalid_request', 'maxUses must be an integer from 1 to 1000000')
      }
      maxUses = request.maxUses
    }
    const clock = this.readClock()
    if (!clock.ok) return runtimeFailure('clock_invalid', 'Runtime clock returned an invalid timestamp')
    const at = clock.at
    const grant: Grant = {
      id: `g-${randomUUID()}`,
      tenantId: policy.tenantId,
      sessionId: request.sessionId,
      ruleId: rule.id,
      policyHash: policyState.hash,
      scope,
      capability: snapshot.capability,
      ttl: request.ttl,
      issuedAt: at,
      expiresAt: request.ttl === 'session' ? null : at + (ttlMs ?? 0),
      maxUses,
      usesUsed: 0,
      source: 'admin',
      issuedBy: 'owner',
      revoked: false,
    }
    const shape = validateGrantShape(grant)
    if (!shape.ok) return runtimeFailure('grant_invalid', `${shape.code} at ${shape.path}: ${shape.message}`)
    const bounds = checkGrantAgainstRule(shape.grant, rule)
    if (!bounds.ok) return runtimeFailure('grant_out_of_bounds', `${bounds.code}: ${bounds.message}`)
    const adding = this.store.addGrant(request.sessionId, shape.grant)
    if (!adding.ok) return runtimeFailure(adding.code, adding.message ?? 'Unable to store grant')
    const audited = this.audit.append({
      type: 'grant_issued',
      code: 'grant_issued',
      at,
      grantId: shape.grant.id,
      sessionId: shape.grant.sessionId,
      ruleId: shape.grant.ruleId,
      source: shape.grant.source,
      scope: shape.grant.scope,
      ttl: shape.grant.ttl,
      expiresAt: shape.grant.expiresAt,
      maxUses: shape.grant.maxUses,
      policyHash: shape.grant.policyHash,
      capability: shape.grant.capability,
      actor: 'owner',
    }).ok
    if (!audited) {
      this.store.removeGrant(shape.grant.id)
      return runtimeFailure('AUDIT_WRITE_FAILED', 'Audit log write failed')
    }
    return { ok: true, grant: shape.grant }
  }

  revokeGrant(rawRequest: unknown): RuntimeResult<{ readonly grant: Grant }> {
    if (!isPlainRecord(rawRequest) || !hasOnlyFields(rawRequest, ['sessionId', 'grantId', 'reason'])) {
      return runtimeFailure('invalid_request', 'revokeGrant request has unknown or missing fields')
    }
    if (!validSessionId(rawRequest.sessionId)) return runtimeFailure('invalid_request', 'Invalid sessionId')
    if (typeof rawRequest.grantId !== 'string' || rawRequest.grantId.length === 0) return runtimeFailure('invalid_request', 'Invalid grantId')
    if (rawRequest.reason !== undefined && typeof rawRequest.reason !== 'string') return runtimeFailure('invalid_request', 'Invalid reason')
    const clock = this.readClock()
    if (!clock.ok) return runtimeFailure('clock_invalid', 'Runtime clock returned an invalid timestamp')
    const at = clock.at
    const result = this.store.revokeGrant(
      rawRequest.sessionId,
      rawRequest.grantId,
      at,
      typeof rawRequest.reason === 'string' ? rawRequest.reason : undefined,
    )
    if (!result.ok) return runtimeFailure(result.code, result.message ?? 'Unable to revoke grant')
    const audited = this.audit.append({
      type: 'grant_revoked',
      code: 'grant_revoked',
      at,
      grantId: result.grant.id,
      sessionId: result.grant.sessionId,
      ruleId: result.grant.ruleId,
      actor: 'owner',
      ...(result.grant.revokeReason === undefined ? {} : { reason: result.grant.revokeReason }),
    }).ok
    if (!audited) return runtimeFailure('AUDIT_WRITE_FAILED', 'Audit log write failed')
    return { ok: true, grant: result.grant }
  }

  revokeAll(rawRequest: unknown): RuntimeResult<{ readonly grants: readonly Grant[] }> {
    if (!isPlainRecord(rawRequest) || !hasOnlyFields(rawRequest, ['sessionId', 'reason'])) {
      return runtimeFailure('invalid_request', 'revokeAll request has unknown or missing fields')
    }
    if (!validSessionId(rawRequest.sessionId)) return runtimeFailure('invalid_request', 'Invalid sessionId')
    if (rawRequest.reason !== undefined && typeof rawRequest.reason !== 'string') return runtimeFailure('invalid_request', 'Invalid reason')
    const clock = this.readClock()
    if (!clock.ok) return runtimeFailure('clock_invalid', 'Runtime clock returned an invalid timestamp')
    const at = clock.at
    const result = this.store.revokeAll(
      rawRequest.sessionId,
      at,
      typeof rawRequest.reason === 'string' ? rawRequest.reason : undefined,
    )
    if (!result.ok) return runtimeFailure(result.code, result.message ?? 'Unable to revoke grants')
    let auditFailed = false
    for (const grant of result.grants) {
      const appended = this.audit.append({
        type: 'grant_revoked',
        code: 'grant_revoked',
        at,
        grantId: grant.id,
        sessionId: grant.sessionId,
        ruleId: grant.ruleId,
        actor: 'owner',
        ...(grant.revokeReason === undefined ? {} : { reason: grant.revokeReason }),
        bulk: true,
      }).ok
      if (!appended) auditFailed = true
    }
    if (auditFailed) return runtimeFailure('AUDIT_WRITE_FAILED', 'Audit log write failed')
    return { ok: true, grants: result.grants }
  }

  setSessionSettings(rawRequest: unknown): RuntimeResult<{ readonly settings: SessionSettings | null }> {
    if (!isPlainRecord(rawRequest) || !hasOnlyFields(rawRequest, ['sessionId', 'settings'])) {
      return runtimeFailure('invalid_request', 'setSessionSettings request has unknown or missing fields')
    }
    if (!validSessionId(rawRequest.sessionId)) return runtimeFailure('invalid_request', 'Invalid sessionId')
    const policyState = this.policy.getState()
    if (policyState.policy === null) return runtimeFailure('policy_unavailable', policyState.error?.message ?? 'Policy is not loaded')
    const clock = this.readClock()
    if (!clock.ok) return runtimeFailure('clock_invalid', 'Runtime clock returned an invalid timestamp')
    const at = clock.at
    const sessionId = rawRequest.sessionId
    if (rawRequest.settings === null) {
      const result = this.store.setSettings(sessionId, null)
      if (!result.ok) return runtimeFailure(result.code, result.message ?? 'Unable to clear session settings')
      const audited = this.audit.append({
        type: 'settings_updated',
        code: 'settings_updated',
        at,
        sessionId,
        actor: 'owner',
        cleared: true,
      }).ok
      if (!audited) return runtimeFailure('AUDIT_WRITE_FAILED', 'Audit log write failed')
      return { ok: true, settings: null }
    }
    if (!isPlainRecord(rawRequest.settings)) {
      return runtimeFailure('settings_invalid', 'Session settings must be an object or null')
    }
    const candidate = rawRequest.settings
    if (Object.hasOwn(candidate, 'sessionId') && candidate.sessionId !== sessionId) {
      return runtimeFailure('settings_invalid', 'Session settings sessionId does not match')
    }
    const built = { ...candidate, sessionId }
    const issues = validateSessionSettings(policyState.policy, built as SessionSettings)
    if (issues.length > 0) {
      return runtimeFailure('settings_invalid', 'Session settings are invalid', issues)
    }
    const normalized: SessionSettings = {
      sessionId,
      ...(typeof candidate.profileId === 'string' ? { profileId: candidate.profileId } : {}),
      ...(Array.isArray(candidate.tightenings) ? { tightenings: candidate.tightenings as NonNullable<SessionSettings['tightenings']> } : {}),
    }
    const result = this.store.setSettings(sessionId, normalized)
    if (!result.ok) return runtimeFailure(result.code, result.message ?? 'Unable to store session settings')
    const audited = this.audit.append({
      type: 'settings_updated',
      code: 'settings_updated',
      at,
      sessionId,
      actor: 'owner',
      ...(normalized.profileId === undefined ? {} : { profileId: normalized.profileId }),
      tightenings: normalized.tightenings?.length ?? 0,
    }).ok
    if (!audited) return runtimeFailure('AUDIT_WRITE_FAILED', 'Audit log write failed')
    return { ok: true, settings: normalized }
  }

  private readClock(): { readonly ok: true; readonly at: number } | { readonly ok: false } {
    const at = this.now()
    return typeof at === 'number' && Number.isFinite(at) && at >= 0
      ? { ok: true, at }
      : { ok: false }
  }

  private denyAsk(
    exec: ToolExecution,
    at: number,
    identity: ResolvedIdentity,
    resolution: ResolvedCapabilityPaths | null,
    code: string,
    message: string,
    approvalOutcome: 'denied' | 'failed',
    ruleId?: string,
    detail?: string,
  ): PreToolDecision {
    const auditedMessage = appendResolvedNote(message, resolution)
    const auditedDetail = detail === undefined ? auditedMessage : appendResolvedNote(detail, resolution)
    this.auditApproval(exec, at, identity, approvalOutcome, code, ruleId, auditedDetail)
    this.auditDenial(exec, at, 'pre-execute', code, auditedMessage, identity)
    return denialDecision(code, auditedMessage)
  }

  private async callNext(
    exec: ToolExecution,
    at: number,
    outcome: EvaluationContext,
    next: () => Promise<PreToolDecision>,
  ): Promise<PreToolDecision> {
    try {
      return await next()
    } catch (error: unknown) {
      const message = `next() failed: ${messageOf(error)}`
      this.auditDenial(exec, at, 'pre-execute', 'ACCESS_GRANTS_INTERNAL', message, outcome.identity)
      return denialDecision('ACCESS_GRANTS_INTERNAL', message)
    }
  }

  private async handleAsk(
    exec: ToolExecution,
    outcome: EvaluationContext,
    next: () => Promise<PreToolDecision>,
    at: number,
  ): Promise<PreToolDecision> {
    const { identity, decision, policy, capability, resolution } = outcome
    const differs = differsFromLexical(resolution)
    const rule = decision.ruleId === undefined ? undefined : policy.rules.find(candidate => candidate.id === decision.ruleId)
    const ruleForBounds = rule !== undefined && rule.action === 'ask' && rule.grant !== undefined ? rule : undefined
    const suppressedTtl = differs
      ? suppressedTtlLabels(this.config.locale, policy, decision, ruleForBounds)
      : new Set<string>()
    if (identity.role === 'subagent') {
      return this.denyAsk(
        exec, at, identity, resolution, 'DELEGATED_CALLER',
        'Subagents cannot request interactive approval', 'denied', ruleForBounds?.id ?? rule?.id,
      )
    }
    const service = this.askQuestions?.()
    if (service === undefined || exec.agent === undefined) {
      return this.denyAsk(
        exec, at, identity, resolution, 'APPROVAL_UNAVAILABLE',
        'No user-questions answerer is available', 'failed', ruleForBounds?.id ?? rule?.id,
      )
    }
    const { question, options } = buildApprovalQuestion(
      this.config.locale,
      exec.name,
      ruleForBounds,
      capability,
      resolution,
    )
    const optionByLabel = new Map(options.map(option => [option.label, option]))
    const controller = new AbortController()
    let graceTimer: ReturnType<typeof setTimeout> | undefined
    let graceExpired = false
    const abortFromParent = (): void => {
      controller.abort(exec.signal?.reason ?? new Error('Tool execution was cancelled'))
    }
    if (exec.signal !== undefined && exec.signal.aborted) {
      return this.denyAsk(
        exec, at, identity, resolution, 'APPROVAL_ABORTED',
        'Tool execution was cancelled before approval', 'denied', ruleForBounds?.id ?? rule?.id,
      )
    }
    const liveClient = this.hasLiveClient?.() === true
    if (!liveClient && this.config.askGraceMs <= 0) {
      return this.denyAsk(
        exec, at, identity, resolution, 'APPROVAL_ABORTED',
        'No owner client is connected to answer the approval request', 'failed', ruleForBounds?.id ?? rule?.id,
      )
    }
    if (exec.signal !== undefined) exec.signal.addEventListener('abort', abortFromParent, { once: true })
    if (!liveClient) {
      graceTimer = setTimeout(() => {
        graceExpired = true
        controller.abort(new Error('No owner client is connected to answer the approval request'))
      }, this.config.askGraceMs)
    }
    let answer: AskUserQuestionAnswer
    try {
      const request: AskUserQuestionRequest = {
        agent: exec.agent,
        questions: [question],
        signal: controller.signal,
      }
      answer = await askBlockingQuestion(service, request)
      // An answerer may resolve after its signal was aborted (grace timeout
      // or a cancelled tool call). Never accept such a stale allow answer.
      if (controller.signal.aborted || exec.signal?.aborted === true) {
        return this.denyAsk(
          exec, at, identity, resolution, 'APPROVAL_ABORTED',
          'Approval was aborted before an answer was accepted', 'failed', ruleForBounds?.id ?? rule?.id,
        )
      }
    } catch (error: unknown) {
      const message = messageOf(error)
      const code = classifyUserQuestionError(error, {
        graceExpired,
        signalAborted: controller.signal.aborted || exec.signal?.aborted === true,
      })
      return this.denyAsk(
        exec, at, identity, resolution, code, message,
        code === 'DELEGATED_CALLER' ? 'denied' : 'failed',
        ruleForBounds?.id ?? rule?.id,
      )
    } finally {
      if (graceTimer !== undefined) clearTimeout(graceTimer)
      if (exec.signal !== undefined) exec.signal.removeEventListener('abort', abortFromParent)
    }

    const afterClock = this.readClock()
    if (!afterClock.ok) {
      return this.denyAsk(exec, at, identity, resolution, 'CLOCK_INVALID', 'Runtime clock returned an invalid timestamp', 'failed', rule?.id)
    }
    const answeredAt = afterClock.at
    const item = answer.answers.find(candidate => candidate.id === question.id)
    const selected = item?.selected
    if (
      item === undefined
      || item.custom !== undefined
      || selected === undefined
      || selected.length !== 1
      || selected[0] === undefined
    ) {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'APPROVAL_INVALID_ANSWER',
        'Approval answer was not a single offered option', 'failed', ruleForBounds?.id ?? rule?.id,
      )
    }
    const choice = optionByLabel.get(selected[0])
    if (choice === undefined) {
      if (suppressedTtl.has(selected[0])) {
        return this.denyAsk(
          exec, answeredAt, identity, resolution, 'APPROVAL_INVALID_OPTION',
          'A grant cannot be issued for a call whose resolved path differs from the requested path',
          'failed', ruleForBounds?.id ?? rule?.id,
        )
      }
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'APPROVAL_INVALID_ANSWER',
        'Approval answer is not an offered option', 'failed', ruleForBounds?.id ?? rule?.id,
      )
    }
    if (choice.kind === 'deny') {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'APPROVAL_DENIED',
        'The user denied the call', 'denied', ruleForBounds?.id ?? rule?.id,
      )
    }
    if (choice.kind === 'once') {
      const callId = exec.callId
      if (typeof callId !== 'string' || callId.length === 0) {
        return this.denyAsk(
          exec, answeredAt, identity, resolution, 'APPROVAL_INVALID_CALL',
          'Tool call identity is unavailable', 'failed', ruleForBounds?.id ?? rule?.id,
        )
      }
      if (this.oneTime.size >= MAX_ONE_TIME_MARKERS) {
        const oldest = this.oneTime.keys().next().value
        if (oldest !== undefined) this.oneTime.delete(oldest)
      }
      this.oneTime.set(`${identity.sessionId}\u0000${callId}`, {
        sessionId: identity.sessionId,
        capabilityKey: capabilityKey(capability),
        realCapabilityKey: realCapabilityKeyFor(resolution),
        expiresAt: answeredAt + ONE_TIME_TTL_MS,
        tool: exec.name,
      })
      const approvalAudited = this.auditApproval(exec, answeredAt, identity, 'allow_once', 'approval_once', rule?.id)
      const decisionAudited = this.audit.append({
        type: 'decision',
        code: 'approval_once',
        reasonCode: 'approval_once',
        at: answeredAt,
        phase: 'pre-execute',
        action: 'allow',
        source: 'approval',
        tool: exec.name,
        sessionId: identity.sessionId,
        agentRole: identity.role,
        ...(exec.callId === undefined ? {} : { callId: exec.callId }),
        ...(rule?.id === undefined ? {} : { ruleId: rule.id }),
        explanation: appendResolvedNote('User approved the call once', resolution),
      }).ok
      if (!approvalAudited || !decisionAudited) {
        this.oneTime.delete(`${identity.sessionId}\u0000${callId}`)
        return this.denyAsk(
          exec, answeredAt, identity, resolution, 'AUDIT_WRITE_FAILED',
          'Audit log write failed', 'failed', rule?.id,
        )
      }
      return await this.callNext(exec, answeredAt, outcome, next)
    }

    // TTL grant choice; re-read the policy after the human wait so issuedAt and
    // bounds reflect the policy active at approval completion. Differing real
    // paths never expose TTL options (suppressed labels are rejected above).
    if (ruleForBounds === undefined || choice.ttl === undefined) {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'APPROVAL_INVALID_OPTION',
        'This ask cannot create a grant', 'failed', ruleForBounds?.id ?? rule?.id,
      )
    }
    const currentState = this.policy.getState()
    if (currentState.policy === null || currentState.hash === null) {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'POLICY_UNAVAILABLE',
        currentState.error?.message ?? 'Policy is not loaded', 'failed', ruleForBounds.id,
      )
    }
    const currentRule = currentState.policy.rules.find(candidate => candidate.id === ruleForBounds.id)
    if (currentRule === undefined || currentRule.action !== 'ask' || currentRule.grant === undefined) {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'APPROVAL_INVALID_OPTION',
        'The rule no longer permits a grant', 'failed', ruleForBounds.id,
      )
    }
    const ttl = choice.ttl
    const ttlMs = ttl === 'session' ? null : parseDurationMs(ttl)
    if (ttl !== 'session' && ttlMs === null) {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'GRANT_INVALID',
        'Invalid TTL option', 'failed', currentRule.id,
      )
    }
    const grant: Grant = {
      id: `g-${randomUUID()}`,
      tenantId: currentState.policy.tenantId,
      sessionId: identity.sessionId,
      ruleId: currentRule.id,
      policyHash: currentState.hash,
      scope: 'call',
      capability,
      ttl,
      issuedAt: answeredAt,
      expiresAt: ttl === 'session' ? null : answeredAt + (ttlMs ?? 0),
      maxUses: currentRule.grant.maxUses,
      usesUsed: 0,
      source: 'approval',
      issuedBy: 'owner',
      revoked: false,
    }
    const shape = validateGrantShape(grant)
    if (!shape.ok) {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'GRANT_INVALID',
        `${shape.code} at ${shape.path}`, 'failed', currentRule.id,
      )
    }
    const bounds = checkGrantAgainstRule(shape.grant, currentRule)
    if (!bounds.ok) {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'GRANT_INVALID',
        bounds.message, 'failed', currentRule.id,
      )
    }
    const added = this.store.addGrant(identity.sessionId, shape.grant)
    if (!added.ok) {
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'GRANT_PERSIST_FAILED',
        added.message ?? 'Unable to persist grant', 'failed', currentRule.id,
      )
    }
    const grantAudited = this.audit.append({
      type: 'grant_issued',
      code: 'grant_issued',
      at: answeredAt,
      grantId: shape.grant.id,
      sessionId: shape.grant.sessionId,
      ruleId: shape.grant.ruleId,
      source: shape.grant.source,
      scope: shape.grant.scope,
      ttl: shape.grant.ttl,
      expiresAt: shape.grant.expiresAt,
      maxUses: shape.grant.maxUses,
      policyHash: shape.grant.policyHash,
      capability: shape.grant.capability,
      actor: 'owner',
    }).ok
    const approvalAudited = this.auditApproval(exec, answeredAt, identity, 'grant', 'approval_grant', currentRule.id, undefined, shape.grant.id)
    const decisionAudited = this.audit.append({
      type: 'decision',
      code: 'approval_grant',
      reasonCode: 'approval_grant',
      at: answeredAt,
      phase: 'pre-execute',
      action: 'allow',
      source: 'approval',
      tool: exec.name,
      sessionId: identity.sessionId,
      agentRole: identity.role,
      ruleId: currentRule.id,
      grantId: shape.grant.id,
      ...(exec.callId === undefined ? {} : { callId: exec.callId }),
      explanation: 'User granted a bounded grant',
    }).ok
    if (!grantAudited || !approvalAudited || !decisionAudited) {
      this.store.removeGrant(shape.grant.id)
      return this.denyAsk(
        exec, answeredAt, identity, resolution, 'AUDIT_WRITE_FAILED',
        'Audit log write failed', 'failed', currentRule.id,
      )
    }
    return await this.callNext(exec, answeredAt, outcome, next)
  }

  private evaluateExec(exec: ToolExecution, at: number): EvaluationOutcome {
    if (typeof at !== 'number' || !Number.isFinite(at) || at < 0) {
      return { ok: false, code: 'CLOCK_INVALID', message: 'Runtime clock returned an invalid timestamp' }
    }
    const identityResult = this.resolveIdentity(exec)
    if (!identityResult.ok) return identityResult
    const identity = identityResult.identity

    const policyState = this.policy.getState()
    if (policyState.policy === null || policyState.hash === null) {
      return {
        ok: false,
        code: 'POLICY_UNAVAILABLE',
        message: policyState.error?.message ?? 'Policy is not loaded',
        identity,
      }
    }
    const policy = policyState.policy
    const cwd = identity.header.cwd
    if (typeof cwd === 'string' && cwd.length > 0) {
      if (this.policy.isPolicyInsideDirectory(cwd)) {
        return {
          ok: false,
          code: 'POLICY_IN_WORKSPACE',
          message: 'Policy file is inside the session workspace',
          identity,
        }
      }
      const dataDir = this.store.getDataDir()
      const realCwd = realpathLoose(cwd)
      const realDataDir = realpathLoose(dataDir)
      if (
        isInsideRoot(realCwd, realDataDir)
        || isInsideRoot(cwd, dataDir)
        || isInsideRoot(realDataDir, realCwd)
        || isInsideRoot(dataDir, cwd)
      ) {
        return {
          ok: false,
          code: 'STATE_IN_WORKSPACE',
          message: 'Plugin state directory overlaps the session workspace',
          identity,
        }
      }
    }

    const storeError = this.store.getError()
    if (storeError !== null) {
      return {
        ok: false,
        code: storeError.code === 'storage_corrupt' ? 'STORAGE_CORRUPT' : 'STORAGE_UNAVAILABLE',
        message: storeError.message,
        identity,
      }
    }

    const capabilityResult = extractCapability({
      name: exec.name,
      arguments: exec.arguments,
      ...(typeof cwd === 'string' ? { cwd } : {}),
    })
    if (!capabilityResult.ok) {
      return {
        ok: false,
        code: capabilityResult.code === 'capability_invalid' ? 'CAPABILITY_INVALID' : 'TOOL_ARGUMENTS_INVALID',
        message: capabilityResult.message,
        identity,
      }
    }
    const capability = capabilityResult.capability
    let resolution: ResolvedCapabilityPaths | null = null
    if (capability.paths.length > 0) {
      const resolved = resolveCapabilityPaths(capability, cwd)
      if (!resolved.ok) {
        const pathIndexSuffix = resolved.pathIndex === undefined ? '' : ` at path index ${String(resolved.pathIndex)}`
        return {
          ok: false,
          code: 'PATH_RESOLUTION_FAILED',
          message: `Path resolution failed${pathIndexSuffix}: ${resolved.message}`,
          identity,
        }
      }
      resolution = resolved
    }
    const agent: AgentSubject = {
      role: identity.role,
      sessionId: identity.sessionId,
      ...(identity.preset === undefined ? {} : { preset: identity.preset }),
    }

    let grants: Grant[]
    let settings: SessionSettings | undefined
    try {
      const sessionIds = new Set(identity.lineage.map(node => node.sessionId))
      if (!sessionIds.has(identity.sessionId)) sessionIds.add(identity.sessionId)
      grants = []
      for (const sessionId of sessionIds) {
        for (const grant of this.store.getGrants(sessionId)) grants.push(grant)
      }
      settings = undefined
      for (const node of identity.lineage) {
        const found = this.store.getSettings(node.sessionId)
        if (found !== undefined) {
          settings = found.sessionId === identity.sessionId
            ? found
            : {
              sessionId: identity.sessionId,
              ...(found.profileId === undefined ? {} : { profileId: found.profileId }),
              ...(found.tightenings === undefined ? {} : { tightenings: found.tightenings }),
            }
          break
        }
      }
      if (settings === undefined) {
        const own = this.store.getSettings(identity.sessionId)
        if (own !== undefined) {
          settings = own.sessionId === identity.sessionId ? own : { ...own, sessionId: identity.sessionId }
        }
      }
    } catch (error: unknown) {
      const storeFailure = this.store.getError()
      const code = storeFailure?.code === 'storage_corrupt' ? 'STORAGE_CORRUPT' : 'STORAGE_UNAVAILABLE'
      const message = storeFailure?.message ?? (error instanceof Error ? error.message : String(error))
      return { ok: false, code, message, identity }
    }

    let decision = evaluate(
      policy,
      { capability, agent, lineage: identity.lineage },
      grants,
      settings,
      at,
    )
    if (resolution !== null && resolution.differs) {
      const realDecision = evaluate(
        policy,
        { capability: resolution.realCapability, agent, lineage: identity.lineage },
        grants,
        settings,
        at,
      )
      decision = combineDecisions(decision, realDecision, resolution)
    }
    return {
      ok: true,
      decision,
      policy,
      policyHash: policyState.hash,
      identity,
      capability,
      resolution,
      agent,
      lineage: identity.lineage,
      grants,
      settings,
    }
  }

  /**
   * Resolve missing subagent ancestors from cold session storage before the
   * synchronous evaluation. Cached headers let the later synchronous guard
   * re-check the same lineage without async I/O.
   */
  private async cacheColdAncestors(exec: ToolExecution): Promise<void> {
    if (this.coldHeaderOf === undefined || this.rememberHeader === undefined) return
    const header = exec.agent?.session?.header
    if (!validHeader(header) || header.origin !== 'subagent') return
    const seen = new Set<string>([header.id])
    let current: SessionHeader = header
    let depth = 0
    while (current.origin === 'subagent' && depth < MAX_LINEAGE_DEPTH) {
      const parentId = current.parentSession
      if (typeof parentId !== 'string' || parentId.length === 0 || seen.has(parentId)) break
      let parent = this.headerOf(parentId)
      if (parent !== undefined && !validHeader(parent)) parent = undefined
      if (parent === undefined) {
        try {
          const cold = await this.coldHeaderOf(parentId)
          if (cold !== undefined && validHeader(cold) && cold.id === parentId) {
            parent = cold
            this.rememberHeader(cold)
          }
        } catch {
          parent = undefined
        }
      }
      if (parent === undefined) break
      seen.add(parentId)
      depth += 1
      if (parent.origin !== 'subagent') break
      current = parent
    }
  }

  private resolveIdentity(exec: ToolExecution): { readonly ok: true; readonly identity: ResolvedIdentity } | { readonly ok: false; readonly code: 'IDENTITY_UNAVAILABLE'; readonly message: string } {
    const agent: AgentLike | undefined = exec.agent
    if (agent === undefined) {
      return { ok: false, code: 'IDENTITY_UNAVAILABLE', message: 'Tool call has no live agent' }
    }
    const header = agent.session?.header
    if (!validHeader(header)) {
      return { ok: false, code: 'IDENTITY_UNAVAILABLE', message: 'Tool call session header is missing or invalid' }
    }
    const role = header.origin === 'subagent' ? 'subagent' : 'main'
    const preset = typeof header.agentPreset === 'string' && header.agentPreset.length > 0 ? header.agentPreset : undefined
    const baseNode: LineageNode = {
      sessionId: header.id,
      ...(header.origin === undefined ? {} : { origin: header.origin }),
      ...(header.parentSession === undefined ? {} : { parentSession: header.parentSession }),
    }
    const lineage: LineageNode[] = [baseNode]
    if (role === 'subagent') {
      const chain = walkSubagentHeaders(header, (parentId) => {
        const parent = this.headerOf(parentId)
        return parent !== undefined && validHeader(parent) ? parent : undefined
      })
      for (const parent of chain.slice(1)) {
        lineage.push({
          sessionId: parent.id,
          ...(parent.origin === undefined ? {} : { origin: parent.origin }),
          ...(parent.parentSession === undefined ? {} : { parentSession: parent.parentSession }),
        })
      }
    }
    return {
      ok: true,
      identity: {
        header,
        role,
        sessionId: header.id,
        ...(preset === undefined ? {} : { preset }),
        lineage,
      },
    }
  }

  private auditDecision(
    exec: ToolExecution,
    at: number,
    phase: 'pre-execute' | 'guard',
    action: Action,
    decision: Decision,
    context: EvaluationContext,
    overrideReasonCode?: string,
  ): boolean {
    return this.audit.append({
      type: 'decision',
      code: overrideReasonCode ?? decision.reason.code,
      reasonCode: overrideReasonCode ?? decision.reason.code,
      at,
      phase,
      action,
      source: decision.source,
      tool: exec.name,
      sessionId: context.identity.sessionId,
      agentRole: context.identity.role,
      ...(context.identity.preset === undefined ? {} : { preset: context.identity.preset }),
      ...(exec.callId === undefined ? {} : { callId: exec.callId }),
      ...(decision.ruleId === undefined ? {} : { ruleId: decision.ruleId }),
      ...(decision.grantId === undefined ? {} : { grantId: decision.grantId }),
      explanation: decision.explanation,
    }).ok
  }

  private auditDenial(
    exec: ToolExecution,
    at: number,
    phase: 'pre-execute' | 'guard',
    code: string,
    message: string,
    identity?: ResolvedIdentity,
  ): void {
    this.audit.append({
      type: 'decision',
      code,
      reasonCode: code,
      at,
      phase,
      action: 'deny',
      source: 'error',
      tool: exec.name,
      ...(exec.callId === undefined ? {} : { callId: exec.callId }),
      ...(identity === undefined ? {} : { sessionId: identity.sessionId, agentRole: identity.role }),
      message: sanitizeReason(message),
    })
  }

  private auditApproval(
    exec: ToolExecution,
    at: number,
    identity: ResolvedIdentity,
    outcome: 'allow_once' | 'grant' | 'denied' | 'failed',
    code: string,
    ruleId?: string,
    detail?: string,
    grantId?: string,
  ): boolean {
    return this.audit.append({
      type: 'approval',
      code,
      outcome,
      at,
      tool: exec.name,
      sessionId: identity.sessionId,
      agentRole: identity.role,
      ...(exec.callId === undefined ? {} : { callId: exec.callId }),
      ...(ruleId === undefined ? {} : { ruleId }),
      ...(grantId === undefined ? {} : { grantId }),
      ...(detail === undefined ? {} : { detail: sanitizeReason(detail) }),
    }).ok
  }

  private pruneOneTime(at: number): void {
    for (const [key, marker] of this.oneTime) {
      if (marker.expiresAt <= at) this.oneTime.delete(key)
    }
  }

  private clearOneTime(exec: ToolExecution, sessionId: string): void {
    if (typeof exec.callId !== 'string' || exec.callId.length === 0) return
    this.oneTime.delete(`${sessionId}\u0000${exec.callId}`)
  }

  private takeOneTime(
    exec: ToolExecution,
    sessionId: string,
    capability: GrantCapability,
    resolution: ResolvedCapabilityPaths | null,
    at: number,
  ): OneTimeMarker | null {
    if (typeof exec.callId !== 'string' || exec.callId.length === 0) return null
    const key = `${sessionId}\u0000${exec.callId}`
    const marker = this.oneTime.get(key)
    if (marker === undefined) return null
    if (marker.expiresAt <= at) {
      this.oneTime.delete(key)
      return null
    }
    this.oneTime.delete(key)
    if (marker.sessionId !== sessionId) return null
    if (marker.capabilityKey !== capabilityKey(capability)) return null
    if (marker.realCapabilityKey !== realCapabilityKeyFor(resolution)) return null
    return marker
  }
}
