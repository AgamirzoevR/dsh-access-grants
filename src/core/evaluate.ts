/**
 * Pure policy evaluator: validates inputs fail-closed, computes the strictest
 * rule/default outcome per base selectors and per path, then lets an active
 * grant replace only a rule `ask`.
 */

import { matchesAgentSelectors, resolveSubagentAncestry } from './agents.ts'
import {
  checkGrantAgainstRule,
  grantCoversCapability,
  isGrantActive,
  snapshotCapability,
  validateGrantShape,
} from './grants.ts'
import { ACTION_STRICTNESS, strictestAction, validatePolicy } from './policy.ts'
import type { CompiledGlob } from './path.ts'
import { compileRulePatternGlobs, matchesRuleBase, matchesRuleCapability } from './rules.ts'
import { validateSessionSettings } from './settings.ts'
import type {
  Action,
  AgentSubject,
  Decision,
  DecisionReasonCode,
  EvaluateRequest,
  Grant,
  GrantCapability,
  LineageNode,
  MatchedRule,
  Policy,
  PolicyRule,
  SessionSettings,
  ValidationIssue,
  ValidationParams,
} from './types.ts'

type PlainObject = Record<string, unknown>

const REQUEST_FIELDS: ReadonlySet<string> = new Set(['capability', 'agent', 'lineage'])
const AGENT_FIELDS: ReadonlySet<string> = new Set(['role', 'sessionId', 'preset'])
const LINEAGE_FIELDS: ReadonlySet<string> = new Set(['sessionId', 'origin', 'parentSession'])

function hasUnknownField(obj: PlainObject, allowed: ReadonlySet<string>): boolean {
  return Object.keys(obj).some(key => !allowed.has(key))
}

interface Candidate {
  readonly source: 'rule' | 'default'
  readonly action: Action
  readonly ruleId?: string
}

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

function compareStrings(first: string, second: string): number {
  if (first < second) return -1
  if (first > second) return 1
  return 0
}

function formatCapability(capability: GrantCapability): string {
  const paths = capability.paths.length === 0 ? '' : ` paths=[${capability.paths.join(', ')}]`
  return `${capability.tool}(${capability.effect})${paths}`
}

function errorDecision(
  code: DecisionReasonCode,
  explanation: string,
  options?: {
    readonly params?: ValidationParams
    readonly issues?: readonly ValidationIssue[]
  },
): Decision {
  return {
    action: 'deny',
    source: 'error',
    reason: {
      code,
      ...(options?.params === undefined ? {} : { params: options.params }),
    },
    matchedRules: [],
    ...(options?.issues === undefined ? {} : { issues: options.issues }),
    explanation,
  }
}

function ruleReasonCode(action: Action): DecisionReasonCode {
  if (action === 'allow') return 'rule_allow'
  if (action === 'ask') return 'rule_ask'
  return 'rule_deny'
}

function defaultReasonCode(action: Action): DecisionReasonCode {
  if (action === 'allow') return 'default_allow'
  if (action === 'ask') return 'default_ask'
  return 'default_deny'
}

function prefersCandidate(candidate: Candidate, current: Candidate): boolean {
  const candidateRank = ACTION_STRICTNESS[candidate.action]
  const currentRank = ACTION_STRICTNESS[current.action]
  if (candidateRank !== currentRank) return candidateRank > currentRank
  if (candidate.source !== current.source) return candidate.source === 'rule'
  if (candidate.source === 'rule' && current.source === 'rule') {
    const candidateId = candidate.ruleId ?? ''
    const currentId = current.ruleId ?? ''
    return compareStrings(candidateId, currentId) < 0
  }
  return false
}

function chooseStrictest(candidates: readonly Candidate[]): Candidate {
  const first = candidates[0]
  if (first === undefined) return { source: 'default', action: 'deny' }
  let best = first
  for (let index = 1; index < candidates.length; index += 1) {
    const candidate = candidates[index]
    if (candidate !== undefined && prefersCandidate(candidate, best)) best = candidate
  }
  return best
}

function validateRequest(
  rawRequest: unknown,
): { readonly ok: true; readonly capability: GrantCapability; readonly agent: AgentSubject; readonly lineage: readonly LineageNode[] } | { readonly ok: false; readonly decision: Decision } {
  if (!isPlainObject(rawRequest)) {
    return { ok: false, decision: errorDecision('error_request_invalid', 'Tool request must be an object') }
  }
  if (hasUnknownField(rawRequest, REQUEST_FIELDS)) {
    return { ok: false, decision: errorDecision('error_request_invalid', 'Tool request has unknown fields') }
  }
  const snapshot = snapshotCapability(rawRequest.capability)
  if (!snapshot.ok) {
    return {
      ok: false,
      decision: errorDecision('error_request_invalid', `Invalid capability: ${snapshot.message}`, {
        params: { reason: snapshot.code },
      }),
    }
  }

  const rawAgent = rawRequest.agent
  if (!isPlainObject(rawAgent)) {
    return { ok: false, decision: errorDecision('error_request_invalid', 'Tool request must include an agent') }
  }
  if (hasUnknownField(rawAgent, AGENT_FIELDS)) {
    return { ok: false, decision: errorDecision('error_request_invalid', 'Agent has unknown fields') }
  }
  const role = rawAgent.role
  if (role !== 'main' && role !== 'subagent' && role !== 'unknown') {
    return { ok: false, decision: errorDecision('error_request_invalid', 'Agent role is invalid') }
  }
  if (
    typeof rawAgent.sessionId !== 'string'
    || rawAgent.sessionId.length === 0
    || rawAgent.sessionId.length > 256
    || !isControlFree(rawAgent.sessionId)
  ) {
    return { ok: false, decision: errorDecision('error_request_invalid', 'Agent sessionId is invalid') }
  }
  let preset: string | undefined
  if (hasValue(rawAgent, 'preset')) {
    if (
      typeof rawAgent.preset !== 'string'
      || rawAgent.preset.length === 0
      || rawAgent.preset.length > 64
      || !isControlFree(rawAgent.preset)
    ) {
      return { ok: false, decision: errorDecision('error_request_invalid', 'Agent preset is invalid') }
    }
    preset = rawAgent.preset
  }
  const agent: AgentSubject = {
    role,
    sessionId: rawAgent.sessionId,
    ...(preset === undefined ? {} : { preset }),
  }

  if (!Array.isArray(rawRequest.lineage)) {
    return { ok: false, decision: errorDecision('error_request_invalid', 'Lineage must be an array') }
  }
  const lineage: LineageNode[] = []
  for (const node of rawRequest.lineage) {
    if (
      !isPlainObject(node)
      || hasUnknownField(node, LINEAGE_FIELDS)
      || typeof node.sessionId !== 'string'
      || (hasValue(node, 'origin') && typeof node.origin !== 'string')
      || (hasValue(node, 'parentSession') && typeof node.parentSession !== 'string')
    ) {
      const code = role === 'subagent' ? 'error_lineage_invalid' : 'error_request_invalid'
      return { ok: false, decision: errorDecision(code, 'Lineage node is invalid') }
    }
    lineage.push({
      sessionId: node.sessionId,
      ...(hasValue(node, 'origin') ? { origin: node.origin as string } : {}),
      ...(hasValue(node, 'parentSession') ? { parentSession: node.parentSession as string } : {}),
    })
  }

  const ancestry = resolveSubagentAncestry(agent, lineage)
  if (!ancestry.ok) {
    return {
      ok: false,
      decision: errorDecision('error_lineage_invalid', ancestry.message, {
        params: { lineage: ancestry.code },
      }),
    }
  }

  return { ok: true, capability: snapshot.capability, agent, lineage }
}

/**
 * Evaluate one tool call against a policy, grants and session settings.
 *
 * The function is pure and fail-closed: malformed policy/request/settings or
 * any internal failure yield `deny` with `source: 'error'`.
 */
export function evaluate(
  policy: Policy,
  request: EvaluateRequest,
  grants: readonly Grant[],
  sessionSettings: SessionSettings | undefined,
  now: number,
): Decision {
  try {
    return evaluateValidated(policy, request, grants, sessionSettings, now)
  } catch {
    return errorDecision('error_internal', 'Access evaluation failed; failing closed')
  }
}

function evaluateValidated(
  rawPolicy: Policy,
  rawRequest: EvaluateRequest,
  rawGrants: readonly Grant[],
  sessionSettings: SessionSettings | undefined,
  now: number,
): Decision {
  const policyResult = validatePolicy(rawPolicy)
  if (!policyResult.ok) {
    return errorDecision('error_policy_invalid', 'Policy validation failed; failing closed', {
      issues: policyResult.errors,
    })
  }
  const policy = policyResult.policy

  if (typeof now !== 'number' || !Number.isFinite(now)) {
    return errorDecision('error_request_invalid', 'Evaluation time must be a finite number')
  }

  const requestResult = validateRequest(rawRequest)
  if (!requestResult.ok) return requestResult.decision
  const { capability, agent } = requestResult
  const ancestry = resolveSubagentAncestry(agent, requestResult.lineage)
  if (!ancestry.ok) {
    return errorDecision('error_lineage_invalid', ancestry.message, {
      params: { lineage: ancestry.code },
    })
  }

  if (!Array.isArray(rawGrants)) {
    return errorDecision('error_grants_invalid', 'Grants must be an array')
  }

  const settingsIssues = validateSessionSettings(policy, sessionSettings)
  if (settingsIssues.length > 0) {
    return errorDecision('error_session_settings_invalid', 'Session settings are invalid; failing closed', {
      issues: settingsIssues,
    })
  }
  if (sessionSettings !== undefined && sessionSettings.sessionId !== agent.sessionId) {
    return errorDecision('error_session_settings_invalid', 'Session settings belong to a different session', {
      issues: [{
        path: '$.sessionId',
        code: 'settings.session_mismatch',
        message: 'Session settings sessionId does not match the calling session',
      }],
    })
  }

  const profile = sessionSettings?.profileId === undefined
    ? undefined
    : policy.sessionProfiles.find(candidate => candidate.id === sessionSettings.profileId)
  if (sessionSettings?.profileId !== undefined && profile === undefined) {
    return errorDecision('error_session_settings_invalid', 'Session profile is unknown; failing closed')
  }

  let effectiveDefault = policy.defaultAction
  if (profile?.defaultAction !== undefined) {
    effectiveDefault = strictestAction(effectiveDefault, profile.defaultAction)
  }
  const fallbackAction: Action = capability.effect === 'unknown' ? 'deny' : effectiveDefault

  const effectiveActions = new Map<string, Action>()
  for (const rule of policy.rules) {
    let action = rule.action
    if (profile !== undefined) {
      for (const tightening of profile.rules) {
        if (tightening.ruleId === rule.id) action = strictestAction(action, tightening.action)
      }
    }
    if (sessionSettings?.tightenings !== undefined) {
      for (const tightening of sessionSettings.tightenings) {
        if (tightening.ruleId === rule.id) action = strictestAction(action, tightening.action)
      }
    }
    effectiveActions.set(rule.id, action)
  }

  const matchedRules: MatchedRule[] = []
  let baseOutcome: Candidate | undefined
  const pathOutcomes = new Map<string, Candidate>()

  for (const rule of policy.rules) {
    if (!matchesRuleBase(rule, capability, agent)) continue
    let globs: readonly CompiledGlob[] | null = null
    const hasPaths = rule.match.paths !== undefined
    if (hasPaths) {
      globs = compileRulePatternGlobs(rule)
      if (globs === null) continue
    }
    const effectiveAction = effectiveActions.get(rule.id) ?? rule.action

    if (!hasPaths) {
      matchedRules.push({
        ruleId: rule.id,
        policyAction: rule.action,
        effectiveAction,
      })
      const candidate: Candidate = { source: 'rule', action: effectiveAction, ruleId: rule.id }
      if (baseOutcome === undefined || prefersCandidate(candidate, baseOutcome)) baseOutcome = candidate
      continue
    }

    const compiled = globs ?? []
    for (const path of capability.paths) {
      if (!compiled.some(glob => glob.matches(path))) continue
      matchedRules.push({
        ruleId: rule.id,
        policyAction: rule.action,
        effectiveAction,
        path,
      })
      const candidate: Candidate = { source: 'rule', action: effectiveAction, ruleId: rule.id }
      const existing = pathOutcomes.get(path)
      if (existing === undefined || prefersCandidate(candidate, existing)) pathOutcomes.set(path, candidate)
    }
  }

  matchedRules.sort((first, second) => {
    const byRule = compareStrings(first.ruleId, second.ruleId)
    if (byRule !== 0) return byRule
    return compareStrings(first.path ?? '', second.path ?? '')
  })

  const candidates: Candidate[] = []
  if (baseOutcome !== undefined) {
    candidates.push(baseOutcome)
    for (const candidate of pathOutcomes.values()) candidates.push(candidate)
  } else if (capability.paths.length === 0) {
    candidates.push({ source: 'default', action: fallbackAction })
  } else {
    let uncovered = false
    for (const path of capability.paths) {
      const candidate = pathOutcomes.get(path)
      if (candidate === undefined) uncovered = true
      else candidates.push(candidate)
    }
    if (uncovered) candidates.push({ source: 'default', action: fallbackAction })
  }

  const outcome = chooseStrictest(candidates)
  const baseReasonCode = outcome.source === 'rule'
    ? ruleReasonCode(outcome.action)
    : defaultReasonCode(outcome.action)

  let explanation: string
  if (outcome.source === 'rule' && outcome.ruleId !== undefined) {
    const deciding = matchedRules.find(entry => entry.ruleId === outcome.ruleId)
    const policyAction = deciding?.policyAction ?? outcome.action
    explanation = `Rule "${outcome.ruleId}" (policy action: ${policyAction}) produced ${outcome.action} for ${formatCapability(capability)}`
  } else if (capability.effect === 'unknown' && effectiveDefault !== 'deny') {
    explanation = `Unknown tool effect requires an explicit tool-name rule; fail-closed deny applied instead of defaultAction "${effectiveDefault}" for ${formatCapability(capability)}`
  } else {
    explanation = `No rule matched ${formatCapability(capability)}; defaultAction "${effectiveDefault}" produced ${outcome.action}`
  }

  const baseDecision: Decision = {
    action: outcome.action,
    source: outcome.source,
    reason: {
      code: baseReasonCode,
      ...(outcome.source === 'rule' && outcome.ruleId !== undefined
        ? { params: { ruleId: outcome.ruleId, action: outcome.action } }
        : {}),
    },
    ...(outcome.source === 'rule' && outcome.ruleId !== undefined ? { ruleId: outcome.ruleId } : {}),
    matchedRules,
    explanation,
  }

  if (outcome.action !== 'ask') return baseDecision

  const grantCandidates: Grant[] = []
  for (const rawGrant of rawGrants as readonly unknown[]) {
    const shape = validateGrantShape(rawGrant)
    if (shape.ok) grantCandidates.push(shape.grant)
  }
  grantCandidates.sort((first, second) => compareStrings(first.id, second.id))

  const rulesById = new Map<string, PolicyRule>()
  for (const rule of policy.rules) rulesById.set(rule.id, rule)

  if (agent.role === 'main' || agent.role === 'subagent') {
    for (const grant of grantCandidates) {
      if (grant.tenantId !== policy.tenantId) continue
      const rule = rulesById.get(grant.ruleId)
      if (rule === undefined || rule.action !== 'ask') continue
      const bounds = rule.grant
      if (bounds === undefined) continue
      if (!checkGrantAgainstRule(grant, rule).ok) continue
      if (rule.match.agents !== undefined && !matchesAgentSelectors(agent, rule.match.agents)) continue
      if (bounds.agents !== undefined && !matchesAgentSelectors(agent, bounds.agents)) continue

      if (grant.sessionId !== agent.sessionId) {
        if (agent.role !== 'subagent') continue
        if (!ancestry.sessionIds.includes(grant.sessionId)) continue
        if (!bounds.subagents) continue
      }

      if (!matchesRuleCapability(rule, capability, agent)) continue
      if (!grantCoversCapability(grant, capability, rule, agent)) continue
      if (!isGrantActive(grant, now)) continue

      return {
        action: 'allow',
        source: 'grant',
        reason: { code: 'grant_allow', params: { grantId: grant.id, ruleId: rule.id } },
        grantId: grant.id,
        ruleId: rule.id,
        matchedRules,
        explanation: `Grant "${grant.id}" (${grant.source}) allowed ${formatCapability(capability)} via rule "${rule.id}"`,
      }
    }
  }

  return baseDecision
}
