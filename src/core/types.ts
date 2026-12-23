/**
 * Domain types for the pure core: policy, capabilities, grants, session
 * settings and decisions. These types are shared by the validator, matcher,
 * grant logic and evaluator, and contain no Node/DSH dependencies.
 */

export type Action = 'allow' | 'ask' | 'deny'

export type ToolEffect = 'read' | 'write' | 'delete' | 'execute' | 'network' | 'unknown'

export type PolicyEffect = Exclude<ToolEffect, 'unknown'>

export type AgentRole = 'main' | 'subagent' | 'unknown'

export type AgentSelector = 'main' | 'subagent' | `preset:${string}`

export type GrantScope = 'call' | 'rule'

export type GrantSource = 'approval' | 'admin' | 'policy'

export type GrantTtl = string

export type GrantStatus = 'active' | 'malformed' | 'revoked' | 'not_yet_valid' | 'expired' | 'exhausted'

export type DecisionSource = 'rule' | 'grant' | 'default' | 'error'

export type DecisionReasonCode =
  | 'rule_allow'
  | 'rule_ask'
  | 'rule_deny'
  | 'grant_allow'
  | 'default_allow'
  | 'default_ask'
  | 'default_deny'
  | 'error_policy_invalid'
  | 'error_request_invalid'
  | 'error_lineage_invalid'
  | 'error_grants_invalid'
  | 'error_session_settings_invalid'
  | 'error_internal'

export interface LocalizedText {
  readonly en: string
  readonly ru: string
}

export interface PolicyMatch {
  readonly tools?: readonly string[]
  readonly effects?: readonly PolicyEffect[]
  readonly paths?: readonly string[]
  readonly agents?: readonly AgentSelector[]
}

export interface GrantBounds {
  readonly ttl: readonly GrantTtl[]
  readonly maxTtl?: string
  readonly maxUses: number
  readonly subagents: boolean
  readonly agents?: readonly AgentSelector[]
  readonly scopes: readonly GrantScope[]
}

export interface PolicyRule {
  readonly id: string
  readonly match: PolicyMatch
  readonly action: Action
  readonly grant?: GrantBounds
}

export interface RuleTightening {
  readonly ruleId: string
  readonly action: Action
}

export interface SessionProfile {
  readonly id: string
  readonly title?: LocalizedText
  readonly defaultAction?: Action
  readonly rules: readonly RuleTightening[]
}

export interface Policy {
  readonly version: 1
  readonly tenantId: string
  readonly defaultAction: Action
  readonly rules: readonly PolicyRule[]
  readonly sessionProfiles: readonly SessionProfile[]
}

export type PolicyValidationCode =
  | 'policy.not_object'
  | 'policy.invalid_json'
  | 'policy.too_large'
  | 'policy.unknown_field'
  | 'policy.missing_field'
  | 'policy.invalid_type'
  | 'policy.unsupported_version'
  | 'policy.too_many_items'
  | 'string.empty'
  | 'string.too_long'
  | 'array.empty'
  | 'tenant.invalid'
  | 'action.invalid'
  | 'rule.id_invalid'
  | 'rule.duplicate_id'
  | 'rule.match_empty'
  | 'rule.grant_not_allowed'
  | 'tool.invalid_name'
  | 'tool.duplicate'
  | 'effect.invalid'
  | 'effect.duplicate'
  | 'agent.invalid'
  | 'agent.duplicate'
  | 'pattern.invalid'
  | 'pattern.duplicate'
  | 'grant.ttl_invalid'
  | 'grant.ttl_duplicate'
  | 'grant.max_ttl_invalid'
  | 'grant.max_ttl_too_small'
  | 'grant.max_uses_invalid'
  | 'grant.subagents_invalid'
  | 'grant.scope_invalid'
  | 'grant.scope_duplicate'
  | 'profile.id_invalid'
  | 'profile.duplicate_id'
  | 'profile.rule_unknown'
  | 'profile.rule_duplicate'
  | 'profile.tightening_loosen'
  | 'profile.default_action_loosen'

export type ValidationParams = Readonly<Record<string, string | number | boolean>>

export interface ValidationIssue<Code extends string = string> {
  readonly path: string
  readonly code: Code
  readonly params?: ValidationParams
  readonly message: string
}

export type PolicyParseResult =
  | { readonly ok: true; readonly policy: Policy }
  | { readonly ok: false; readonly errors: readonly ValidationIssue<PolicyValidationCode>[] }

export type SettingsValidationCode =
  | 'settings.not_object'
  | 'settings.unknown_field'
  | 'settings.missing_field'
  | 'settings.invalid_type'
  | 'settings.too_many_items'
  | 'settings.session_invalid'
  | 'settings.session_mismatch'
  | 'settings.profile_unknown'
  | 'settings.rule_id_invalid'
  | 'settings.rule_unknown'
  | 'settings.rule_duplicate'
  | 'settings.tightening_loosen'
  | 'action.invalid'
  | 'string.empty'
  | 'string.too_long'

export interface CapabilityRequest {
  readonly tool: string
  readonly effect: ToolEffect
  readonly paths: readonly string[]
}

export interface GrantCapability {
  readonly tool: string
  readonly effect: ToolEffect
  readonly paths: readonly string[]
}

export interface AgentSubject {
  readonly role: AgentRole
  readonly sessionId: string
  readonly preset?: string
  readonly origin?: string
  readonly parentSession?: string
  readonly delegationDepth?: number
}

export interface LineageNode {
  readonly sessionId: string
  readonly origin?: string
  readonly parentSession?: string
}

export interface EvaluateRequest {
  readonly capability: CapabilityRequest
  readonly agent: AgentSubject
  readonly lineage: readonly LineageNode[]
}

export interface Grant {
  readonly id: string
  readonly tenantId: string
  readonly sessionId: string
  readonly ruleId: string
  readonly policyHash: string
  readonly scope: GrantScope
  readonly capability: GrantCapability
  readonly ttl: GrantTtl
  readonly issuedAt: number
  readonly expiresAt: number | null
  readonly maxUses: number
  readonly usesUsed: number
  readonly source: GrantSource
  readonly issuedBy: string
  readonly revoked: boolean
  readonly revokedAt?: number
  readonly revokeReason?: string
}

export interface SessionSettings {
  readonly sessionId: string
  readonly profileId?: string
  readonly tightenings?: readonly RuleTightening[]
}

export interface MatchedRule {
  readonly ruleId: string
  readonly policyAction: Action
  readonly effectiveAction: Action
  readonly path?: string
}

export interface DecisionReason {
  readonly code: DecisionReasonCode
  readonly params?: ValidationParams
}

export interface Decision {
  readonly action: Action
  readonly source: DecisionSource
  readonly reason: DecisionReason
  readonly ruleId?: string
  readonly grantId?: string
  readonly matchedRules: readonly MatchedRule[]
  readonly issues?: readonly ValidationIssue[]
  readonly explanation: string
}
