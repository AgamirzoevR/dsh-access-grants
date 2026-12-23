/**
 * Public interface of the pure core (`src/core/`).
 *
 * The core is intentionally free of Node/DSH imports, I/O, clocks and global
 * mutable state; callers pass validated data and `now` explicitly.
 */

export {
  PATH_LIMITS,
  compileGlob,
  matchesGlob,
  normalizePath,
  type CompiledGlob,
  type GlobResult,
  type PathErrorCode,
  type PathResult,
  type PatternErrorCode,
} from './path.ts'

export { MAX_TTL_MS, parseDurationMs } from './duration.ts'

export {
  MAX_PATH_LENGTH,
  MAX_PATH_SEGMENTS,
  MAX_PATTERN_LENGTH,
  MAX_POLICY_TEXT_LENGTH,
} from './limits.ts'

export {
  ACTION_STRICTNESS,
  POLICY_LIMITS,
  isAction,
  isValidAgentSelector,
  isValidRuleId,
  isValidTenantId,
  isValidToolName,
  parsePolicyJson,
  strictestAction,
  validatePolicy,
} from './policy.ts'

export {
  MAX_LINEAGE_DEPTH,
  matchesAgentSelector,
  matchesAgentSelectors,
  resolveSubagentAncestry,
  type AncestryErrorCode,
  type AncestryResult,
} from './agents.ts'

export { matchesRuleCapability } from './rules.ts'

export { validateSessionSettings } from './settings.ts'

export { evaluate } from './evaluate.ts'

export {
  GRANT_LIMITS,
  checkGrantAgainstRule,
  consumeGrantUse,
  grantCoversCapability,
  grantStatus,
  isGrantActive,
  remainingUses,
  revokeGrant,
  snapshotCapability,
  validateGrantShape,
  type ConsumeGrantResult,
  type GrantCheckResult,
  type GrantShapeErrorCode,
  type GrantShapeResult,
  type GrantViolationCode,
  type RevokeGrantResult,
  type SnapshotErrorCode,
  type SnapshotResult,
} from './grants.ts'

export type {
  Action,
  AgentRole,
  AgentSelector,
  AgentSubject,
  CapabilityRequest,
  Decision,
  DecisionReason,
  DecisionReasonCode,
  DecisionSource,
  EvaluateRequest,
  Grant,
  GrantBounds,
  GrantCapability,
  GrantScope,
  GrantSource,
  GrantStatus,
  GrantTtl,
  LineageNode,
  LocalizedText,
  MatchedRule,
  Policy,
  PolicyEffect,
  PolicyMatch,
  PolicyParseResult,
  PolicyRule,
  PolicyValidationCode,
  RuleTightening,
  SessionProfile,
  SessionSettings,
  SettingsValidationCode,
  ToolEffect,
  ValidationIssue,
  ValidationParams,
} from './types.ts'
