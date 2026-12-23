/**
 * Central domain limits for the pure core (policy, paths, grants, settings).
 * ADR 0003 and ADR 0004 refer to these named constants.
 */

export const MAX_POLICY_TEXT_LENGTH = 262144

export const MAX_RULES = 256
export const MAX_PROFILES = 64
export const MAX_PROFILE_RULES = 256
export const MAX_SESSION_TIGHTENINGS = 256

export const MAX_TOOLS_PER_MATCH = 64
export const MAX_EFFECTS_PER_MATCH = 5
export const MAX_PATHS_PER_MATCH = 64
export const MAX_AGENTS_PER_MATCH = 32

export const MAX_GRANT_TTLS = 8
export const MAX_USES = 1_000_000

export const MAX_TENANT_ID_LENGTH = 128
export const MAX_RULE_ID_LENGTH = 64
export const MAX_PROFILE_ID_LENGTH = 64
export const MAX_TOOL_NAME_LENGTH = 128
export const MAX_TITLE_LENGTH = 256
export const MAX_GRANT_ID_LENGTH = 128
export const MAX_SESSION_ID_LENGTH = 256
export const MAX_POLICY_HASH_LENGTH = 256
export const MAX_ISSUED_BY_LENGTH = 128
export const MAX_REVOKE_REASON_LENGTH = 256
export const MAX_PATHS_PER_CAPABILITY = 64
export const MAX_PRESET_LENGTH = 64

export const MAX_PATH_LENGTH = 1024
export const MAX_PATH_SEGMENTS = 128
export const MAX_PATTERN_LENGTH = 512
export const MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000
