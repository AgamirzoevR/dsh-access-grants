/**
 * Shared approval-question contract between the host runtime and the browser
 * approval card.
 *
 * The host still asks through `ctx.userQuestions.ask` with a blocking generic
 * question (no `intent.approval`, so four grant options stay compatible across
 * DSH versions). The plugin adds one JSON-safe metadata field to the question;
 * DSH forwards it unchanged to the owner client, where our slim top-priority
 * composer entry renders the dedicated EN/RU card. If the metadata is absent or
 * malformed, the client declines the entry and DSH's generic question card
 * remains the fallback.
 */

/** Stable question id used to recognise access-grants approval requests. */
export const ACCESS_GRANTS_APPROVAL_ID = 'access-grants:approval'

/** Metadata discriminator carried on the approval question. */
export const ACCESS_GRANTS_APPROVAL_KIND = 'access-grants-approval'

/** One approval choice offered by the host rule bounds. */
export type ApprovalChoiceKind = 'deny' | 'once' | 'ttl'

export interface ApprovalChoice {
  readonly kind: ApprovalChoiceKind
  readonly ttl?: string
  /** Exact option label the host expects back in the answer. */
  readonly label: string
}

/** JSON-safe plugin-owned metadata attached to the approval question. */
export interface ApprovalQuestionMetadata {
  readonly version: 1
  readonly kind: typeof ACCESS_GRANTS_APPROVAL_KIND
  readonly tool: string
  readonly effect: string
  readonly paths: readonly string[]
  readonly ruleId: string | null
  readonly options: readonly ApprovalChoice[]
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isValidChoice(value: unknown): value is ApprovalChoice {
  if (!isRecord(value)) return false
  if (value.kind !== 'deny' && value.kind !== 'once' && value.kind !== 'ttl') return false
  if (typeof value.label !== 'string' || value.label.length === 0) return false
  if (value.kind === 'ttl') {
    if (typeof value.ttl !== 'string' || value.ttl.length === 0) return false
  } else if (value.ttl !== undefined) {
    return false
  }
  return true
}

/**
 * Strictly validate plugin-owned approval metadata received over the wire.
 * @param value - untrusted candidate from a user-question item.
 * @returns whether the value is a complete, safe approval metadata record.
 */
export function isApprovalMetadata(value: unknown): value is ApprovalQuestionMetadata {
  if (!isRecord(value)) return false
  if (value.version !== 1 || value.kind !== ACCESS_GRANTS_APPROVAL_KIND) return false
  if (typeof value.tool !== 'string' || value.tool.length === 0) return false
  if (typeof value.effect !== 'string' || value.effect.length === 0) return false
  if (!Array.isArray(value.paths) || !value.paths.every(item => typeof item === 'string')) return false
  if (value.ruleId !== null && (typeof value.ruleId !== 'string' || value.ruleId.length === 0)) return false
  if (!Array.isArray(value.options) || value.options.length === 0) return false
  if (!value.options.every(isValidChoice)) return false
  const labels = new Set<string>()
  for (const option of value.options) {
    if (labels.has(option.label)) return false
    labels.add(option.label)
  }
  // The host always offers deny and once; accepting metadata without them
  // would make the safe default ambiguous.
  if (!value.options.some(option => option.kind === 'deny')) return false
  if (!value.options.some(option => option.kind === 'once')) return false
  if (value.options.filter(option => option.kind === 'once').length !== 1) return false
  if (value.options.filter(option => option.kind === 'deny').length !== 1) return false
  return true
}
