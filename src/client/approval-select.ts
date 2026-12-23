/**
 * Pure chain selector for the plugin-owned approval card. Kept free of React
 * so the fallback contract (foreign/unmarked questions decline) is unit-tested.
 */

import type { ApprovalQuestionLike } from './model.ts'
import { isAccessGrantsApprovalQuestion } from './model.ts'

/** Structural view of DSH's public PendingQuestion carrier (no runtime import). */
export interface PendingQuestionSnapshot {
  readonly closed?: boolean
  readonly channel?: 'waterfall' | 'rpc' | 'none'
  readonly state?: 'open' | 'continued'
}

export interface PendingQuestionLike {
  readonly kind?: string
  readonly key?: string
  readonly sessionId?: string
  readonly questions?: readonly ApprovalQuestionLike[]
  readonly dismissal?: 'hide' | 'cancel'
  snapshot(): PendingQuestionSnapshot
  subscribe(listener: () => void): () => void
  answer(answer: { readonly answers: readonly { readonly id: string; readonly selected: readonly string[] }[] }): Promise<void>
  dismiss(): Promise<void>
}

export function isPendingQuestion(value: unknown): value is PendingQuestionLike {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const candidate = value as Partial<PendingQuestionLike>
  return Array.isArray(candidate.questions)
    && typeof candidate.answer === 'function'
    && typeof candidate.dismiss === 'function'
    && typeof candidate.snapshot === 'function'
    && typeof candidate.subscribe === 'function'
}

/**
 * Chain selector: matches only our marked approval question; every other
 * pending interaction (generic questions, approvals, foreign plugins) declines.
 */
export function selectAccessGrantsApproval(owner: { readonly pendingInteraction?: unknown }): PendingQuestionLike | null {
  const candidate = owner.pendingInteraction
  if (!isPendingQuestion(candidate)) return null
  if (candidate.kind !== 'question') return null
  if (!Array.isArray(candidate.questions) || candidate.questions.length !== 1) return null
  const question = candidate.questions[0]
  if (question === undefined || !isAccessGrantsApprovalQuestion(question)) return null
  return candidate
}
