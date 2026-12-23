/**
 * Compatibility starter for DSH 0.2.2-rc.1 / 0.3.0-rc.4.
 *
 * Full version adapters and contract tests arrive in Stage 4; these helpers
 * already keep the Stage 2 host code on the shared, structural subset:
 * blocking userQuestions without wait/timeout, string-only guard denials, and
 * optional `hasLiveClient` feature detection.
 */

import type {
  AskUserQuestionAnswer,
  AskUserQuestionRequest,
  UserQuestionsService,
} from '../dsh-types.ts'

/** Ask a blocking user question without version-specific wait/timeout fields. */
export function askBlockingQuestion(
  service: Pick<UserQuestionsService, 'ask'>,
  request: AskUserQuestionRequest,
): Promise<AskUserQuestionAnswer> {
  return service.ask({
    agent: request.agent,
    questions: request.questions,
    ...(request.signal === undefined ? {} : { signal: request.signal }),
  })
}

/** Normalize guard output to the string-only form supported by both versions. */
export function guardDenialString(denial: string | { readonly reason?: unknown } | undefined): string | undefined {
  if (denial === undefined) return undefined
  if (typeof denial === 'string') return denial
  if (typeof denial === 'object' && denial !== null && typeof denial.reason === 'string' && denial.reason.length > 0) {
    return denial.reason
  }
  return 'Access grants denied'
}

/** Feature-detect an active owner event stream on the gateway, failing closed. */
export function hasLiveOwnerClient(gateway: unknown): boolean {
  if (typeof gateway !== 'object' || gateway === null) return false
  const candidate = gateway as { readonly hasLiveClient?: unknown }
  if (typeof candidate.hasLiveClient !== 'function') return false
  try {
    return (candidate.hasLiveClient as () => unknown).call(gateway) === true
  } catch {
    return false
  }
}
