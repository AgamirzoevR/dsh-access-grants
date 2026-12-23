/**
 * Compatibility adapters for DSH 0.2.2-rc.1 and 0.3.0-rc.4.
 *
 * All version differences live here and are handled by structural feature
 * detection, never by checking a version string. The adapters keep the host
 * runtime on the shared subset: blocking userQuestions without wait/timeout,
 * string-only guard denials, stable user-question failure classification,
 * optional owner-stream detection and the cold-session header lookup that
 * differs between `ctx.sessionData` (0.3) and `ctx.sessionPersistence` (0.2.2).
 */

import type {
  AskUserQuestionAnswer,
  AskUserQuestionRequest,
  SessionHeader,
  UserQuestionsService,
} from '../dsh-types.ts'

/** Ask a blocking user question without version-specific wait/timeout fields. */
export function askBlockingQuestion(
  service: Pick<UserQuestionsService, 'ask'>,
  request: AskUserQuestionRequest,
): Promise<AskUserQuestionAnswer> {
  if (typeof service !== 'object' || service === null || typeof service.ask !== 'function') {
    const error = new Error('No user-questions answerer is available') as Error & { code?: string }
    error.code = 'NO_PROVIDER'
    return Promise.reject(error)
  }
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

export type UserQuestionFailureCode =
  | 'APPROVAL_ABORTED'
  | 'APPROVAL_UNAVAILABLE'
  | 'DELEGATED_CALLER'
  | 'APPROVAL_FAILED'

function errorCodeOf(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null || !('code' in error)) return undefined
  const code = (error as { readonly code?: unknown }).code
  return typeof code === 'string' ? code : undefined
}

/**
 * Classify a failed `userQuestions.ask` call from either DSH version into the
 * host runtime's stable fail-closed approval codes. Both versions throw
 * errors carrying `code`; 0.3 adds `PROVIDER_ERROR`/`ASK_TIMED_OUT`, while
 * 0.2.2 only knows `ASK_ABORTED`/`ASK_CANCELLED` (plus the shared codes).
 */
export function classifyUserQuestionError(
  error: unknown,
  context: { readonly graceExpired: boolean; readonly signalAborted: boolean },
): UserQuestionFailureCode {
  if (context.graceExpired) return 'APPROVAL_ABORTED'
  const rawCode = errorCodeOf(error)
  if (rawCode === 'NO_PROVIDER' || rawCode === 'CALLER_NOT_LIVE') return 'APPROVAL_UNAVAILABLE'
  if (rawCode === 'ASK_ABORTED' || rawCode === 'ASK_CANCELLED' || rawCode === 'ASK_TIMED_OUT') {
    return 'APPROVAL_ABORTED'
  }
  if (rawCode === 'DELEGATED_CALLER') return 'DELEGATED_CALLER'
  if (context.signalAborted) return 'APPROVAL_ABORTED'
  return 'APPROVAL_FAILED'
}

/** Structural cold-session services available on the host context. */
export interface ColdSessionServices {
  /** DSH 0.3 `ctx.sessionData` with `open(id, { mode: 'read' })`. */
  readonly sessionData?: unknown
  /** DSH 0.2.2 `ctx.sessionPersistence` with `stat(id)`. */
  readonly sessionPersistence?: unknown
}

export type ColdHeaderLookup = (sessionId: string) => Promise<SessionHeader | undefined>

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function headerOfSnapshot(value: unknown): SessionHeader | undefined {
  if (!isRecord(value)) return undefined
  const header = value.header
  return isRecord(header) ? header as unknown as SessionHeader : undefined
}

/**
 * Build a read-only cold-session header lookup with structural feature
 * detection: prefers the 0.3 `sessionData.open(..., { mode: 'read' })` API and
 * falls back to the 0.2.2 `sessionPersistence.stat(id)` API. Any failure or
 * unexpected shape returns `undefined` (callers fail closed).
 */
export function createColdHeaderLookup(services: ColdSessionServices): ColdHeaderLookup {
  const sessionData = isRecord(services.sessionData) ? services.sessionData : undefined
  const sessionPersistence = isRecord(services.sessionPersistence) ? services.sessionPersistence : undefined
  const open = sessionData !== undefined && typeof sessionData.open === 'function'
    ? sessionData.open as (sessionId: string, options: { readonly mode: 'read' }) => Promise<unknown>
    : undefined
  const stat = sessionPersistence !== undefined && typeof sessionPersistence.stat === 'function'
    ? sessionPersistence.stat as (sessionId: string, options?: { readonly signal?: AbortSignal }) => Promise<unknown>
    : undefined

  return async (sessionId: string): Promise<SessionHeader | undefined> => {
    if (typeof sessionId !== 'string' || sessionId.length === 0) return undefined
    try {
      if (open !== undefined) {
        return headerOfSnapshot(await open.call(sessionData, sessionId, { mode: 'read' }))
      }
      if (stat !== undefined) {
        return headerOfSnapshot(await stat.call(sessionPersistence, sessionId))
      }
    } catch {
      return undefined
    }
    return undefined
  }
}

/**
 * Resolve cold-session header services from the host context by name, keeping
 * all version-specific service names inside this compatibility module.
 */
export function createColdHeaderLookupFromContext(resolve: (serviceName: string) => unknown): ColdHeaderLookup {
  const read = (name: string): unknown => {
    try {
      return resolve(name)
    } catch {
      return undefined
    }
  }
  return createColdHeaderLookup({
    sessionData: read('sessionData'),
    sessionPersistence: read('sessionPersistence'),
  })
}
