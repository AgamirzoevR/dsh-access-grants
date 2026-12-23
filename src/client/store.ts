/**
 * Client data access and session snapshot cache for the access-grants UI.
 *
 * All host access goes through the owner-only `accessGrants` Remote mounted by
 * this plugin. Errors fail closed in the UI (surfaced as messages, never as
 * implied permissions); permission changes are only initiated by explicit
 * owner actions.
 */

import type { ClientContext, RemoteResult } from '../dsh-types.ts'
import { isAction, type Policy, type SessionSettings } from '../core/index.ts'
import type {
  PolicyHostErrorLike,
  PolicyView,
  RuntimeSnapshotView,
} from './model.ts'
import type { AccessGrantsRemote } from './remote.ts'
import { resolveRemote } from './remote.ts'

export class ClientRemoteError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(message)
    this.name = 'ClientRemoteError'
    this.code = code
  }
}

function remoteError(error: unknown): ClientRemoteError {
  if (error instanceof ClientRemoteError) return error
  if (typeof error === 'object' && error !== null) {
    const code = 'code' in error && typeof (error as { code?: unknown }).code === 'string'
      ? (error as { code: string }).code
      : 'request_failed'
    const message = error instanceof Error ? error.message : String(error)
    return new ClientRemoteError(code, message)
  }
  return new ClientRemoteError('request_failed', String(error))
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isPolicyHostError(value: unknown): value is PolicyHostErrorLike {
  return isRecord(value)
    && typeof value.code === 'string'
    && typeof value.message === 'string'
    && (value.issues === undefined || Array.isArray(value.issues))
}

export interface PolicyValidationSuccess {
  readonly ok: true
  readonly policy: Policy | null
  readonly hash: string
}

export interface PolicyFailure {
  readonly ok: false
  readonly error: PolicyHostErrorLike
}

export type PolicyValidationResult = PolicyValidationSuccess | PolicyFailure

export interface PolicySuccess {
  readonly ok: true
  readonly policy: Policy | null
  readonly hash: string
  readonly text: string
}

export type PolicySaveResult = PolicySuccess | PolicyFailure
export type PolicyReloadResult = PolicySuccess | PolicyFailure

export type ActionOutcome<T = unknown> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly code: string; readonly message: string; readonly issues?: readonly unknown[] }

export interface PolicyFetchResult {
  readonly policy: PolicyView
}

export interface SessionState {
  readonly snapshot: RuntimeSnapshotView | null
  readonly loading: boolean
  readonly error: ClientRemoteError | null
}

export interface SessionSource {
  getSnapshot(): SessionState
  subscribe(listener: () => void): () => void
}

export interface SessionOption {
  readonly id: string
  readonly title: string
  readonly isMain: boolean
}

export interface SessionListSource {
  getSnapshot(): readonly SessionOption[]
  subscribe(listener: () => void): () => void
}

interface RawSessionRecord {
  readonly id?: unknown
  readonly displayTitle?: unknown
  readonly title?: unknown
  readonly retainedBy?: { readonly mainView?: unknown } | undefined
}

interface RawSessionListState {
  readonly byId?: Record<string, RawSessionRecord> | undefined
  readonly mainId?: unknown
  readonly selectedId?: unknown
}

const EMPTY_SESSIONS: readonly SessionOption[] = Object.freeze([])

/**
 * Normalize a client Session-list `byId` map into sorted options.
 * @param byId - untrusted map from the host-backed client Session service.
 * @param mainIds - optional explicit selected/main session identities.
 */
export function normalizeSessionOptions(
  byId: unknown,
  mainIds: readonly unknown[] = [],
): readonly SessionOption[] {
  if (!isRecord(byId)) return EMPTY_SESSIONS
  const explicitMain = new Set<string>()
  for (const value of mainIds) {
    if (typeof value === 'string' && value.length > 0) explicitMain.add(value)
  }
  const options: SessionOption[] = []
  for (const [key, rawRecord] of Object.entries(byId)) {
    if (!isRecord(rawRecord)) continue
    const record = rawRecord as RawSessionRecord
    const id = typeof record.id === 'string' && record.id.length > 0 ? record.id : key
    const title = typeof record.displayTitle === 'string' && record.displayTitle.length > 0
      ? record.displayTitle
      : typeof record.title === 'string' && record.title.length > 0
        ? record.title
        : id
    const retainedMain = isRecord(record.retainedBy)
      && typeof record.retainedBy.mainView === 'number'
      && record.retainedBy.mainView > 0
    options.push({ id, title, isMain: retainedMain || explicitMain.has(id) })
  }
  options.sort((left, right) => {
    if (left.isMain !== right.isMain) return left.isMain ? -1 : 1
    const titleCompare = left.title.localeCompare(right.title)
    return titleCompare !== 0 ? titleCompare : left.id.localeCompare(right.id)
  })
  return options.length === 0 ? EMPTY_SESSIONS : options
}

/**
 * Observe the host's client Session list through the optional `sessions`
 * service. Missing or malformed state yields an empty list (read-only UI).
 * The service is resolved lazily because it may mount after this plugin.
 */
export function createSessionListSource(ctx: ClientContext): SessionListSource {
  const resolveList = (): { getSnapshot?: () => unknown; subscribe?: (listener: () => void) => () => void } | undefined => {
    try {
      const service = ctx.get('sessions') as {
        readonly list?: { getSnapshot?: () => unknown; subscribe?: (listener: () => void) => () => void }
      } | undefined
      return service?.list
    } catch {
      return undefined
    }
  }
  let last: readonly SessionOption[] = EMPTY_SESSIONS
  const listeners = new Set<() => void>()
  let unsubscribe: (() => void) | null = null
  let retry: ReturnType<typeof setInterval> | null = null

  const notify = (): void => {
    for (const listener of [...listeners]) {
      try {
        listener()
      } catch {
        // One broken subscriber must not break the rest.
      }
    }
  }

  const read = (): readonly SessionOption[] => {
    const list = resolveList()
    if (list?.getSnapshot === undefined) return last
    let raw: unknown
    try {
      raw = list.getSnapshot()
    } catch {
      return last
    }
    if (!isRecord(raw)) return last
    const state = raw as RawSessionListState
    const options = normalizeSessionOptions(state.byId, [state.mainId, state.selectedId])
    const same = options.length === last.length && options.every((option, index) =>
      last[index]?.id === option.id && last[index]?.title === option.title && last[index]?.isMain === option.isMain)
    if (!same) last = options
    return last
  }

  const stopRetry = (): void => {
    if (retry !== null) {
      clearInterval(retry)
      retry = null
    }
  }

  const ensureAttached = (): void => {
    if (unsubscribe !== null) return
    const list = resolveList()
    if (list?.subscribe === undefined) return
    try {
      const dispose = list.subscribe(() => {
        read()
        notify()
      })
      unsubscribe = typeof dispose === 'function' ? dispose : () => {}
    } catch {
      unsubscribe = () => {}
    }
    stopRetry()
    if (read() !== EMPTY_SESSIONS) {
      setTimeout(() => { notify() }, 0)
    }
  }

  return {
    getSnapshot: read,
    subscribe: (listener) => {
      listeners.add(listener)
      ensureAttached()
      if (unsubscribe === null && retry === null) {
        retry = setInterval(() => { ensureAttached() }, 250)
      }
      return () => {
        listeners.delete(listener)
        if (listeners.size === 0) {
          stopRetry()
          if (unsubscribe !== null) {
            const dispose = unsubscribe
            unsubscribe = null
            try { dispose() } catch { /* ignore */ }
          }
        }
      }
    },
  }
}

interface SessionEntry {
  state: SessionState
  readonly listeners: Set<() => void>
  inflight: Promise<void> | null
  pendingRefresh: boolean
  readonly source: SessionSource
}

function validGrantView(value: unknown): boolean {
  if (!isRecord(value)) return false
  for (const field of ['id', 'tenantId', 'sessionId', 'ruleId', 'policyHash', 'scope', 'ttl', 'source', 'issuedBy', 'status']) {
    if (typeof value[field] !== 'string' || (value[field] as string).length === 0) return false
  }
  if (!isRecord(value.capability)) return false
  const capability = value.capability
  if (typeof capability.tool !== 'string' || typeof capability.effect !== 'string') return false
  if (!Array.isArray(capability.paths) || !capability.paths.every(path => typeof path === 'string')) return false
  if (typeof value.issuedAt !== 'number' || !Number.isFinite(value.issuedAt)) return false
  if (value.expiresAt !== null && (typeof value.expiresAt !== 'number' || !Number.isFinite(value.expiresAt))) return false
  if (typeof value.maxUses !== 'number' || !Number.isInteger(value.maxUses) || value.maxUses < 0) return false
  if (typeof value.usesUsed !== 'number' || !Number.isInteger(value.usesUsed) || value.usesUsed < 0) return false
  if (typeof value.revoked !== 'boolean') return false
  if (typeof value.remainingUses !== 'number' || !Number.isFinite(value.remainingUses)) return false
  return true
}

function validSettings(value: unknown): boolean {
  if (value === null) return true
  if (!isRecord(value)) return false
  if (typeof value.sessionId !== 'string' || value.sessionId.length === 0) return false
  if (value.profileId !== undefined && typeof value.profileId !== 'string') return false
  if (value.tightenings !== undefined) {
    if (!Array.isArray(value.tightenings)) return false
    for (const tightening of value.tightenings) {
      if (!isRecord(tightening) || typeof tightening.ruleId !== 'string' || !isAction(tightening.action)) return false
    }
  }
  return true
}

function validPolicyView(value: unknown): value is PolicyView {
  if (!isRecord(value) || typeof value.ok !== 'boolean') return false
  if (value.hash !== null && typeof value.hash !== 'string') return false
  if (value.loadedAt !== null && (typeof value.loadedAt !== 'number' || !Number.isFinite(value.loadedAt))) return false
  if (value.text !== null && typeof value.text !== 'string') return false
  if (value.policy !== null && !isRecord(value.policy)) return false
  if (value.error !== null && !isPolicyHostError(value.error)) return false
  if (value.errorAt !== null && (typeof value.errorAt !== 'number' || !Number.isFinite(value.errorAt))) return false
  return true
}

function validSnapshot(value: unknown): value is RuntimeSnapshotView {
  if (!isRecord(value)) return false
  if (value.plugin !== 'dsh-access-grants') return false
  if (typeof value.tenantId !== 'string') return false
  if (value.locale !== 'en' && value.locale !== 'ru') return false
  if (!validPolicyView(value.policy)) return false
  if (!Array.isArray(value.grants) || !value.grants.every(validGrantView)) return false
  if (!validSettings(value.settings)) return false
  if (!isRecord(value.errors)) return false
  const errors = value.errors
  if (errors.policy !== null && !isPolicyHostError(errors.policy)) return false
  if (errors.storage !== null && (!isRecord(errors.storage)
    || typeof errors.storage.code !== 'string'
    || typeof errors.storage.message !== 'string')) return false
  if (errors.audit !== null && typeof errors.audit !== 'string') return false
  return true
}

function invalidResponse(): ClientRemoteError {
  return new ClientRemoteError('invalid_response', 'Unexpected accessGrants response')
}

function errorFromRemoteResult<T>(result: RemoteResult<T>): T {
  if (result.ok) return result.value as T
  const code = result.error?.code ?? 'request_failed'
  const message = result.error?.message ?? 'Remote call failed'
  throw new ClientRemoteError(code, message)
}

function normalizePolicyFailure(value: Record<string, unknown>, fallbackMessage = 'Policy request failed'): PolicyFailure | null {
  if (value.ok !== false) return null
  if (isPolicyHostError(value.error)) return { ok: false, error: value.error }
  if (typeof value.code === 'string') {
    return { ok: false, error: { code: value.code, message: typeof value.message === 'string' ? value.message : value.code } }
  }
  return { ok: false, error: { code: 'request_failed', message: fallbackMessage } }
}

function normalizeActionFailure<T>(payload: Record<string, unknown>, fallbackMessage: string): ActionOutcome<T> | null {
  if (payload.ok !== false) return null
  return {
    ok: false,
    code: typeof payload.code === 'string' ? payload.code : 'request_failed',
    message: typeof payload.message === 'string' ? payload.message : fallbackMessage,
    ...(Array.isArray(payload.issues) ? { issues: payload.issues } : {}),
  }
}

/** Client-side Remote facade and session snapshot cache. */
export class AccessGrantsClient {
  private readonly ctx: ClientContext
  private readonly sessions = new Map<string, SessionEntry>()
  private readonly policyListeners = new Set<() => void>()

  constructor(ctx: ClientContext) {
    this.ctx = ctx
  }

  private remote(): AccessGrantsRemote {
    try {
      return resolveRemote(this.ctx)
    } catch (error) {
      throw remoteError(error)
    }
  }

  private async call<T>(
    invoke: (remote: AccessGrantsRemote) => Promise<RemoteResult<unknown>>,
  ): Promise<T> {
    let result: RemoteResult<unknown>
    try {
      result = await invoke(this.remote())
    } catch (error) {
      throw remoteError(error)
    }
    return errorFromRemoteResult(result) as T
  }

  async ping(): Promise<void> {
    const payload = await this.call<unknown>(remote => remote.ping())
    if (!isRecord(payload) || payload.ok !== true) throw invalidResponse()
  }

  async fetchSnapshot(sessionId?: string): Promise<RuntimeSnapshotView> {
    const request = sessionId === undefined ? {} : { sessionId }
    const payload = await this.call<unknown>(remote => remote.snapshot(request))
    if (isRecord(payload) && payload.ok === false) {
      throw new ClientRemoteError(
        typeof payload.code === 'string' ? payload.code : 'invalid_arguments',
        typeof payload.message === 'string' ? payload.message : 'Invalid snapshot request',
      )
    }
    if (!validSnapshot(payload)) throw invalidResponse()
    return payload
  }

  async fetchPolicy(): Promise<PolicyView> {
    const payload = await this.call<unknown>(remote => remote.getPolicy())
    if (!validPolicyView(payload)) throw invalidResponse()
    return payload
  }

  async validatePolicy(text: string): Promise<PolicyValidationResult> {
    const payload = await this.call<unknown>(remote => remote.validatePolicy({ text }))
    if (!isRecord(payload)) throw invalidResponse()
    if (payload.ok === true) {
      if (typeof payload.hash !== 'string') throw invalidResponse()
      return { ok: true, policy: (payload.policy ?? null) as Policy | null, hash: payload.hash }
    }
    const failure = normalizePolicyFailure(payload)
    if (failure !== null) return failure
    throw invalidResponse()
  }

  async savePolicy(text: string): Promise<PolicySaveResult> {
    const payload = await this.call<unknown>(remote => remote.savePolicy({ text }))
    if (!isRecord(payload)) throw invalidResponse()
    if (payload.ok === true) {
      if (typeof payload.hash !== 'string' || typeof payload.text !== 'string') throw invalidResponse()
      return { ok: true, policy: (payload.policy ?? null) as Policy | null, hash: payload.hash, text: payload.text }
    }
    return this.normalizePolicySaveFailure(payload)
  }

  async reloadPolicy(): Promise<PolicyReloadResult> {
    const payload = await this.call<unknown>(remote => remote.reloadPolicy())
    if (!isRecord(payload)) throw invalidResponse()
    if (payload.ok === true) {
      if (typeof payload.hash !== 'string' || typeof payload.text !== 'string') throw invalidResponse()
      return { ok: true, policy: (payload.policy ?? null) as Policy | null, hash: payload.hash, text: payload.text }
    }
    return this.normalizePolicySaveFailure(payload)
  }

  private normalizePolicySaveFailure(payload: Record<string, unknown>): PolicyFailure {
    const failure = normalizePolicyFailure(payload)
    if (failure !== null) return failure
    throw invalidResponse()
  }

  async revokeGrant(sessionId: string, grantId: string, reason?: string): Promise<ActionOutcome> {
    const request: Record<string, unknown> = { sessionId, grantId }
    if (reason !== undefined && reason.length > 0) request.reason = reason
    return await this.actionCall(remote => remote.revokeGrant(request), sessionId)
  }

  async revokeAll(sessionId: string, reason?: string): Promise<ActionOutcome> {
    const request: Record<string, unknown> = { sessionId }
    if (reason !== undefined && reason.length > 0) request.reason = reason
    return await this.actionCall(remote => remote.revokeAll(request), sessionId)
  }

  async setSessionSettings(
    sessionId: string,
    settings: Omit<SessionSettings, 'sessionId'> | null,
  ): Promise<ActionOutcome> {
    return await this.actionCall(remote => remote.setSessionSettings({ sessionId, settings }), sessionId)
  }

  async issueGrant(request: Record<string, unknown>): Promise<ActionOutcome<unknown>> {
    return await this.actionCall(remote => remote.issueGrant(request), typeof request.sessionId === 'string' ? request.sessionId : undefined)
  }

  private async actionCall(
    invoke: (remote: AccessGrantsRemote) => Promise<RemoteResult<unknown>>,
    sessionId?: string,
  ): Promise<ActionOutcome> {
    try {
      const payload = await this.call<unknown>(invoke)
      if (isRecord(payload) && payload.ok === true) {
        if (sessionId !== undefined) void this.refreshSession(sessionId)
        return { ok: true, value: payload.grant ?? payload.grants ?? payload.settings }
      }
      if (isRecord(payload)) {
        const failure = normalizeActionFailure(payload, 'Request failed')
        if (failure !== null) return failure
      }
      return { ok: false, code: 'invalid_response', message: 'Unexpected accessGrants response' }
    } catch (error) {
      const failure = remoteError(error)
      return { ok: false, code: failure.code, message: failure.message }
    }
  }

  async loadAudit(limit = 200): Promise<ActionOutcome<readonly unknown[]>> {
    try {
      const payload = await this.call<unknown>(remote => remote.audit({ limit }))
      if (isRecord(payload) && payload.ok === true && Array.isArray(payload.entries)) {
        return { ok: true, value: payload.entries }
      }
      if (isRecord(payload)) {
        const failure = normalizeActionFailure<readonly unknown[]>(payload, 'Audit read failed')
        if (failure !== null) return failure
      }
      return { ok: false, code: 'invalid_response', message: 'Unexpected audit response' }
    } catch (error) {
      const failure = remoteError(error)
      return { ok: false, code: failure.code, message: failure.message }
    }
  }

  /** Stable source for one session's snapshot; components read it via useSyncExternalStore. */
  sessionSource(sessionId: string): SessionSource {
    return this.entry(sessionId).source
  }

  /**
   * Refresh a session after an approval answer, allowing the Host waterfall to
   * finish persisting a new grant before the snapshot read.
   */
  refreshSessionSoon(sessionId: string): void {
    if (sessionId.length === 0) return
    setTimeout(() => { void this.refreshSession(sessionId) }, 150)
    setTimeout(() => { void this.refreshSession(sessionId) }, 700)
  }

  /** Fetch a fresh session snapshot, keeping the last successful snapshot on errors. */
  async refreshSession(sessionId: string): Promise<void> {
    const entry = this.entry(sessionId)
    if (entry.inflight !== null) {
      entry.pendingRefresh = true
      return entry.inflight
    }
    entry.state = { ...entry.state, loading: true }
    this.notify(entry)
    const task = (async () => {
      try {
        const snapshot = await this.fetchSnapshot(sessionId)
        entry.state = { snapshot, loading: false, error: null }
      } catch (error) {
        entry.state = {
          ...entry.state,
          loading: false,
          error: remoteError(error),
        }
      } finally {
        entry.inflight = null
        this.notify(entry)
        if (entry.pendingRefresh) {
          entry.pendingRefresh = false
          void this.refreshSession(sessionId)
        }
      }
    })()
    entry.inflight = task
    return task
  }

  /** Subscribe to policy-file changes made in Settings so open session views can refresh. */
  subscribePolicy(listener: () => void): () => void {
    this.policyListeners.add(listener)
    return () => { this.policyListeners.delete(listener) }
  }

  notifyPolicyChanged(): void {
    for (const listener of [...this.policyListeners]) listener()
  }

  private entry(sessionId: string): SessionEntry {
    let entry = this.sessions.get(sessionId)
    if (entry !== undefined) return entry
    const listeners = new Set<() => void>()
    const source: SessionSource = {
      getSnapshot: () => this.sessions.get(sessionId)?.state ?? { snapshot: null, loading: false, error: null },
      subscribe: (listener) => {
        listeners.add(listener)
        return () => { listeners.delete(listener) }
      },
    }
    entry = {
      state: { snapshot: null, loading: false, error: null },
      listeners,
      inflight: null,
      pendingRefresh: false,
      source,
    }
    this.sessions.set(sessionId, entry)
    return entry
  }

  private notify(entry: SessionEntry): void {
    for (const listener of [...entry.listeners]) {
      try {
        listener()
      } catch {
        // One broken UI subscriber must not break the cache.
      }
    }
  }
}
