/**
 * Per-tenant durable state: session grants, session settings and metadata.
 *
 * The store loads one strict JSON file, keeps it in memory and commits every
 * mutation with an atomic temp-file + rename write (0600 file, 0700 directory)
 * under a synchronous in-process transaction guard. Any corruption or write
 * failure puts the store into a fail-closed state: all reads throw and all
 * decisions must deny.
 */

import {
  chmodSync,
  closeSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs'
import path from 'node:path'
import {
  consumeGrantUse as consumeCoreGrantUse,
  grantStatus,
  isAction,
  isValidRuleId,
  revokeGrant as revokeCoreGrant,
  validateGrantShape,
  type Grant,
  type GrantStatus,
  type RuleTightening,
  type SessionSettings,
} from '../core/index.ts'
import { isControlFree } from '../core/guards.ts'
import { MAX_GRANT_ID_LENGTH, MAX_SESSION_ID_LENGTH, MAX_SESSION_TIGHTENINGS } from '../core/limits.ts'

const STATE_VERSION = 1
const STATE_FILE = 'state.json'
const MAX_STATE_BYTES = 8 * 1024 * 1024
const MAX_SESSIONS = 10_000
const MAX_GRANTS_PER_SESSION = 256
const MAX_PROFILE_ID_LENGTH = 64

export interface StoreError {
  readonly code: string
  readonly message: string
}

export interface StoreInitSuccess { readonly ok: true }
export interface StoreInitFailure { readonly ok: false; readonly code: string; readonly message: string }
export type StoreInitResult = StoreInitSuccess | StoreInitFailure

export type StoreResult<T> =
  | ({ readonly ok: true } & T)
  | { readonly ok: false; readonly code: string; readonly message?: string }

export interface StoreOptions {
  readonly dataDir: string
  readonly tenantId: string
  readonly now?: () => number
}

export interface StoredMetadata {
  readonly createdAt: number
  readonly updatedAt: number
  readonly policyHash?: string
}

interface SessionRecord {
  readonly sessionId: string
  readonly grants: readonly Grant[]
  readonly settings?: SessionSettings
}

interface StoreState {
  readonly version: typeof STATE_VERSION
  readonly tenantId: string
  readonly metadata: StoredMetadata
  readonly sessions: readonly SessionRecord[]
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function hasExactKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  return Object.keys(obj).every(key => allowed.has(key))
}

function validTimestamp(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
}

function validSessionId(value: unknown): value is string {
  return typeof value === 'string'
    && value.length > 0
    && value.length <= MAX_SESSION_ID_LENGTH
    && isControlFree(value)
}

function validateTightening(raw: unknown): RuleTightening | null {
  if (!isPlainObject(raw)) return null
  if (!hasExactKeys(raw, new Set(['ruleId', 'action']))) return null
  if (typeof raw.ruleId !== 'string' || !isValidRuleId(raw.ruleId) || !isAction(raw.action)) return null
  return { ruleId: raw.ruleId, action: raw.action }
}

function validateStoredSettings(raw: unknown, sessionId: string): SessionSettings | null {
  if (!isPlainObject(raw)) return null
  if (!hasExactKeys(raw, new Set(['sessionId', 'profileId', 'tightenings']))) return null
  if (raw.sessionId !== sessionId) return null
  let profileId: string | undefined
  if (Object.hasOwn(raw, 'profileId')) {
    if (
      typeof raw.profileId !== 'string'
      || raw.profileId.length === 0
      || raw.profileId.length > MAX_PROFILE_ID_LENGTH
      || !isControlFree(raw.profileId)
    ) return null
    profileId = raw.profileId
  }
  let tightenings: RuleTightening[] | undefined
  if (Object.hasOwn(raw, 'tightenings')) {
    if (!Array.isArray(raw.tightenings) || raw.tightenings.length > MAX_SESSION_TIGHTENINGS) return null
    const seen = new Set<string>()
    const list: RuleTightening[] = []
    for (const item of raw.tightenings) {
      const tightening = validateTightening(item)
      if (tightening === null || seen.has(tightening.ruleId)) return null
      seen.add(tightening.ruleId)
      list.push(tightening)
    }
    tightenings = list
  }
  return {
    sessionId,
    ...(profileId === undefined ? {} : { profileId }),
    ...(tightenings === undefined ? {} : { tightenings }),
  }
}

function parseState(text: string, tenantId: string): StoreState | { readonly error: string } {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return { error: 'state file is not valid JSON' }
  }
  if (!isPlainObject(parsed)) return { error: 'state root must be an object' }
  if (!hasExactKeys(parsed, new Set(['version', 'tenantId', 'metadata', 'sessions']))) {
    return { error: 'state root has unknown or missing fields' }
  }
  if (parsed.version !== STATE_VERSION) return { error: 'state version is unsupported' }
  if (parsed.tenantId !== tenantId) return { error: 'state tenantId does not match configured tenant' }
  if (!isPlainObject(parsed.metadata)) return { error: 'state metadata must be an object' }
  const meta = parsed.metadata
  if (!hasExactKeys(meta, new Set(['createdAt', 'updatedAt', 'policyHash']))) {
    return { error: 'state metadata has unknown fields' }
  }
  if (!validTimestamp(meta.createdAt) || !validTimestamp(meta.updatedAt)) {
    return { error: 'state metadata timestamps are invalid' }
  }
  if (Object.hasOwn(meta, 'policyHash')) {
    if (typeof meta.policyHash !== 'string' || meta.policyHash.length === 0 || meta.policyHash.length > 256) {
      return { error: 'state metadata policyHash is invalid' }
    }
  }
  if (!Array.isArray(parsed.sessions) || parsed.sessions.length > MAX_SESSIONS) {
    return { error: 'state sessions are invalid or too many' }
  }
  const sessions: SessionRecord[] = []
  const sessionIds = new Set<string>()
  const grantIds = new Set<string>()
  for (const rawSession of parsed.sessions) {
    if (!isPlainObject(rawSession)) return { error: 'state session record must be an object' }
    if (!hasExactKeys(rawSession, new Set(['sessionId', 'grants', 'settings']))) {
      return { error: 'state session record has unknown fields' }
    }
    if (!validSessionId(rawSession.sessionId)) return { error: 'state sessionId is invalid' }
    const sessionId = rawSession.sessionId
    if (sessionIds.has(sessionId)) return { error: 'state sessionId is duplicated' }
    sessionIds.add(sessionId)
    if (!Array.isArray(rawSession.grants) || rawSession.grants.length > MAX_GRANTS_PER_SESSION) {
      return { error: 'state session grants are invalid' }
    }
    const grants: Grant[] = []
    for (const rawGrant of rawSession.grants) {
      const shape = validateGrantShape(rawGrant)
      if (!shape.ok) return { error: `state grant is malformed: ${shape.path} ${shape.code}` }
      const grant = shape.grant
      if (grant.tenantId !== tenantId) return { error: 'state grant tenantId does not match' }
      if (grant.sessionId !== sessionId) return { error: 'state grant sessionId does not match its session' }
      if (grantIds.has(grant.id)) return { error: 'state grant id is duplicated' }
      grantIds.add(grant.id)
      grants.push(grant)
    }
    let settings: SessionSettings | undefined
    if (Object.hasOwn(rawSession, 'settings')) {
      const checked = validateStoredSettings(rawSession.settings, sessionId)
      if (checked === null) return { error: 'state session settings are malformed' }
      settings = checked
    }
    sessions.push({
      sessionId,
      grants,
      ...(settings === undefined ? {} : { settings }),
    })
  }
  return {
    version: STATE_VERSION,
    tenantId,
    metadata: {
      createdAt: meta.createdAt,
      updatedAt: meta.updatedAt,
      ...(typeof meta.policyHash === 'string' ? { policyHash: meta.policyHash } : {}),
    },
    sessions,
  }
}

function writeAtomic(target: string, content: string): void {
  const directory = path.dirname(target)
  const temp = path.join(directory, `.${path.basename(target)}.${String(process.pid)}.${Date.now()}.tmp`)
  let fd: number | undefined
  try {
    fd = openSync(temp, 'wx', 0o600)
    writeSync(fd, content, undefined, 'utf8')
    try {
      fsyncSync(fd)
    } catch {
      // Best effort durability; rename remains atomic.
    }
    closeSync(fd)
    fd = undefined
    renameSync(temp, target)
    try {
      chmodSync(target, 0o600)
    } catch {
      // Windows has no POSIX mode bits.
    }
  } catch (error: unknown) {
    if (fd !== undefined) {
      try { closeSync(fd) } catch { /* ignore */ }
    }
    try { unlinkSync(temp) } catch { /* ignore */ }
    throw error
  }
}

export class TenantStore {
  private readonly dataDir: string
  private readonly stateFile: string
  private readonly tenantId: string
  private readonly now: () => number
  private state: StoreState | null = null
  private error: StoreError | null = null
  private inTransaction = false

  constructor(options: StoreOptions) {
    this.dataDir = path.resolve(options.dataDir)
    this.stateFile = path.join(this.dataDir, STATE_FILE)
    this.tenantId = options.tenantId
    this.now = options.now ?? (() => Date.now())
  }

  getDataDir(): string {
    return this.dataDir
  }

  getError(): StoreError | null {
    return this.error
  }

  init(): StoreInitResult {
    if (this.state !== null && this.error === null) return { ok: true }
    try {
      mkdirSync(this.dataDir, { recursive: true, mode: 0o700 })
      try { chmodSync(this.dataDir, 0o700) } catch { /* Windows */ }
    } catch (error: unknown) {
      return this.fail('storage_unavailable', `Unable to create data directory: ${messageOf(error)}`)
    }
    try {
      const info = lstatSync(this.stateFile)
      if (info.isSymbolicLink() || !info.isFile()) {
        return this.fail('storage_corrupt', 'state file must be a regular file, not a symlink or directory')
      }
      if (info.size > MAX_STATE_BYTES) {
        return this.fail('storage_corrupt', 'state file exceeds the maximum allowed size')
      }
      const text = readFileSync(this.stateFile, 'utf8')
      const parsed = parseState(text, this.tenantId)
      if ('error' in parsed) return this.fail('storage_corrupt', `state file is corrupt: ${parsed.error}`)
      this.state = parsed
      this.error = null
      return { ok: true }
    } catch (error: unknown) {
      const code = typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code: unknown }).code)
        : ''
      if (code === 'ENOENT') {
        const at = this.now()
        this.state = {
          version: STATE_VERSION,
          tenantId: this.tenantId,
          metadata: { createdAt: at, updatedAt: at },
          sessions: [],
        }
        this.error = null
        return { ok: true }
      }
      return this.fail('storage_unavailable', `Unable to read state file: ${messageOf(error)}`)
    }
  }

  /** Return grants for one session (including revoked/expired; callers filter). */
  getGrants(sessionId: string): readonly Grant[] {
    const state = this.healthyState()
    const record = state.sessions.find(entry => entry.sessionId === sessionId)
    return record === undefined ? [] : [...record.grants]
  }

  getSettings(sessionId: string): SessionSettings | undefined {
    const state = this.healthyState()
    return state.sessions.find(entry => entry.sessionId === sessionId)?.settings
  }

  getMetadata(): StoredMetadata {
    const state = this.healthyState()
    return { ...state.metadata }
  }

  addGrant(sessionId: string, rawGrant: Grant): StoreResult<{ readonly grant: Grant }> {
    if (!validSessionId(sessionId)) return failure('session_invalid', 'Invalid sessionId')
    const shape = validateGrantShape(rawGrant)
    if (!shape.ok) return failure('grant_invalid', `Invalid grant: ${shape.code} at ${shape.path}`)
    const grant = shape.grant
    if (grant.tenantId !== this.tenantId) return failure('grant_invalid', 'Grant tenantId does not match')
    if (grant.sessionId !== sessionId) return failure('grant_invalid', 'Grant sessionId does not match')
    return this.mutate((state) => {
      if (state.sessions.some(entry => entry.grants.some(item => item.id === grant.id))) {
        return { failure: failure('grant_duplicate', `Grant id "${grant.id}" already exists`) }
      }
      const existing = state.sessions.find(entry => entry.sessionId === sessionId)
      const currentGrants = existing?.grants ?? []
      if (currentGrants.length >= MAX_GRANTS_PER_SESSION) {
        return { failure: failure('grant_limit', 'Session grant limit reached') }
      }
      const updatedRecord: SessionRecord = {
        sessionId,
        grants: [...currentGrants, grant],
        ...(existing?.settings === undefined ? {} : { settings: existing.settings }),
      }
      const nextSessions = existing === undefined
        ? [...state.sessions, updatedRecord].sort((a, b) => a.sessionId.localeCompare(b.sessionId))
        : state.sessions.map(entry => entry.sessionId === sessionId ? updatedRecord : entry)
      return {
        next: { ...state, sessions: nextSessions },
        result: { ok: true, grant },
      }
    })
  }

  removeGrant(grantId: string): StoreResult<{ readonly removed: Grant }> {
    return this.mutate((state) => {
      for (const record of state.sessions) {
        const index = record.grants.findIndex(grant => grant.id === grantId)
        if (index < 0) continue
        const removed = record.grants[index]
        if (removed === undefined) return { failure: failure('grant_not_found', 'Grant not found') }
        const grants = record.grants.filter(grant => grant.id !== grantId)
        const nextSessions: SessionRecord[] = []
        for (const entry of state.sessions) {
          if (entry.sessionId !== record.sessionId) {
            nextSessions.push(entry)
          } else if (grants.length > 0 || entry.settings !== undefined) {
            nextSessions.push({
              sessionId: entry.sessionId,
              grants,
              ...(entry.settings === undefined ? {} : { settings: entry.settings }),
            })
          }
        }
        return { next: { ...state, sessions: nextSessions }, result: { ok: true, removed } }
      }
      return { failure: failure('grant_not_found', 'Grant not found') }
    })
  }

  consumeGrantUse(grantId: string, now: number): StoreResult<{ readonly grant: Grant }> {
    const health = this.healthFailure()
    if (health !== null) return health
    const state = this.state
    if (state === null) return failure('storage_unavailable', 'Store is not initialized')
    const located = findGrant(state, grantId)
    if (located === undefined) return failure('grant_not_found', `Grant "${grantId}" was not found`)
    const consumed = consumeCoreGrantUse(located.grant, now)
    if (!consumed.ok) return failure(consumed.status, `Grant is not active (${consumed.status})`)
    return this.mutate((current) => {
      const currentLocated = findGrant(current, grantId)
      if (currentLocated === undefined) return { failure: failure('grant_not_found', `Grant "${grantId}" was not found`) }
      const recheck = consumeCoreGrantUse(currentLocated.grant, now)
      if (!recheck.ok) return { failure: failure(recheck.status, `Grant is not active (${recheck.status})`) }
      const next = replaceGrant(current, currentLocated.sessionIndex, currentLocated.grantIndex, recheck.grant)
      return { next, result: { ok: true, grant: recheck.grant } }
    })
  }

  revokeGrant(sessionId: string, grantId: string, at: number, reason?: string): StoreResult<{ readonly grant: Grant }> {
    if (!validSessionId(sessionId)) return failure('session_invalid', 'Invalid sessionId')
    return this.mutate((state) => {
      const record = state.sessions.find(entry => entry.sessionId === sessionId)
      if (record === undefined) return { failure: failure('grant_not_found', 'Grant not found') }
      const index = record.grants.findIndex(grant => grant.id === grantId)
      if (index < 0) return { failure: failure('grant_not_found', 'Grant not found') }
      const grant = record.grants[index]
      if (grant === undefined) return { failure: failure('grant_not_found', 'Grant not found') }
      const revoked = revokeCoreGrant(grant, at, reason)
      if (!revoked.ok) return { failure: failure(revoked.code, `Unable to revoke grant: ${revoked.code}`) }
      if (revoked.grant === grant) return { unchanged: true, result: { ok: true, grant } }
      const next = replaceGrant(state, state.sessions.indexOf(record), index, revoked.grant)
      return { next, result: { ok: true, grant: revoked.grant } }
    })
  }

  revokeAll(sessionId: string, at: number, reason?: string): StoreResult<{ readonly grants: readonly Grant[] }> {
    if (!validSessionId(sessionId)) return failure('session_invalid', 'Invalid sessionId')
    const health = this.healthFailure()
    if (health !== null) return health
    const state = this.state
    if (state === null) return failure('storage_unavailable', 'Store is not initialized')
    const record = state.sessions.find(entry => entry.sessionId === sessionId)
    if (record === undefined || record.grants.length === 0) return { ok: true, grants: [] }
    const changed: Grant[] = []
    const nextGrants: Grant[] = []
    for (const grant of record.grants) {
      if (grant.revoked) {
        nextGrants.push(grant)
        continue
      }
      const revoked = revokeCoreGrant(grant, at, reason)
      if (!revoked.ok) return failure(revoked.code, `Unable to revoke grant: ${revoked.code}`)
      nextGrants.push(revoked.grant)
      changed.push(revoked.grant)
    }
    if (changed.length === 0) return { ok: true, grants: [] }
    const nextRecord: SessionRecord = {
      sessionId: record.sessionId,
      grants: nextGrants,
      ...(record.settings === undefined ? {} : { settings: record.settings }),
    }
    const next: StoreState = {
      ...state,
      sessions: state.sessions.map(entry => entry.sessionId === sessionId ? nextRecord : entry),
    }
    const written = this.commit(next)
    if (written !== null) return written
    return { ok: true, grants: changed }
  }

  setSettings(sessionId: string, settings: SessionSettings | null): StoreResult<{ readonly settings: SessionSettings | null }> {
    if (!validSessionId(sessionId)) return failure('session_invalid', 'Invalid sessionId')
    let normalized: SessionSettings | null = null
    if (settings !== null) {
      normalized = validateStoredSettings(settings, sessionId)
      if (normalized === null) return failure('settings_invalid', 'Invalid session settings shape')
    }
    return this.mutate((state) => {
      const existing = state.sessions.find(entry => entry.sessionId === sessionId)
      const grants = existing?.grants ?? []
      const nextSessions: SessionRecord[] = []
      for (const entry of state.sessions) {
        if (entry.sessionId !== sessionId) {
          nextSessions.push(entry)
          continue
        }
        if (normalized !== null) {
          nextSessions.push({ sessionId, grants: entry.grants, settings: normalized })
        } else if (entry.grants.length > 0) {
          nextSessions.push({ sessionId, grants: entry.grants })
        }
      }
      if (existing === undefined && normalized !== null) {
        nextSessions.push({ sessionId, grants, settings: normalized })
        nextSessions.sort((a, b) => a.sessionId.localeCompare(b.sessionId))
      }
      const next: StoreState = { ...state, sessions: nextSessions }
      const changed = JSON.stringify(next.sessions) !== JSON.stringify(state.sessions)
      if (!changed) return { result: { ok: true, settings: normalized } }
      return { next, result: { ok: true, settings: normalized } }
    })
  }

  cleanupExpired(now: number): StoreResult<{ readonly removed: readonly Grant[] }> {
    return this.mutate((state) => {
      const removed: Grant[] = []
      const nextSessions: SessionRecord[] = []
      for (const record of state.sessions) {
        const kept: Grant[] = []
        for (const grant of record.grants) {
          const status: GrantStatus = grantStatus(grant, now)
          if (status === 'expired' || status === 'exhausted') {
            removed.push(grant)
          } else {
            kept.push(grant)
          }
        }
        if (kept.length === 0 && record.settings === undefined) continue
        nextSessions.push({
          sessionId: record.sessionId,
          grants: kept,
          ...(record.settings === undefined ? {} : { settings: record.settings }),
        })
      }
      if (removed.length === 0) return { result: { ok: true, removed: [] } }
      return { next: { ...state, sessions: nextSessions }, result: { ok: true, removed } }
    })
  }

  private healthyState(): StoreState {
    if (this.error !== null) {
      throw new Error(`storage unavailable (${this.error.code}): ${this.error.message}`)
    }
    if (this.state === null) {
      throw new Error('storage unavailable: store is not initialized')
    }
    return this.state
  }

  private healthFailure(): { readonly ok: false; readonly code: string; readonly message: string } | null {
    if (this.error !== null) return { ok: false, code: this.error.code, message: this.error.message }
    if (this.state === null) return { ok: false, code: 'storage_unavailable', message: 'Store is not initialized' }
    return null
  }

  private mutate<T>(
    apply: (state: StoreState) => MutateOutcome<T>,
  ): StoreResult<T> {
    const health = this.healthFailure()
    if (health !== null) return health
    if (this.inTransaction) return failure('storage_reentrant', 'Reentrant storage transaction is forbidden')
    const state = this.state
    if (state === null) return failure('storage_unavailable', 'Store is not initialized')
    this.inTransaction = true
    try {
      const outcome = apply(state)
      if ('failure' in outcome) return outcome.failure
      if ('unchanged' in outcome && outcome.unchanged) return outcome.result
      if (!('next' in outcome)) return outcome.result
      const written = this.commit(outcome.next)
      if (written !== null) return written
      return outcome.result
    } catch (error: unknown) {
      return this.failMutation('storage_unavailable', `Storage mutation failed: ${messageOf(error)}`)
    } finally {
      this.inTransaction = false
    }
  }

  private commit(next: StoreState): { readonly ok: false; readonly code: string; readonly message: string } | null {
    const at = this.now()
    const updated: StoreState = {
      ...next,
      metadata: {
        ...next.metadata,
        updatedAt: Math.max(next.metadata.updatedAt, at),
      },
    }
    try {
      mkdirSync(this.dataDir, { recursive: true, mode: 0o700 })
      writeAtomic(this.stateFile, `${JSON.stringify(updated, null, 2)}\n`)
      this.state = updated
      return null
    } catch (error: unknown) {
      const failure = this.failMutation('storage_unavailable', `Unable to write state: ${messageOf(error)}`)
      return failure
    }
  }

  private fail(code: string, message: string): StoreInitFailure {
    this.error = { code, message }
    return { ok: false, code, message }
  }

  private failMutation(code: string, message: string): { readonly ok: false; readonly code: string; readonly message: string } {
    this.error = { code, message }
    return { ok: false, code, message }
  }
}

function failure(code: string, message: string): { readonly ok: false; readonly code: string; readonly message: string } {
  return { ok: false, code, message }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

type MutateOutcome<T> =
  | { readonly next: StoreState; readonly result: StoreResult<T> }
  | { readonly unchanged: true; readonly result: StoreResult<T> }
  | { readonly result: StoreResult<T> }
  | { readonly failure: { readonly ok: false; readonly code: string; readonly message: string } }

function replaceGrant(state: StoreState, sessionIndex: number, grantIndex: number, grant: Grant): StoreState {
  const sessions = state.sessions.map((record, index) => {
    if (index !== sessionIndex) return record
    return {
      ...record,
      grants: record.grants.map((item, itemIndex) => itemIndex === grantIndex ? grant : item),
    }
  })
  return { ...state, sessions }
}

function findGrant(state: StoreState, grantId: string): { readonly sessionIndex: number; readonly grantIndex: number; readonly grant: Grant } | undefined {
  if (typeof grantId !== 'string' || grantId.length === 0 || grantId.length > MAX_GRANT_ID_LENGTH) return undefined
  for (let sessionIndex = 0; sessionIndex < state.sessions.length; sessionIndex += 1) {
    const record = state.sessions[sessionIndex]
    if (record === undefined) continue
    for (let grantIndex = 0; grantIndex < record.grants.length; grantIndex += 1) {
      const grant = record.grants[grantIndex]
      if (grant !== undefined && grant.id === grantId) return { sessionIndex, grantIndex, grant }
    }
  }
  return undefined
}
