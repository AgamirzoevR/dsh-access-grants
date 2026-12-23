/**
 * Owner-only Remote service for the Web UI and tests.
 *
 * The Gateway refuses non-owner principals because no `remoteAccess` policy is
 * registered for this namespace; every method also checks `principalOf` as
 * defense in depth. Wire arguments are validated strictly here and never name
 * filesystem paths (policy saving uses only the configured policy path).
 */

import { principalOf, Remote, TypertRemoteService } from '@deepseek-ai/dsh-typert-protocol'
import type { HostContext } from '../dsh-types.ts'
import type { PolicyHostError, PolicyLoadResult, PolicySaveResult } from './policy-manager.ts'
import type { Grant } from '../core/index.ts'
import type { Runtime, RuntimeResult, RuntimeSnapshot } from './runtime.ts'

const PLUGIN_ID = 'dsh-access-grants' as const

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value) as unknown
  return proto === Object.prototype || proto === null
}

function invalidArguments(message: string): { readonly ok: false; readonly code: 'invalid_arguments'; readonly message: string } {
  return { ok: false, code: 'invalid_arguments', message }
}

function parseRequest(raw: unknown, allowed: readonly string[]): { readonly ok: true; readonly request: Record<string, unknown> } | { readonly ok: false; readonly code: 'invalid_arguments'; readonly message: string } {
  if (!isPlainRecord(raw)) return invalidArguments('Request must be a plain JSON object')
  const allowedSet = new Set(allowed)
  for (const key of Object.keys(raw)) {
    if (!allowedSet.has(key)) return invalidArguments(`Unknown request field "${key}"`)
  }
  return { ok: true, request: raw }
}

function parseTextRequest(raw: unknown): { readonly ok: true; readonly text: string } | { readonly ok: false; readonly code: 'invalid_arguments'; readonly message: string } {
  const parsed = parseRequest(raw, ['text'])
  if (!parsed.ok) return parsed
  if (typeof parsed.request.text !== 'string') return invalidArguments('text must be a string')
  return { ok: true, text: parsed.request.text }
}

/** Owner-only Host Remote service exposed as the `accessGrants` namespace. */
export class AccessGrantsService extends TypertRemoteService {
  private readonly runtime: Runtime

  constructor(ctx: HostContext, runtime: Runtime) {
    super(ctx, 'accessGrants')
    this.runtime = runtime
  }

  /** Confirm the owner-only Remote path and return plugin identity. */
  @Remote
  ping(): { readonly ok: true; readonly plugin: typeof PLUGIN_ID } {
    this.assertOwner()
    return { ok: true, plugin: PLUGIN_ID }
  }

  /** Return policy, session grants, settings and plugin errors for the UI. */
  @Remote
  snapshot(request: unknown): RuntimeSnapshot | { readonly ok: false; readonly code: 'invalid_arguments'; readonly message: string } {
    this.assertOwner()
    const parsed = parseRequest(request, ['sessionId'])
    if (!parsed.ok) return parsed
    const sessionId = parsed.request.sessionId
    if (sessionId !== undefined && (typeof sessionId !== 'string' || sessionId.length === 0)) {
      return invalidArguments('sessionId must be a non-empty string')
    }
    return this.runtime.snapshot(sessionId)
  }

  /** Return the current policy snapshot and text for the editor. */
  @Remote
  getPolicy(): RuntimeSnapshot['policy'] {
    this.assertOwner()
    return this.runtime.snapshot().policy
  }

  /** Validate policy text without writing it. */
  @Remote
  validatePolicy(request: unknown): { readonly ok: true; readonly policy: unknown; readonly hash: string } | { readonly ok: false; readonly error: PolicyHostError } | { readonly ok: false; readonly code: 'invalid_arguments'; readonly message: string } {
    this.assertOwner()
    const parsed = parseTextRequest(request)
    if (!parsed.ok) return parsed
    return this.runtime.validatePolicy(parsed.text)
  }

  /** Save strictly validated policy text to the configured policy file only. */
  @Remote
  savePolicy(request: unknown): PolicySaveResult | { readonly ok: false; readonly code: 'invalid_arguments'; readonly message: string } {
    this.assertOwner()
    const parsed = parseTextRequest(request)
    if (!parsed.ok) return parsed
    return this.runtime.savePolicy(parsed.text)
  }

  /** Reload the policy file manually; failures keep the last valid policy. */
  @Remote
  reloadPolicy(): PolicyLoadResult {
    this.assertOwner()
    return this.runtime.reloadPolicy()
  }

  /** Issue a pre-approved admin grant within a rule's grant bounds. */
  @Remote
  issueGrant(request: unknown): RuntimeResult<{ readonly grant: Grant }> {
    this.assertOwner()
    return this.runtime.issueGrant(request)
  }

  /** Revoke one session grant. */
  @Remote
  revokeGrant(request: unknown): RuntimeResult<{ readonly grant: Grant }> {
    this.assertOwner()
    return this.runtime.revokeGrant(request)
  }

  /** Revoke all grants of one session. */
  @Remote
  revokeAll(request: unknown): RuntimeResult<{ readonly grants: readonly Grant[] }> {
    this.assertOwner()
    return this.runtime.revokeAll(request)
  }

  /** Set or clear session settings within policy bounds. */
  @Remote
  setSessionSettings(request: unknown): RuntimeResult<{ readonly settings: unknown }> {
    this.assertOwner()
    return this.runtime.setSessionSettings(request)
  }

  /** Read recent redacted audit entries. */
  @Remote
  audit(request: unknown): RuntimeResult<{ readonly entries: readonly unknown[] }> {
    this.assertOwner()
    const parsed = parseRequest(request, ['limit'])
    if (!parsed.ok) return parsed
    const limit = parsed.request.limit === undefined ? 100 : parsed.request.limit
    if (typeof limit !== 'number') return invalidArguments('limit must be a number')
    return this.runtime.listAudit(limit)
  }

  private assertOwner(): void {
    const principal = principalOf((this.ctx as HostContext & { invocation?: unknown }).invocation)
    if (principal !== undefined) {
      throw new Error('access-grants: Remote methods are owner-only')
    }
  }
}
