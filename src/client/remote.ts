/**
 * Hand-written strict Typert Remote contribution for the `accessGrants`
 * namespace.
 *
 * The Host does not publish `./typert`, so the gateway resolves Host methods
 * through the SRC fallback while the Client requires strict input descriptors.
 * Keep `REMOTE_METHODS` synchronized with every `@Remote` method in
 * `src/host/remote.ts`; `test/client-remote.test.mjs` asserts the exact method
 * set, wire field names (`request`) and zero-argument methods.
 */

import type { ClientContext, RemoteResult } from '../dsh-types.ts'
import { mountClientRemote } from '../compat/client.ts'

export interface RemoteMethodSpec {
  readonly name: string
  readonly hasRequest: boolean
  readonly typeSymbol: string
  readonly description: string
}

export const REMOTE_METHODS: readonly RemoteMethodSpec[] = [
  { name: 'ping', hasRequest: false, typeSymbol: 'PingResult', description: 'Confirm the owner-only Remote path.' },
  { name: 'snapshot', hasRequest: true, typeSymbol: 'AccessGrantsSnapshot', description: 'Policy, grants, settings and errors snapshot.' },
  { name: 'getPolicy', hasRequest: false, typeSymbol: 'AccessGrantsPolicy', description: 'Current tenant policy snapshot and source text.' },
  { name: 'validatePolicy', hasRequest: true, typeSymbol: 'PolicyValidationResult', description: 'Validate policy JSON text without writing it.' },
  { name: 'savePolicy', hasRequest: true, typeSymbol: 'PolicySaveResult', description: 'Validate and save policy JSON text to the configured path.' },
  { name: 'reloadPolicy', hasRequest: false, typeSymbol: 'PolicyReloadResult', description: 'Reload the configured policy file.' },
  { name: 'issueGrant', hasRequest: true, typeSymbol: 'GrantIssueResult', description: 'Issue an administrator grant within rule bounds.' },
  { name: 'revokeGrant', hasRequest: true, typeSymbol: 'GrantRevokeResult', description: 'Revoke one session grant.' },
  { name: 'revokeAll', hasRequest: true, typeSymbol: 'RevokeAllResult', description: 'Revoke all grants of a session.' },
  { name: 'setSessionSettings', hasRequest: true, typeSymbol: 'SessionSettingsResult', description: 'Set or clear policy-bounded session settings.' },
  { name: 'audit', hasRequest: true, typeSymbol: 'AuditReadResult', description: 'Read recent redacted audit entries.' },
] as const

const REQUEST_CODEC = {
  mode: 'strict' as const,
  typeSymbol: 'dsh-access-grants#Request',
  create: () => ({ parse: (value: unknown) => value }),
  jsonSchema: { type: 'object' },
}

const RESULT_CODEC = {
  mode: 'strict' as const,
  typeSymbol: 'dsh-access-grants#Result',
  create: () => ({ parse: (value: unknown) => value }),
  jsonSchema: {},
}

/**
 * Create a fresh strict Remote contribution with one descriptor per Host
 * `accessGrants` method. Methods taking `request` expose the SRC-compatible
 * wire field name `request`.
 */
export function createRemoteContribution() {
  return {
    package: 'dsh-access-grants',
    descriptors: REMOTE_METHODS.map(method => ({
      id: `dsh-access-grants#accessGrants/${method.name}`,
      service: 'accessGrants',
      namespace: 'accessGrants',
      method: method.name,
      invocation: { kind: 'direct' as const },
      parameters: method.hasRequest
        ? [{
          name: 'request',
          wire: 'request',
          source: 'json' as const,
          codec: {
            ...REQUEST_CODEC,
            typeSymbol: `dsh-access-grants#${method.typeSymbol}Request`,
            description: method.description,
          },
        }]
        : [],
      result: {
        ...RESULT_CODEC,
        typeSymbol: `dsh-access-grants#${method.typeSymbol}`,
        description: method.description,
      },
    })),
  }
}

export interface AccessGrantsRemote {
  ping(): Promise<RemoteResult<unknown>>
  snapshot(request: unknown): Promise<RemoteResult<unknown>>
  getPolicy(): Promise<RemoteResult<unknown>>
  validatePolicy(request: unknown): Promise<RemoteResult<unknown>>
  savePolicy(request: unknown): Promise<RemoteResult<unknown>>
  reloadPolicy(): Promise<RemoteResult<unknown>>
  issueGrant(request: unknown): Promise<RemoteResult<unknown>>
  revokeGrant(request: unknown): Promise<RemoteResult<unknown>>
  revokeAll(request: unknown): Promise<RemoteResult<unknown>>
  setSessionSettings(request: unknown): Promise<RemoteResult<unknown>>
  audit(request: unknown): Promise<RemoteResult<unknown>>
}

/** Resolve the namespace service this plugin mounted; never touch `ctx.remote.accessGrants`. */
export function resolveRemote(ctx: ClientContext): AccessGrantsRemote {
  const remote = ctx.get('remote.accessGrants') as AccessGrantsRemote | undefined
  if (remote === undefined) {
    const error = new Error('remote.accessGrants is not mounted')
    ;(error as Error & { code?: string }).code = 'remote_unavailable'
    throw error
  }
  return remote
}

/** Mount the strict Remote contribution; returns the disposer. */
export async function mountRemote(ctx: ClientContext): Promise<() => Promise<void>> {
  return await mountClientRemote(ctx.remote, createRemoteContribution())
}
