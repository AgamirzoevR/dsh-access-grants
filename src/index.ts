/**
 * dsh-access-grants host entry (Stage 2).
 *
 * Function-plugin exports: `name`, `inject`, `Config`, `apply`; no default
 * export. Wires the pure core to the DSH tool pipeline, tenant policy file,
 * tenant state store, append-only audit log and owner-only Remote service.
 */

import path from 'node:path'
import type {
  HostContext,
  LoggerLike,
  PreToolDecision,
  SessionHeader,
  SessionLike,
  SettingsService,
  ToolExecution,
  ToolsService,
  UserQuestionsService,
} from './dsh-types.ts'
import { createColdHeaderLookupFromContext, guardDenialString, hasLiveOwnerClient } from './compat/dsh.ts'
import { resolveHostConfig, staticWorkspaceRootsFor } from './host/config.ts'
import { AuditLog } from './host/audit-log.ts'
import { PolicyManager, isPathInsideAnyRoot } from './host/policy-manager.ts'
import { TenantStore } from './host/tenant-store.ts'
import { Runtime, auditPolicyEvent } from './host/runtime.ts'
import { AccessGrantsService } from './host/remote.ts'

export { Config } from './host/schema.ts'
export type { Config as PluginConfig } from './host/schema.ts'

/** Cordis plugin name. */
export const name = 'access-grants'

/** Required host service: tool pipeline hooks. */
export const inject = ['tools']

function optionalService<T>(ctx: HostContext, serviceName: string): T | undefined {
  try {
    return ctx.get(serviceName) as T | undefined
  } catch {
    return undefined
  }
}

function sessionArg(args: readonly unknown[]): SessionLike | undefined {
  const first = args[0]
  if (typeof first !== 'object' || first === null) return undefined
  const candidate = first as { id?: unknown; header?: unknown }
  if (typeof candidate.id !== 'string' || candidate.header === undefined) return undefined
  return first as SessionLike
}

/**
 * Mount the access-grants host runtime.
 * @param ctx - plugin context carrying the tools service.
 * @param rawConfig - Cordis/Schemastery validated plugin configuration.
 */
export function apply(ctx: HostContext, rawConfig: unknown): void {
  const config = resolveHostConfig(rawConfig)
  const staticWorkspaceRoots = staticWorkspaceRootsFor(config, process.cwd())
  if (isPathInsideAnyRoot(config.dataDir, staticWorkspaceRoots)) {
    throw new Error(
      'access-grants: config.dataDir must not be inside a workspace '
      + '(default state is under <DSH_HOME>/permission-grants/<tenantId>; configure dataDir/policyPath outside workspace roots)',
    )
  }
  const logger = ctx.logger as LoggerLike | undefined
  const audit = new AuditLog({
    filePath: path.join(config.dataDir, 'audit.jsonl'),
    maxFileBytes: config.auditMaxFileBytes,
    retentionSegments: config.auditRetentionSegments,
    ...(logger === undefined ? {} : { logger }),
  })

  const liveHeaders = new Map<string, SessionHeader>()
  const coldHeaders = new Map<string, SessionHeader>()
  const MAX_COLD_HEADERS = 1024
  const rememberColdHeader = (header: SessionHeader): void => {
    coldHeaders.delete(header.id)
    if (coldHeaders.size >= MAX_COLD_HEADERS) {
      const oldest = coldHeaders.keys().next().value
      if (oldest !== undefined) coldHeaders.delete(oldest)
    }
    coldHeaders.set(header.id, header)
  }
  const sessionsService = optionalService<{
    get?: (id: string) => SessionLike | undefined
    list?: () => readonly SessionLike[]
  }>(ctx, 'sessions')
  const agentsService = optionalService<{
    get?: (id: string) => { readonly session?: SessionLike } | undefined
  }>(ctx, 'agents')

  try {
    for (const session of sessionsService?.list?.() ?? []) {
      if (typeof session?.id === 'string' && session.header !== undefined) {
        liveHeaders.set(session.id, session.header)
      }
    }
  } catch {
    // A transient registry failure only narrows the in-memory header map;
    // fallback lookups still fail closed.
  }

  const headerOf = (sessionId: string): SessionHeader | undefined => {
    const cached = liveHeaders.get(sessionId)
    if (cached !== undefined) return cached
    try {
      const liveSession = sessionsService?.get?.(sessionId)
      if (liveSession?.header !== undefined) {
        liveHeaders.set(sessionId, liveSession.header)
        return liveSession.header
      }
      const liveAgent = agentsService?.get?.(sessionId)
      if (liveAgent?.session?.header !== undefined) {
        liveHeaders.set(sessionId, liveAgent.session.header)
        return liveAgent.session.header
      }
    } catch {
      // Fall through to the bounded cold-header cache; still fail closed if absent.
    }
    return coldHeaders.get(sessionId)
  }

  const store = new TenantStore({
    dataDir: config.dataDir,
    tenantId: config.tenantId,
  })
  const storeInit = store.init()
  if (!storeInit.ok) {
    audit.append({
      type: 'storage_error',
      code: storeInit.code,
      message: storeInit.message,
      at: Date.now(),
    })
    logger?.warn(`access-grants: state store failed closed (${storeInit.code}): ${storeInit.message}`)
  }

  const policy = new PolicyManager({
    policyPath: config.policyPath,
    tenantId: config.tenantId,
    workspaceRoots: staticWorkspaceRoots,
    workspaceRootsProvider: () => {
      const roots: string[] = []
      for (const header of liveHeaders.values()) {
        if (typeof header.cwd === 'string' && header.cwd.length > 0) roots.push(header.cwd)
      }
      try {
        for (const session of sessionsService?.list?.() ?? []) {
          const cwd = session.header?.cwd
          if (typeof cwd === 'string' && cwd.length > 0) roots.push(cwd)
        }
      } catch {
        // Static roots still apply.
      }
      return roots
    },
    allowPolicyEdit: config.allowPolicyEdit,
    autoReload: config.autoReloadPolicy,
    reloadIntervalMs: config.policyReloadIntervalMs,
    onEvent: (event) => {
      auditPolicyEvent(audit, event)
      if (event.kind === 'loaded') store.updatePolicyHash(event.hash)
    },
  })
  if (config.allowPolicyEdit) {
    const prepared = policy.ensureParentDirectory()
    if (!prepared.ok) {
      logger?.warn(`access-grants: policy parent directory not prepared (${prepared.error.code}): ${prepared.error.message}`)
    }
  }
  const initialPolicy = policy.loadInitial()
  if (!initialPolicy.ok) {
    logger?.warn(`access-grants: initial policy load failed (${initialPolicy.error.code}): ${initialPolicy.error.message}`)
  }

  const coldHeaderOf = createColdHeaderLookupFromContext(name => optionalService<unknown>(ctx, name))
  const runtime = new Runtime({
    config,
    policy,
    store,
    audit,
    headerOf,
    coldHeaderOf,
    rememberHeader: rememberColdHeader,
    hasLiveClient: () => hasLiveOwnerClient(optionalService<unknown>(ctx, 'typertGateway')),
    askQuestions: () => optionalService<UserQuestionsService>(ctx, 'userQuestions'),
  })
  runtime.cleanupExpired()

  // Register the owner-only Remote service namespace.
  new AccessGrantsService(ctx, runtime)

  // Declare that this plugin ships its own Settings page rather than an auto form.
  ctx.inject(['settings'], (scope) => {
    const settings = scope.get('settings') as SettingsService | undefined
    if (settings === undefined) return
    scope.effect(() => settings.configure({ auto: false }, ctx.fiber), 'access-grants: settings presentation')
  })

  ctx.effect(() => {
    const disposeCreated = ctx.on('session/created', (...args: unknown[]) => {
      const session = sessionArg(args)
      if (session !== undefined) liveHeaders.set(session.id, session.header)
    }, { global: true })
    const disposeDisposed = ctx.on('session/disposed', (...args: unknown[]) => {
      const session = sessionArg(args)
      if (session !== undefined) liveHeaders.delete(session.id)
    }, { global: true })
    return () => {
      disposeCreated()
      disposeDisposed()
    }
  }, 'access-grants: session header cache')

  ctx.effect(() => {
    policy.startWatching()
    return () => policy.dispose()
  }, 'access-grants: policy watcher')

  const tools = optionalService<ToolsService>(ctx, 'tools')
  if (tools === undefined) throw new Error('access-grants: tools service is required')

  ctx.effect(() => ctx.on('tools/pre-execute', async (exec: ToolExecution, next: () => Promise<PreToolDecision>) => {
    return runtime.preExecute(exec, next)
  }), 'access-grants: pre-execute')

  ctx.effect(() => tools.guard((exec) => guardDenialString(runtime.guard(exec))), 'access-grants: guard')

  ctx.effect(() => {
    const timer = setInterval(() => {
      runtime.cleanupExpired()
    }, config.expirySweepIntervalMs)
    if (typeof timer.unref === 'function') timer.unref()
    return () => clearInterval(timer)
  }, 'access-grants: expiry sweep')
}
