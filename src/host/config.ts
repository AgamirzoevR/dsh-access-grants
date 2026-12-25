/**
 * Host configuration resolution and validation (no Schemastery dependency so
 * the normalizer can be unit-tested directly). The Schemastery `Config`
 * schema lives in `./schema.ts` and is used by the Cordis host entry.
 */

import os from 'node:os'
import path from 'node:path'
import { isValidTenantId } from '../core/index.ts'
import { MAX_TENANT_ID_LENGTH } from '../core/limits.ts'
import { isPlainRecord } from './validation.ts'

export interface HostConfigInput {
  readonly tenantId?: unknown
  readonly policyPath?: unknown
  readonly dataDir?: unknown
  readonly locale?: unknown
  readonly autoReloadPolicy?: unknown
  readonly policyReloadIntervalMs?: unknown
  readonly allowPolicyEdit?: unknown
  readonly workspaceRoots?: unknown
  readonly askGraceMs?: unknown
  readonly expirySweepIntervalMs?: unknown
  readonly auditMaxFileBytes?: unknown
  readonly auditRetentionSegments?: unknown
}

export type HostLocale = 'en' | 'ru'

export interface ResolvedHostConfig {
  readonly tenantId: string
  readonly policyPath: string
  readonly dataDir: string
  /** Resolved DSH home directory used for default policy/state paths. */
  readonly dshHome: string
  readonly locale: HostLocale
  readonly autoReloadPolicy: boolean
  readonly policyReloadIntervalMs: number
  readonly allowPolicyEdit: boolean
  readonly workspaceRoots: readonly string[]
  readonly askGraceMs: number
  readonly expirySweepIntervalMs: number
  readonly auditMaxFileBytes: number
  readonly auditRetentionSegments: number
}

export interface ConfigEnvironment {
  readonly cwd?: string
  readonly dshHome?: string
  readonly homeDir?: string
  readonly env?: Readonly<Record<string, string | undefined>>
}

const CONFIG_FIELDS: ReadonlySet<string> = new Set([
  'tenantId',
  'policyPath',
  'dataDir',
  'locale',
  'autoReloadPolicy',
  'policyReloadIntervalMs',
  'allowPolicyEdit',
  'workspaceRoots',
  'askGraceMs',
  'expirySweepIntervalMs',
  'auditMaxFileBytes',
  'auditRetentionSegments',
])

const MIN_RELOAD_INTERVAL_MS = 100
const MAX_RELOAD_INTERVAL_MS = 3_600_000
const MIN_SWEEP_INTERVAL_MS = 100
const MAX_SWEEP_INTERVAL_MS = 3_600_000
const MAX_ASK_GRACE_MS = 60_000
const DEFAULT_RELOAD_INTERVAL_MS = 2_000
const DEFAULT_SWEEP_INTERVAL_MS = 60_000
const DEFAULT_ASK_GRACE_MS = 500
export const MIN_AUDIT_MAX_FILE_BYTES = 65_536
export const MAX_AUDIT_MAX_FILE_BYTES = 16 * 1024 * 1024
export const DEFAULT_AUDIT_MAX_FILE_BYTES = 4 * 1024 * 1024
export const MIN_AUDIT_RETENTION_SEGMENTS = 1
export const MAX_AUDIT_RETENTION_SEGMENTS = 100
export const DEFAULT_AUDIT_RETENTION_SEGMENTS = 5
export const DEFAULT_TENANT_ID = 'personal'

function isControlFree(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if (code < 0x20 || code === 0x7f) return false
  }
  return true
}

function isAbsolutePath(value: string): boolean {
  return path.isAbsolute(value) && !value.includes('\0') && isControlFree(value)
}

function integerInRange(name: string, value: unknown, fallback: number, min: number, max: number): number {
  if (value === undefined) return fallback
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new Error(`access-grants: config.${name} must be an integer between ${String(min)} and ${String(max)}`)
  }
  return value
}

function booleanField(name: string, value: unknown, fallback: boolean): boolean {
  if (value === undefined) return fallback
  if (typeof value !== 'boolean') {
    throw new Error(`access-grants: config.${name} must be a boolean`)
  }
  return value
}

/**
 * Resolve and strictly validate the plugin configuration.
 * Throws an actionable error; Cordis refuses to load the plugin on failure.
 */
export function resolveHostConfig(raw: unknown, environment: ConfigEnvironment = {}): ResolvedHostConfig {
  if (!isPlainRecord(raw)) {
    throw new Error('access-grants: config must be an object')
  }
  for (const key of Object.keys(raw)) {
    if (!CONFIG_FIELDS.has(key)) {
      throw new Error(`access-grants: config contains unknown field "${key}"`)
    }
  }

  let tenantId: string
  if (raw.tenantId === undefined) {
    tenantId = DEFAULT_TENANT_ID
  } else {
    if (typeof raw.tenantId !== 'string' || raw.tenantId.length === 0 || raw.tenantId.length > MAX_TENANT_ID_LENGTH || !isValidTenantId(raw.tenantId)) {
      throw new Error('access-grants: config.tenantId must match the tenant id syntax')
    }
    tenantId = raw.tenantId
  }

  const env = environment.env ?? (typeof process === 'undefined' ? {} : process.env)
  const cwd = environment.cwd ?? (typeof process === 'undefined' ? '.' : process.cwd())
  const homeDir = environment.homeDir ?? os.homedir()
  const rawDshHome = environment.dshHome ?? env.DSH_HOME ?? path.join(homeDir, '.dsh')
  const dshHome = path.isAbsolute(rawDshHome) ? path.resolve(rawDshHome) : path.resolve(cwd, rawDshHome)

  let policyPath: string
  if (raw.policyPath === undefined) {
    policyPath = path.join(dshHome, 'access-grants', 'policy.json')
  } else {
    if (typeof raw.policyPath !== 'string' || raw.policyPath.length === 0) {
      throw new Error('access-grants: config.policyPath must be a non-empty absolute path')
    }
    if (!isAbsolutePath(raw.policyPath)) {
      throw new Error('access-grants: config.policyPath must be an absolute path without control characters')
    }
    policyPath = path.resolve(raw.policyPath)
  }

  let dataDir: string
  if (raw.dataDir === undefined) {
    dataDir = path.join(dshHome, 'permission-grants', tenantId)
  } else {
    if (typeof raw.dataDir !== 'string' || !isAbsolutePath(raw.dataDir)) {
      throw new Error('access-grants: config.dataDir must be an absolute path without control characters')
    }
    dataDir = path.resolve(raw.dataDir)
  }

  let locale: HostLocale = 'en'
  if (raw.locale !== undefined) {
    if (raw.locale !== 'en' && raw.locale !== 'ru') {
      throw new Error('access-grants: config.locale must be "en" or "ru"')
    }
    locale = raw.locale
  }

  const autoReloadPolicy = booleanField('autoReloadPolicy', raw.autoReloadPolicy, true)
  const policyReloadIntervalMs = integerInRange(
    'policyReloadIntervalMs',
    raw.policyReloadIntervalMs,
    DEFAULT_RELOAD_INTERVAL_MS,
    MIN_RELOAD_INTERVAL_MS,
    MAX_RELOAD_INTERVAL_MS,
  )
  const allowPolicyEdit = booleanField('allowPolicyEdit', raw.allowPolicyEdit, true)
  const askGraceMs = integerInRange('askGraceMs', raw.askGraceMs, DEFAULT_ASK_GRACE_MS, 0, MAX_ASK_GRACE_MS)
  const expirySweepIntervalMs = integerInRange(
    'expirySweepIntervalMs',
    raw.expirySweepIntervalMs,
    DEFAULT_SWEEP_INTERVAL_MS,
    MIN_SWEEP_INTERVAL_MS,
    MAX_SWEEP_INTERVAL_MS,
  )
  const auditMaxFileBytes = integerInRange(
    'auditMaxFileBytes',
    raw.auditMaxFileBytes,
    DEFAULT_AUDIT_MAX_FILE_BYTES,
    MIN_AUDIT_MAX_FILE_BYTES,
    MAX_AUDIT_MAX_FILE_BYTES,
  )
  const auditRetentionSegments = integerInRange(
    'auditRetentionSegments',
    raw.auditRetentionSegments,
    DEFAULT_AUDIT_RETENTION_SEGMENTS,
    MIN_AUDIT_RETENTION_SEGMENTS,
    MAX_AUDIT_RETENTION_SEGMENTS,
  )

  const workspaceRoots: string[] = []
  if (raw.workspaceRoots !== undefined) {
    if (!Array.isArray(raw.workspaceRoots)) {
      throw new Error('access-grants: config.workspaceRoots must be an array of absolute paths')
    }
    for (const root of raw.workspaceRoots) {
      if (typeof root !== 'string' || !isAbsolutePath(root)) {
        throw new Error('access-grants: config.workspaceRoots must contain only absolute paths without control characters')
      }
      workspaceRoots.push(path.resolve(root))
    }
  }

  return {
    tenantId,
    policyPath,
    dataDir,
    dshHome,
    locale,
    autoReloadPolicy,
    policyReloadIntervalMs,
    allowPolicyEdit,
    workspaceRoots,
    askGraceMs,
    expirySweepIntervalMs,
    auditMaxFileBytes,
    auditRetentionSegments,
  }
}

function isStrictlyInsideRoot(root: string, target: string): boolean {
  const relative = path.relative(path.resolve(root), path.resolve(target))
  if (relative === '' || path.isAbsolute(relative)) return false
  return relative !== '..' && !relative.startsWith(`..${path.sep}`)
}

/**
 * Static workspace roots for policy/state checks. `process.cwd()` is included
 * unless it is a strict ancestor of DSH_HOME (for example DSH Desktop launched
 * from the user's home directory): default policy/state paths live under
 * DSH_HOME, which is harness-owned, while explicit `workspaceRoots` and live
 * session working directories remain enforced separately.
 */
export function staticWorkspaceRootsFor(config: ResolvedHostConfig, cwd: string): string[] {
  const roots = [...config.workspaceRoots]
  const resolvedCwd = path.resolve(cwd)
  if (!isStrictlyInsideRoot(resolvedCwd, config.dshHome)) roots.push(resolvedCwd)
  return roots
}
