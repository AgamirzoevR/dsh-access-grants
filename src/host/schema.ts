/**
 * Schemastery configuration schema for the Cordis host entry.
 * Semantic constraints (tenant syntax, absolute paths, unknown fields) are
 * enforced by `resolveHostConfig` while the plugin loads.
 */

import Schema from '@deepseek-ai/schemastery'
import type { Schema as SchemaType } from '@deepseek-ai/schemastery'
import {
  DEFAULT_AUDIT_MAX_FILE_BYTES,
  DEFAULT_AUDIT_RETENTION_SEGMENTS,
  DEFAULT_TENANT_ID,
  MAX_AUDIT_MAX_FILE_BYTES,
  MAX_AUDIT_RETENTION_SEGMENTS,
  MIN_AUDIT_MAX_FILE_BYTES,
  MIN_AUDIT_RETENTION_SEGMENTS,
} from './config.ts'

export interface Config {
  readonly tenantId?: string
  readonly policyPath?: string
  readonly dataDir?: string
  readonly locale?: 'en' | 'ru'
  readonly autoReloadPolicy?: boolean
  readonly policyReloadIntervalMs?: number
  readonly allowPolicyEdit?: boolean
  readonly workspaceRoots?: readonly string[]
  readonly askGraceMs?: number
  readonly expirySweepIntervalMs?: number
  readonly auditMaxFileBytes?: number
  readonly auditRetentionSegments?: number
}

export const Config: SchemaType<Config> = Schema.object({
  tenantId: Schema.string().default(DEFAULT_TENANT_ID).description('Tenant id; defaults to "personal" and must match the policy tenantId.'),
  policyPath: Schema.string().description('Absolute path to the tenant policy JSON file outside workspaces; defaults to <DSH_HOME>/access-grants/policy.json.'),
  dataDir: Schema.string().description('Absolute plugin state directory; defaults to <DSH_HOME>/permission-grants/<tenantId>.'),
  locale: Schema.union(['en', 'ru']).default('en').description('Language for approval cards and host errors.'),
  autoReloadPolicy: Schema.boolean().default(true).description('Watch the policy file and reload changes.'),
  policyReloadIntervalMs: Schema.natural().min(100).max(3_600_000).default(2_000).description('Policy polling interval in milliseconds.'),
  allowPolicyEdit: Schema.boolean().default(true).description('Allow owner Remote methods to save the policy file.'),
  workspaceRoots: Schema.array(Schema.string()).default([]).description('Additional workspace roots that must not contain policy or state files.'),
  askGraceMs: Schema.natural().min(0).max(60_000).default(500).description('Maximum wait for an answerer when no owner client is connected.'),
  expirySweepIntervalMs: Schema.natural().min(100).max(3_600_000).default(60_000).description('Expired-grant cleanup interval in milliseconds.'),
  auditMaxFileBytes: Schema.natural().min(MIN_AUDIT_MAX_FILE_BYTES).max(MAX_AUDIT_MAX_FILE_BYTES).default(DEFAULT_AUDIT_MAX_FILE_BYTES).description('Rotate the active audit log before appending past this size in bytes.'),
  auditRetentionSegments: Schema.natural().min(MIN_AUDIT_RETENTION_SEGMENTS).max(MAX_AUDIT_RETENTION_SEGMENTS).default(DEFAULT_AUDIT_RETENTION_SEGMENTS).description('Number of most recent sealed audit segments to keep.'),
})
