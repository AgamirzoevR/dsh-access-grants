/**
 * Schemastery configuration schema for the Cordis host entry.
 * Semantic constraints (tenant syntax, absolute paths, unknown fields) are
 * enforced by `resolveHostConfig` while the plugin loads.
 */

import Schema from '@deepseek-ai/schemastery'
import type { Schema as SchemaType } from '@deepseek-ai/schemastery'

export interface Config {
  readonly tenantId: string
  readonly policyPath: string
  readonly dataDir?: string
  readonly locale?: 'en' | 'ru'
  readonly autoReloadPolicy?: boolean
  readonly policyReloadIntervalMs?: number
  readonly allowPolicyEdit?: boolean
  readonly workspaceRoots?: readonly string[]
  readonly askGraceMs?: number
  readonly expirySweepIntervalMs?: number
}

export const Config: SchemaType<Config> = Schema.object({
  tenantId: Schema.string().required().description('Tenant id; must match the policy tenantId.'),
  policyPath: Schema.string().required().description('Absolute path to the tenant policy JSON file outside workspaces.'),
  dataDir: Schema.string().description('Absolute plugin state directory; defaults under DSH_HOME.'),
  locale: Schema.union(['en', 'ru']).default('en').description('Language for approval cards and host errors.'),
  autoReloadPolicy: Schema.boolean().default(true).description('Watch the policy file and reload changes.'),
  policyReloadIntervalMs: Schema.natural().min(100).max(3_600_000).default(2_000).description('Policy polling interval in milliseconds.'),
  allowPolicyEdit: Schema.boolean().default(true).description('Allow owner Remote methods to save the policy file.'),
  workspaceRoots: Schema.array(Schema.string()).default([]).description('Additional workspace roots that must not contain policy or state files.'),
  askGraceMs: Schema.natural().min(0).max(60_000).default(500).description('Maximum wait for an answerer when no owner client is connected.'),
  expirySweepIntervalMs: Schema.natural().min(100).max(3_600_000).default(60_000).description('Expired-grant cleanup interval in milliseconds.'),
})
