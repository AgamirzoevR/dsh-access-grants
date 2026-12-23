/**
 * Pure identity helpers for the Stage 0 spike.
 *
 * A subagent is identified by `origin === 'subagent'` plus the `parentSession`
 * chain; an ordinary fork may also carry `parentSession` but is not treated as
 * a subagent. The helpers stay free of Node/DSH imports for focused unit tests.
 */

import type { SessionHeader, SessionLike } from './dsh-types.ts'

export type AgentRole = 'main' | 'subagent' | 'unknown'

export interface AgentIdentity {
  readonly role: AgentRole
  readonly sessionId: string
  readonly origin?: string
  readonly parentSession?: string
  readonly delegationDepth?: number
  readonly agentPreset?: string
  /** Session ids from the current session up through live/stored ancestors. */
  readonly chain: readonly string[]
}

export interface ChainLookup {
  (sessionId: string): SessionLike | undefined
}

/**
 * Classify an agent from its Session header.
 * @param header - creation metadata of the calling agent's session.
 * @returns `subagent` only when `origin === 'subagent'`; otherwise `main`.
 */
export function roleOf(header: SessionHeader): AgentRole {
  if (header.origin === 'subagent') return 'subagent'
  if (typeof header.id !== 'string' || header.id.length === 0) return 'unknown'
  return 'main'
}

/**
 * Resolve the session lineage chain without cycles.
 * @param header - starting session header.
 * @param lookup - live or stored header reader.
 * @param limit - maximum number of ancestors visited (default 32).
 * @returns ordered ids starting with `header.id` and following `parentSession`.
 */
export function resolveChain(header: SessionHeader, lookup: ChainLookup, limit = 32): readonly string[] {
  const chain: string[] = [header.id]
  const seen = new Set<string>([header.id])
  let parent = header.parentSession
  let visited = 0
  while (parent !== undefined && !seen.has(parent) && visited < limit) {
    chain.push(parent)
    seen.add(parent)
    visited += 1
    const parentHeader = lookup(parent)?.header
    parent = parentHeader?.parentSession
  }
  return chain
}

/**
 * Build the recorded identity of one live agent.
 * @param header - calling agent's session header.
 * @param lookup - header reader used to follow live parent sessions.
 * @returns serializable identity record.
 */
export function identifyAgent(header: SessionHeader, lookup: ChainLookup): AgentIdentity {
  return {
    role: roleOf(header),
    sessionId: header.id,
    ...(header.origin === undefined ? {} : { origin: header.origin }),
    ...(header.parentSession === undefined ? {} : { parentSession: header.parentSession }),
    ...(header.delegationDepth === undefined ? {} : { delegationDepth: header.delegationDepth }),
    ...(header.agentPreset === undefined ? {} : { agentPreset: header.agentPreset }),
    chain: resolveChain(header, lookup),
  }
}
