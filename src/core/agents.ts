/**
 * Pure agent-selector and subagent-lineage helpers.
 *
 * Subagent inheritance is defined only through `origin === 'subagent'` plus
 * the `parentSession` chain; ordinary forks, side sessions and rewinds are
 * never treated as subagents. Every inconsistency fails closed.
 */

import type { AgentSelector, AgentSubject, LineageNode } from './types.ts'

export const MAX_LINEAGE_DEPTH = 32

export type AncestryErrorCode =
  | 'lineage.not_array'
  | 'lineage.empty'
  | 'lineage.mismatch'
  | 'lineage.origin_mismatch'
  | 'lineage.missing_parent'
  | 'lineage.incomplete'
  | 'lineage.cycle'
  | 'lineage.too_deep'

export type AncestryResult =
  | { readonly ok: true; readonly sessionIds: readonly string[] }
  | { readonly ok: false; readonly code: AncestryErrorCode; readonly message: string }

export function matchesAgentSelector(agent: AgentSubject, selector: AgentSelector): boolean {
  if (agent.role !== 'main' && agent.role !== 'subagent') return false
  if (selector === 'main') return agent.role === 'main'
  if (selector === 'subagent') return agent.role === 'subagent'
  if (typeof selector !== 'string' || !selector.startsWith('preset:')) return false
  const preset = selector.slice('preset:'.length)
  return preset.length > 0 && agent.preset === preset
}

export function matchesAgentSelectors(agent: AgentSubject, selectors: readonly AgentSelector[]): boolean {
  return selectors.some(selector => matchesAgentSelector(agent, selector))
}

/**
 * Resolve which sessions' grants may apply to the calling agent.
 *
 * For a main/unknown agent the result is only its own session. For a
 * subagent it is the current session plus subagent ancestors, stopping at the
 * first non-subagent ancestor (inclusive).
 */
export function resolveSubagentAncestry(agent: AgentSubject, lineage: readonly LineageNode[]): AncestryResult {
  if (!Array.isArray(lineage)) {
    return { ok: false, code: 'lineage.not_array', message: 'Lineage must be an array' }
  }
  if (typeof agent.sessionId !== 'string' || agent.sessionId.length === 0) {
    return { ok: false, code: 'lineage.mismatch', message: 'Agent session id is required' }
  }
  if (agent.role !== 'subagent') {
    return { ok: true, sessionIds: [agent.sessionId] }
  }
  if (lineage.length === 0) {
    return { ok: false, code: 'lineage.empty', message: 'Subagent lineage must not be empty' }
  }
  const first = lineage[0]
  if (first === undefined || first.sessionId !== agent.sessionId) {
    return { ok: false, code: 'lineage.mismatch', message: 'Lineage must start with the calling session' }
  }

  const sessionIds: string[] = [agent.sessionId]
  const seen = new Set<string>([agent.sessionId])
  let current: LineageNode | undefined = first
  let index = 0
  while (current !== undefined) {
    if (current.origin !== 'subagent') {
      return { ok: false, code: 'lineage.origin_mismatch', message: `Session "${current.sessionId}" is not a subagent` }
    }
    const parentId = current.parentSession
    if (typeof parentId !== 'string' || parentId.length === 0) {
      return { ok: false, code: 'lineage.missing_parent', message: `Subagent "${current.sessionId}" has no parentSession` }
    }
    if (seen.has(parentId)) {
      return { ok: false, code: 'lineage.cycle', message: `Lineage cycle at session "${parentId}"` }
    }
    if (sessionIds.length - 1 >= MAX_LINEAGE_DEPTH) {
      return { ok: false, code: 'lineage.too_deep', message: 'Subagent lineage exceeds the depth limit' }
    }
    const next = lineage[index + 1]
    if (next === undefined || next.sessionId !== parentId) {
      return { ok: false, code: 'lineage.incomplete', message: `Lineage is missing parent session "${parentId}"` }
    }
    sessionIds.push(parentId)
    seen.add(parentId)
    index += 1
    if (next.origin === 'subagent') {
      current = next
    } else {
      current = undefined
    }
  }
  return { ok: true, sessionIds }
}
