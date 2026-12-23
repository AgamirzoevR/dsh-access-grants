/**
 * Compiled rule matching helpers shared by grants and the evaluator.
 */

import { matchesAgentSelectors } from './agents.ts'
import { compileGlob, type CompiledGlob } from './path.ts'
import type { AgentSubject, GrantCapability, PolicyRule } from './types.ts'

export function matchesRuleBase(rule: PolicyRule, capability: GrantCapability, agent: AgentSubject): boolean {
  const { match } = rule
  // An unknown tool effect may only be allowed/asked by an explicit tool-name
  // rule. Deny rules may still match by other selectors so a forbidden path
  // cannot be reached through an unknown tool.
  if (capability.effect === 'unknown' && rule.action !== 'deny' && match.tools === undefined) return false
  if (match.tools !== undefined && !match.tools.includes(capability.tool)) return false
  if (match.effects !== undefined && !match.effects.some(effect => effect === capability.effect)) return false
  if (match.agents !== undefined && !matchesAgentSelectors(agent, match.agents)) return false
  return true
}

export function compileRulePatternGlobs(rule: PolicyRule): readonly CompiledGlob[] | null {
  const patterns = rule.match.paths
  if (patterns === undefined) return []
  const globs: CompiledGlob[] = []
  for (const pattern of patterns) {
    const compiled = compileGlob(pattern)
    if (!compiled.ok) return null
    globs.push(compiled.glob)
  }
  return globs
}

/**
 * Full rule match: base selectors and, when the rule is path-scoped, every
 * path of the capability (and at least one path) must match.
 */
export function matchesRuleCapability(rule: PolicyRule, capability: GrantCapability, agent: AgentSubject): boolean {
  if (!matchesRuleBase(rule, capability, agent)) return false
  if (rule.match.paths === undefined) return true
  if (capability.paths.length === 0) return false
  const globs = compileRulePatternGlobs(rule)
  if (globs === null) return false
  return capability.paths.every(path => globs.some(glob => glob.matches(path)))
}
