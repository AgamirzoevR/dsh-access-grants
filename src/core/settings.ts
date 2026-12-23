/**
 * Validation of per-session settings against a validated policy.
 *
 * Session settings may choose a profile and tighten existing rules, but never
 * add rules, reference unknown profiles/rules or weaken a policy action. Any
 * issue is fail-closed at the evaluator boundary.
 */

import { actualType, hasValue, isControlFree, isPlainObject, preview } from './guards.ts'
import { MAX_SESSION_ID_LENGTH, MAX_SESSION_TIGHTENINGS } from './limits.ts'
import { ACTION_STRICTNESS, isAction, isValidRuleId } from './policy.ts'
import type {
  Policy,
  SessionSettings,
  SettingsValidationCode,
  ValidationIssue,
  ValidationParams,
} from './types.ts'

const SETTINGS_FIELDS: ReadonlySet<string> = new Set(['sessionId', 'profileId', 'tightenings'])
const TIGHTENING_FIELDS: ReadonlySet<string> = new Set(['ruleId', 'action'])

function addIssue(
  issues: ValidationIssue<SettingsValidationCode>[],
  path: string,
  code: SettingsValidationCode,
  message: string,
  params?: ValidationParams,
): void {
  issues.push(params === undefined ? { path, code, message } : { path, code, params, message })
}

/**
 * Validate session settings against a normalized policy; returns an empty
 * array when the settings are absent or valid.
 */
export function validateSessionSettings(
  policy: Policy,
  settings: SessionSettings | undefined,
): readonly ValidationIssue<SettingsValidationCode>[] {
  if (settings === undefined) return []
  const raw: unknown = settings
  const issues: ValidationIssue<SettingsValidationCode>[] = []
  if (!isPlainObject(raw)) {
    addIssue(issues, '$', 'settings.not_object', `Session settings must be an object, got ${actualType(raw)}`)
    return issues
  }
  for (const key of Object.keys(raw)) {
    if (!SETTINGS_FIELDS.has(key)) {
      addIssue(issues, `$.${key}`, 'settings.unknown_field', `Unknown field "${key}"`, { field: key })
    }
  }

  if (!hasValue(raw, 'sessionId')) {
    addIssue(issues, '$.sessionId', 'settings.missing_field', 'Missing required field "sessionId"', {
      field: 'sessionId',
    })
  } else if (typeof raw.sessionId !== 'string') {
    addIssue(issues, '$.sessionId', 'settings.invalid_type', `Expected string, got ${actualType(raw.sessionId)}`, {
      expected: 'string',
      actual: actualType(raw.sessionId),
    })
  } else if (
    raw.sessionId.length === 0
    || raw.sessionId.length > MAX_SESSION_ID_LENGTH
    || !isControlFree(raw.sessionId)
  ) {
    addIssue(issues, '$.sessionId', 'settings.session_invalid', 'Invalid sessionId')
  }

  if (hasValue(raw, 'profileId')) {
    if (typeof raw.profileId !== 'string') {
      addIssue(issues, '$.profileId', 'settings.invalid_type', `Expected string, got ${actualType(raw.profileId)}`, {
        expected: 'string',
        actual: actualType(raw.profileId),
      })
    } else if (!policy.sessionProfiles.some(profile => profile.id === raw.profileId)) {
      addIssue(issues, '$.profileId', 'settings.profile_unknown', `Unknown session profile "${preview(raw.profileId)}"`, {
        profileId: preview(raw.profileId),
      })
    }
  }

  if (hasValue(raw, 'tightenings')) {
    if (!Array.isArray(raw.tightenings)) {
      addIssue(issues, '$.tightenings', 'settings.invalid_type', `Expected array, got ${actualType(raw.tightenings)}`, {
        expected: 'array',
        actual: actualType(raw.tightenings),
      })
    } else {
      const items = raw.tightenings
      if (items.length > MAX_SESSION_TIGHTENINGS) {
        addIssue(
          issues,
          '$.tightenings',
          'settings.too_many_items',
          `Tightenings exceed ${MAX_SESSION_TIGHTENINGS} items`,
          { max: MAX_SESSION_TIGHTENINGS },
        )
      }
      const limit = Math.min(items.length, MAX_SESSION_TIGHTENINGS)
      const seen = new Set<string>()
      for (let index = 0; index < limit; index += 1) {
        const item = items[index]
        const base = `$.tightenings[${index}]`
        if (!isPlainObject(item)) {
          addIssue(issues, base, 'settings.invalid_type', `Expected object, got ${actualType(item)}`, {
            expected: 'object',
            actual: actualType(item),
          })
          continue
        }
        for (const key of Object.keys(item)) {
          if (!TIGHTENING_FIELDS.has(key)) {
            addIssue(issues, `${base}.${key}`, 'settings.unknown_field', `Unknown field "${key}"`, { field: key })
          }
        }

        let ruleId: string | null = null
        if (!hasValue(item, 'ruleId')) {
          addIssue(issues, `${base}.ruleId`, 'settings.missing_field', 'Missing required field "ruleId"', {
            field: 'ruleId',
          })
        } else if (typeof item.ruleId !== 'string') {
          addIssue(issues, `${base}.ruleId`, 'settings.invalid_type', `Expected string, got ${actualType(item.ruleId)}`, {
            expected: 'string',
            actual: actualType(item.ruleId),
          })
        } else if (!isValidRuleId(item.ruleId)) {
          addIssue(issues, `${base}.ruleId`, 'settings.rule_id_invalid', `Invalid rule id "${preview(item.ruleId)}"`, {
            value: preview(item.ruleId),
          })
        } else {
          const policyRule = policy.rules.find(rule => rule.id === item.ruleId)
          if (policyRule === undefined) {
            addIssue(issues, `${base}.ruleId`, 'settings.rule_unknown', `Unknown rule id "${item.ruleId}"`, {
              ruleId: item.ruleId,
            })
          } else if (seen.has(item.ruleId)) {
            addIssue(issues, `${base}.ruleId`, 'settings.rule_duplicate', `Duplicate tightening for rule "${item.ruleId}"`, {
              ruleId: item.ruleId,
            })
          } else {
            ruleId = item.ruleId
          }
        }

        let action: string | null = null
        if (!hasValue(item, 'action')) {
          addIssue(issues, `${base}.action`, 'settings.missing_field', 'Missing required field "action"', {
            field: 'action',
          })
        } else if (typeof item.action !== 'string') {
          addIssue(issues, `${base}.action`, 'settings.invalid_type', `Expected string, got ${actualType(item.action)}`, {
            expected: 'string',
            actual: actualType(item.action),
          })
        } else if (!isAction(item.action)) {
          addIssue(issues, `${base}.action`, 'action.invalid', `Invalid action "${preview(item.action)}"`, {
            value: preview(item.action),
          })
        } else {
          action = item.action
        }

        if (ruleId !== null && action !== null && isAction(action)) {
          const policyRule = policy.rules.find(rule => rule.id === ruleId)
          if (policyRule !== undefined) {
            if (ACTION_STRICTNESS[action] < ACTION_STRICTNESS[policyRule.action]) {
              addIssue(
                issues,
                `${base}.action`,
                'settings.tightening_loosen',
                `Action "${action}" is weaker than policy action "${policyRule.action}" for rule "${ruleId}"`,
                { ruleId, policyAction: policyRule.action, action },
              )
            } else {
              seen.add(ruleId)
            }
          }
        }
      }
    }
  }

  return issues
}
