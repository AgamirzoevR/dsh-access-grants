/** Visual form for policy v1: general settings, rules and session profiles. */

import { useId, useMemo, useState, type ReactElement } from 'react'
import type { Action, ValidationIssue } from '../../core/index.ts'
import {
  mapPolicyIssueToForm,
  type PolicyFormState,
  type PolicyIssueLocation,
  type RuleFormState,
} from '../policy-form.ts'
import {
  DEFAULT_ACTION_CHOICES,
  actionLabel,
  duplicateRuleForm,
  newRuleForm,
  ruleConditionSummary,
  type Translate,
} from '../model.ts'
import { Alert } from './common.tsx'
import { ProfilesEditor } from './ProfilesEditor.tsx'
import { RuleEditor } from './RuleEditor.tsx'

export interface PolicyBuilderProps {
  readonly t: Translate
  readonly locale: 'en' | 'ru'
  readonly tenantId: string
  readonly form: PolicyFormState
  readonly issues: readonly ValidationIssue[]
  readonly disabled: boolean
  readonly onChange: (next: PolicyFormState) => void
}

export function PolicyBuilder(props: PolicyBuilderProps): ReactElement {
  const { t, locale, tenantId, form, issues, disabled, onChange } = props
  const baseId = useId()
  const [editingRuleIndex, setEditingRuleIndex] = useState<number | null>(null)
  const mappedLocations = useMemo(
    () => issues
      .map(issue => mapPolicyIssueToForm(issue))
      .filter((location): location is PolicyIssueLocation => location !== null),
    [issues],
  )
  const defaultActionInvalid = mappedLocations.some(location => location.target === 'defaultAction')
  const rulesArrayInvalid = mappedLocations.some(location => location.target === 'rule' && location.index === undefined)
  const profileLocations = mappedLocations.filter(location => location.target === 'profile')
  const ruleLocations = (index: number): readonly PolicyIssueLocation[] =>
    mappedLocations.filter(location => location.target === 'rule' && location.index === index)

  const setDefaultAction = (action: Action): void => {
    onChange({ ...form, defaultAction: action })
  }

  const updateRule = (index: number, next: RuleFormState): void => {
    onChange({ ...form, rules: form.rules.map((rule, itemIndex) => itemIndex === index ? next : rule) })
  }

  const addRule = (): void => {
    const rule = newRuleForm(form.rules)
    onChange({ ...form, rules: [...form.rules, rule] })
    setEditingRuleIndex(form.rules.length)
  }

  const duplicateRule = (index: number): void => {
    const source = form.rules[index]
    if (source === undefined) return
    const copy = duplicateRuleForm(source, form.rules)
    onChange({
      ...form,
      rules: [...form.rules.slice(0, index + 1), copy, ...form.rules.slice(index + 1)],
    })
    if (editingRuleIndex !== null && editingRuleIndex > index) setEditingRuleIndex(editingRuleIndex + 1)
  }

  const deleteRule = (index: number): void => {
    onChange({ ...form, rules: form.rules.filter((_, itemIndex) => itemIndex !== index) })
    if (editingRuleIndex === index) setEditingRuleIndex(null)
    else if (editingRuleIndex !== null && editingRuleIndex > index) setEditingRuleIndex(editingRuleIndex - 1)
  }

  const editingRule = editingRuleIndex === null ? undefined : form.rules[editingRuleIndex]

  return (
    <div className="ag-form" data-access-grants="policy-form">
      <fieldset className="ag-fieldset">
        <legend>{t('settings.policy.general')}</legend>
        <div className="ag-grid-2">
          <label className="ag-field" htmlFor={`${baseId}-tenant`}>
            <span className="ag-field-label">{t('settings.policy.tenant')}</span>
            <input
              id={`${baseId}-tenant`}
              className="ag-input"
              data-access-grants="policy-tenant"
              value={tenantId.length > 0 ? tenantId : form.tenantId}
              readOnly
              aria-readonly="true"
            />
          </label>
          <label className="ag-field" htmlFor={`${baseId}-default-action`}>
            <span className="ag-field-label">{t('settings.policy.defaultAction')}</span>
            <select
              id={`${baseId}-default-action`}
              className={`ag-select${defaultActionInvalid ? ' ag-select--invalid' : ''}`}
              data-access-grants="policy-default-action"
              value={form.defaultAction}
              disabled={disabled}
              aria-invalid={defaultActionInvalid || undefined}
              onChange={(event) => { setDefaultAction(event.target.value as Action) }}
            >
              {DEFAULT_ACTION_CHOICES.map(action => (
                <option key={action} value={action}>{actionLabel(action, t)}</option>
              ))}
            </select>
          </label>
        </div>
        {form.defaultAction === 'allow'
          ? <Alert kind="warn">{t('settings.policy.allowDefaultWarning')}</Alert>
          : null}
      </fieldset>

      <fieldset
        className={`ag-fieldset${rulesArrayInvalid ? ' ag-fieldset--invalid' : ''}`}
        data-access-grants="policy-rules-section"
      >
        <legend>{t('settings.policy.rulesHeading')}</legend>
        <div className="ag-form-actions">
          <button
            type="button"
            className="ag-btn ag-btn--sm"
            disabled={disabled}
            data-access-grants="policy-add-rule"
            onClick={addRule}
          >
            {t('settings.policy.addRule')}
          </button>
        </div>
        {form.rules.length === 0
          ? <div className="ag-subtle" data-access-grants="policy-no-rules">{t('settings.policy.noRules')}</div>
          : (
            <div className="ag-rule-list" data-access-grants="rule-list">
              {form.rules.map((rule, index) => {
                const invalid = ruleLocations(index).length > 0
                const ruleLabel = rule.id.trim().length > 0 ? rule.id : '—'
                const badgeClass = rule.action === 'deny' ? 'danger' : rule.action === 'ask' ? 'warn' : 'ok'
                return (
                  <div
                    key={`${String(index)}:${rule.id}`}
                    className={`ag-rule-card${invalid ? ' ag-rule-card--invalid' : ''}${editingRuleIndex === index ? ' ag-rule-card--editing' : ''}`}
                    data-access-grants="rule-item"
                    data-rule-index={index}
                    data-invalid={invalid ? 'true' : undefined}
                  >
                    <div className="ag-rule-main">
                      <span className="ag-code ag-rule-title">{ruleLabel}</span>
                      <span className={`ag-badge ag-badge--${badgeClass}`}>{actionLabel(rule.action, t)}</span>
                    </div>
                    <div className="ag-rule-summary">{ruleConditionSummary(rule, t)}</div>
                    <div className="ag-rule-actions">
                      <button
                        type="button"
                        className="ag-btn ag-btn--sm"
                        disabled={disabled}
                        aria-label={t('settings.policy.editRuleAria', { id: ruleLabel })}
                        data-access-grants="rule-edit"
                        onClick={() => { setEditingRuleIndex(index) }}
                      >
                        {t('common.edit')}
                      </button>
                      <button
                        type="button"
                        className="ag-btn ag-btn--sm"
                        disabled={disabled}
                        aria-label={t('settings.policy.duplicateRuleAria', { id: ruleLabel })}
                        data-access-grants="rule-duplicate"
                        onClick={() => { duplicateRule(index) }}
                      >
                        {t('common.duplicate')}
                      </button>
                      <button
                        type="button"
                        className="ag-btn ag-btn--danger ag-btn--sm"
                        disabled={disabled}
                        aria-label={t('settings.policy.deleteRuleAria', { id: ruleLabel })}
                        data-access-grants="rule-delete"
                        onClick={() => { deleteRule(index) }}
                      >
                        {t('common.delete')}
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        {editingRule !== undefined && editingRuleIndex !== null
          ? (
            <RuleEditor
              key={String(editingRuleIndex)}
              t={t}
              rule={editingRule}
              issueLocations={ruleLocations(editingRuleIndex)}
              disabled={disabled}
              onChange={(next) => { updateRule(editingRuleIndex, next) }}
              onDone={() => { setEditingRuleIndex(null) }}
            />
          )
          : null}
      </fieldset>

      <ProfilesEditor
        t={t}
        locale={locale}
        profiles={form.sessionProfiles}
        rules={form.rules}
        policyDefaultAction={form.defaultAction}
        disabled={disabled}
        issueLocations={profileLocations}
        onChange={(profiles) => { onChange({ ...form, sessionProfiles: profiles }) }}
      />
    </div>
  )
}
