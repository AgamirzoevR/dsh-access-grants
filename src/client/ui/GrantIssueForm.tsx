/**
 * Explicit administrative grant issuance form. It only offers ask rules with
 * grant bounds and delegates the mutation to the owner-only issueGrant Remote;
 * the host validates bounds, capability, policy hash and audit.
 */

import { useEffect, useId, useMemo, useState, type ReactElement } from 'react'
import type { Policy, PolicyRule, ToolEffect, ValidationIssue } from '../../core/index.ts'
import type { AccessGrantsClient } from '../store.ts'
import {
  DSH_TOOL_SUGGESTIONS,
  effectLabel,
  errorText,
  formatTtl,
  scopeLabel,
  type Translate,
} from '../model.ts'
import {
  GRANT_EFFECT_CHOICES,
  buildGrantIssueRequest,
  defaultGrantIssueDraft,
  grantRuleChoices,
  grantableRules,
  type GrantIssueDraft,
  type GrantIssueValidationCode,
} from '../grant-form.ts'
import { Alert, IssueList } from './common.tsx'

export interface GrantIssueFormProps {
  readonly t: Translate
  readonly client: AccessGrantsClient
  readonly sessionId: string
  readonly policy: Policy | null
  readonly surface: 'panel' | 'settings'
  readonly disabled?: boolean
  readonly onIssued?: () => void
}

function ruleSignature(rule: PolicyRule): string {
  return JSON.stringify([rule.id, rule.action, rule.grant, rule.match])
}

export function GrantIssueForm(props: GrantIssueFormProps): ReactElement {
  const { t, client, sessionId, policy, surface, disabled, onIssued } = props
  const baseId = useId()
  const rules = useMemo(() => grantableRules(policy), [policy])
  const [ruleId, setRuleId] = useState<string>(() => rules[0]?.id ?? '')
  const selectedRule = rules.find(rule => rule.id === ruleId) ?? null
  const choices = selectedRule === null ? null : grantRuleChoices(selectedRule)
  const signature = selectedRule === null ? '' : ruleSignature(selectedRule)
  const [lastSignature, setLastSignature] = useState(signature)
  const [draft, setDraft] = useState<GrantIssueDraft | null>(() => {
    const first = rules[0]
    return first === undefined ? null : defaultGrantIssueDraft(first)
  })
  const [busy, setBusy] = useState(false)
  const [validationError, setValidationError] = useState<{
    readonly code: GrantIssueValidationCode
    readonly line?: number
    readonly max?: number
  } | null>(null)
  const [hostError, setHostError] = useState<{ readonly code: string; readonly message: string } | null>(null)
  const [issues, setIssues] = useState<readonly ValidationIssue[]>([])
  const [success, setSuccess] = useState(false)

  useEffect(() => {
    setValidationError(null)
    setHostError(null)
    setIssues([])
    setSuccess(false)
  }, [sessionId])

  useEffect(() => {
    if (rules.length === 0) {
      if (ruleId !== '') setRuleId('')
      if (draft !== null) setDraft(null)
      if (lastSignature !== '') setLastSignature('')
      return
    }
    const current = rules.find(rule => rule.id === ruleId)
    if (current === undefined) {
      const first = rules[0]
      if (first !== undefined) {
        setRuleId(first.id)
        setDraft(defaultGrantIssueDraft(first))
        setLastSignature(ruleSignature(first))
      }
      return
    }
    const currentSignature = ruleSignature(current)
    if (currentSignature !== lastSignature) {
      setDraft(defaultGrantIssueDraft(current))
      setLastSignature(currentSignature)
    }
  }, [rules, ruleId, draft, lastSignature])

  const clearFeedback = (): void => {
    setValidationError(null)
    setHostError(null)
    setIssues([])
    setSuccess(false)
  }

  const changeRule = (nextRuleId: string): void => {
    const nextRule = rules.find(rule => rule.id === nextRuleId) ?? null
    setRuleId(nextRuleId)
    if (nextRule === null) {
      setDraft(null)
      setLastSignature('')
    } else {
      setDraft(defaultGrantIssueDraft(nextRule))
      setLastSignature(ruleSignature(nextRule))
    }
    clearFeedback()
  }

  const updateDraft = (patch: Partial<GrantIssueDraft>): void => {
    setDraft(previous => previous === null ? previous : { ...previous, ...patch })
    clearFeedback()
  }

  const submit = async (): Promise<void> => {
    if (busy || draft === null || selectedRule === null) return
    clearFeedback()
    const built = buildGrantIssueRequest(sessionId, draft, selectedRule)
    if (!built.ok) {
      setValidationError({
        code: built.code,
        ...(built.line === undefined ? {} : { line: built.line }),
        ...(built.max === undefined ? {} : { max: built.max }),
      })
      return
    }
    setBusy(true)
    try {
      const outcome = await client.issueGrant(built.request)
      if (!outcome.ok) {
        setHostError({ code: outcome.code, message: outcome.message })
        setIssues(Array.isArray(outcome.issues) ? outcome.issues as ValidationIssue[] : [])
        return
      }
      const defaults = defaultGrantIssueDraft(selectedRule)
      if (defaults !== null) setDraft(defaults)
      setLastSignature(ruleSignature(selectedRule))
      setSuccess(true)
      await client.refreshSession(sessionId)
      onIssued?.()
    } catch (error: unknown) {
      const record = typeof error === 'object' && error !== null
        ? error as { readonly code?: unknown; readonly message?: unknown }
        : undefined
      const code = typeof record?.code === 'string' ? record.code : 'request_failed'
      const message = error instanceof Error
        ? error.message
        : typeof record?.message === 'string'
          ? record.message
          : String(error)
      setHostError({ code, message })
    } finally {
      setBusy(false)
    }
  }

  const locked = disabled === true || busy
  const unavailable = locked
    || selectedRule === null
    || draft === null
    || choices === null
    || sessionId.trim().length === 0
  const validationMessage = validationError === null
    ? null
    : t(`grant.issue.error.${validationError.code}`, {
      line: validationError.line ?? 1,
      max: validationError.max ?? choices?.maxUses ?? 1,
    })

  return (
    <form
      className={`ag-grant-issue${unavailable ? ' ag-grant-issue--disabled' : ''}`}
      data-access-grants="grant-issue-form"
      data-grant-surface={surface}
      noValidate
      onSubmit={(event) => {
        event.preventDefault()
        void submit()
      }}
    >
      <div className="ag-section-title">{t('grant.issue.title')}</div>
      <div className="ag-field-hint">{t('grant.issue.hint')}</div>
      {selectedRule === null || draft === null || choices === null ? (
        <div className="ag-subtle" data-access-grants="grant-issue-no-rules">{t('grant.issue.noRules')}</div>
      ) : null}
      <div className="ag-field">
        <label className="ag-field-label" htmlFor={`${baseId}-rule`}>{t('grant.issue.rule')}</label>
        <select
          id={`${baseId}-rule`}
          className="ag-select"
          data-access-grants="grant-issue-rule"
          value={selectedRule?.id ?? ''}
          disabled={locked || rules.length === 0}
          onChange={(event) => { changeRule(event.target.value) }}
        >
          {selectedRule === null ? <option value="">{t('grant.issue.noRules')}</option> : null}
          {rules.map(rule => (
            <option key={rule.id} value={rule.id}>{rule.id}</option>
          ))}
        </select>
        {selectedRule !== null && choices !== null ? (
          <div className="ag-field-hint">
            {t('grant.issue.bounds', {
              ttl: choices.ttl.map(ttl => formatTtl(ttl, t)).join(', '),
              maxUses: choices.maxUses,
              scopes: choices.scopes.map(scope => scopeLabel(scope, t)).join(', '),
            })}
          </div>
        ) : null}
      </div>
      {selectedRule !== null && draft !== null && choices !== null ? (
        <>
          <div className="ag-grid-2">
            <div className="ag-field">
              <label className="ag-field-label" htmlFor={`${baseId}-ttl`}>{t('grant.issue.ttl')}</label>
              <select
                id={`${baseId}-ttl`}
                className="ag-select"
                data-access-grants="grant-issue-ttl"
                value={draft.ttl}
                disabled={locked}
                onChange={(event) => { updateDraft({ ttl: event.target.value }) }}
              >
                {choices.ttl.map(ttl => (
                  <option key={ttl} value={ttl}>{formatTtl(ttl, t)}</option>
                ))}
              </select>
            </div>
            <div className="ag-field">
              <label className="ag-field-label" htmlFor={`${baseId}-scope`}>{t('grant.issue.scope')}</label>
              <select
                id={`${baseId}-scope`}
                className="ag-select"
                data-access-grants="grant-issue-scope"
                value={draft.scope}
                disabled={locked}
                onChange={(event) => { updateDraft({ scope: event.target.value as GrantIssueDraft['scope'] }) }}
              >
                {choices.scopes.map(scope => (
                  <option key={scope} value={scope}>{scopeLabel(scope, t)}</option>
                ))}
              </select>
            </div>
            <div className="ag-field">
              <label className="ag-field-label" htmlFor={`${baseId}-max-uses`}>{t('grant.issue.maxUses')}</label>
              <input
                id={`${baseId}-max-uses`}
                className="ag-input"
                type="number"
                min={1}
                max={choices.maxUses}
                step={1}
                value={draft.maxUses}
                disabled={locked}
                data-access-grants="grant-issue-max-uses"
                onChange={(event) => { updateDraft({ maxUses: event.target.value }) }}
              />
              <div className="ag-field-hint">{t('grant.issue.maxUsesHint', { max: choices.maxUses })}</div>
            </div>
          </div>
          <fieldset className="ag-fieldset">
            <legend>{t('grant.issue.capability')}</legend>
            <div className="ag-grid-2">
              <div className="ag-field">
                <label className="ag-field-label" htmlFor={`${baseId}-tool`}>{t('grant.issue.tool')}</label>
                <input
                  id={`${baseId}-tool`}
                  className="ag-input"
                  type="text"
                  list={`${baseId}-tool-list`}
                  spellCheck={false}
                  value={draft.tool}
                  disabled={locked}
                  data-access-grants="grant-issue-tool"
                  onChange={(event) => { updateDraft({ tool: event.target.value }) }}
                />
                <datalist id={`${baseId}-tool-list`}>
                  {DSH_TOOL_SUGGESTIONS.map(tool => <option key={tool} value={tool} />)}
                </datalist>
                <div className="ag-field-hint">{t('grant.issue.toolHint')}</div>
              </div>
              <div className="ag-field">
                <label className="ag-field-label" htmlFor={`${baseId}-effect`}>{t('grant.issue.effect')}</label>
                <select
                  id={`${baseId}-effect`}
                  className="ag-select"
                  data-access-grants="grant-issue-effect"
                  value={draft.effect}
                  disabled={locked}
                  onChange={(event) => { updateDraft({ effect: event.target.value as ToolEffect }) }}
                >
                  {GRANT_EFFECT_CHOICES.map(effect => (
                    <option key={effect} value={effect}>{effectLabel(effect, t)}</option>
                  ))}
                </select>
              </div>
            </div>
            <div className="ag-field">
              <label className="ag-field-label" htmlFor={`${baseId}-paths`}>{t('grant.issue.paths')}</label>
              <textarea
                id={`${baseId}-paths`}
                className="ag-textarea ag-textarea--sm"
                spellCheck={false}
                value={draft.pathsText}
                disabled={locked}
                data-access-grants="grant-issue-paths"
                onChange={(event) => { updateDraft({ pathsText: event.target.value }) }}
              />
              <div className="ag-field-hint">{t('grant.issue.pathsHint')}</div>
            </div>
          </fieldset>
        </>
      ) : null}
      <div className="ag-form-actions">
        <button
          type="submit"
          className="ag-btn ag-btn--primary ag-btn--sm"
          disabled={unavailable}
          data-access-grants="grant-issue-submit"
        >
          {busy ? t('grant.issue.submitting') : t('grant.issue.submit')}
        </button>
      </div>
      {validationMessage === null ? null : <Alert kind="error">{validationMessage}</Alert>}
      {hostError === null ? null : <Alert kind="error">{errorText(hostError, t)}</Alert>}
      <IssueList issues={issues} t={t} />
      {success ? <Alert kind="ok">{t('grant.issue.success')}</Alert> : null}
    </form>
  )
}
