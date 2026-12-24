/** Editor for one policy rule: id, action, match selectors and ask-rule grant bounds. */

import { useId, useState, type ReactElement } from 'react'
import type { Action, AgentSelector, GrantScope, PolicyEffect } from '../../core/index.ts'
import type { GrantFormState, PolicyIssueLocation, RuleFormState } from '../policy-form.ts'
import {
  DSH_TOOL_SUGGESTIONS,
  GRANT_TTL_PRESETS,
  POLICY_EFFECT_CHOICES,
  actionLabel,
  changeRuleAction,
  composeAgentSelectors,
  effectLabel,
  formatTtl,
  scopeLabel,
  splitAgentSelectors,
  toggleAgentSelector,
  withRuleGrant,
  type Translate,
} from '../model.ts'

const RULE_ACTIONS: readonly Action[] = ['allow', 'ask', 'deny']
const GRANT_SCOPES: readonly GrantScope[] = ['call', 'rule']

function splitLines(value: string): string[] {
  return value.replace(/\r\n?/g, '\n').split('\n')
}

function toggleListValue<T extends string>(
  values: readonly T[],
  value: T,
  checked: boolean,
): readonly T[] {
  if (checked) return values.includes(value) ? values : [...values, value]
  return values.filter(item => item !== value)
}

function setGrantMaxTtl(grant: GrantFormState, maxTtl: string | undefined): GrantFormState {
  return {
    ttl: grant.ttl,
    ...(maxTtl === undefined ? {} : { maxTtl }),
    maxUses: grant.maxUses,
    subagents: grant.subagents,
    ...(grant.agents === undefined ? {} : { agents: grant.agents }),
    scopes: grant.scopes,
  }
}

function setGrantAgents(grant: GrantFormState, agents: readonly AgentSelector[]): GrantFormState {
  return {
    ttl: grant.ttl,
    ...(grant.maxTtl === undefined ? {} : { maxTtl: grant.maxTtl }),
    maxUses: grant.maxUses,
    subagents: grant.subagents,
    ...(agents.length === 0 ? {} : { agents }),
    scopes: grant.scopes,
  }
}

function AgentSelectorField(props: {
  readonly t: Translate
  readonly idPrefix: string
  readonly label: string
  readonly hint?: string
  readonly agents: readonly AgentSelector[]
  readonly disabled: boolean
  readonly invalid: boolean
  readonly groupAttr: string
  readonly presetsAttr: string
  readonly onChange: (agents: readonly AgentSelector[]) => void
}): ReactElement {
  const { t, idPrefix, label, hint, agents, disabled, invalid, groupAttr, presetsAttr, onChange } = props
  const parts = splitAgentSelectors(agents)
  const groupId = `${idPrefix}-group`
  const presetsId = `${idPrefix}-presets`
  return (
    <div className="ag-field">
      <span id={groupId} className="ag-field-label">{label}</span>
      {hint === undefined ? null : <div className="ag-field-hint">{hint}</div>}
      <div
        className={`ag-checkbox-group${invalid ? ' ag-checkbox-group--invalid' : ''}`}
        role="group"
        aria-labelledby={groupId}
        data-access-grants={groupAttr}
      >
        <label className="ag-checkbox">
          <input
            type="checkbox"
            checked={parts.main}
            disabled={disabled}
            data-agent="main"
            onChange={(event) => { onChange(toggleAgentSelector(agents, 'main', event.target.checked)) }}
          />
          <span>{t('agent.main')}</span>
        </label>
        <label className="ag-checkbox">
          <input
            type="checkbox"
            checked={parts.subagent}
            disabled={disabled}
            data-agent="subagent"
            onChange={(event) => { onChange(toggleAgentSelector(agents, 'subagent', event.target.checked)) }}
          />
          <span>{t('agent.subagent')}</span>
        </label>
      </div>
      <label className="ag-field-label" htmlFor={presetsId}>{t('rule.match.agentsPresets')}</label>
      <textarea
        id={presetsId}
        className={`ag-textarea ag-textarea--sm${invalid ? ' ag-textarea--invalid' : ''}`}
        data-access-grants={presetsAttr}
        spellCheck={false}
        value={parts.other.join('\n')}
        disabled={disabled}
        aria-invalid={invalid || undefined}
        onChange={(event) => {
          onChange(composeAgentSelectors(parts.main, parts.subagent, event.target.value))
        }}
      />
      <div className="ag-field-hint">{t('rule.match.agentsPresetsHint')}</div>
    </div>
  )
}

function GrantEditor(props: {
  readonly t: Translate
  readonly grant: GrantFormState
  readonly disabled: boolean
  readonly fieldInvalid: (field: string) => boolean
  readonly onChange: (grant: GrantFormState) => void
}): ReactElement {
  const { t, grant, disabled, fieldInvalid, onChange } = props
  const baseId = useId()
  const [customTtl, setCustomTtl] = useState('')
  const ttlInvalid = fieldInvalid('grant.ttl')

  const addCustomTtl = (): void => {
    const value = customTtl.trim()
    if (value.length === 0) return
    onChange({
      ...grant,
      ttl: grant.ttl.includes(value) ? grant.ttl : [...grant.ttl, value],
    })
    setCustomTtl('')
  }

  return (
    <div className="ag-form">
      <div className={`ag-field${ttlInvalid ? ' ag-field--invalid' : ''}`}>
        <span id={`${baseId}-ttl-label`} className="ag-field-label">{t('rule.grant.ttl')}</span>
        <div
          className="ag-suggestion-group"
          role="group"
          aria-labelledby={`${baseId}-ttl-label`}
          aria-invalid={ttlInvalid || undefined}
        >
          <span className="ag-field-hint">{t('rule.grant.ttlPresets')}</span>
          {GRANT_TTL_PRESETS.map((preset) => {
            const checked = grant.ttl.includes(preset)
            return (
              <label key={preset} className="ag-checkbox">
                <input
                  type="checkbox"
                  checked={checked}
                  disabled={disabled}
                  data-access-grants="grant-ttl-preset"
                  data-ttl={preset}
                  onChange={(event) => {
                    onChange({ ...grant, ttl: toggleListValue(grant.ttl, preset, event.target.checked) })
                  }}
                />
                <span>{formatTtl(preset, t)}</span>
              </label>
            )
          })}
        </div>
        {grant.ttl.length === 0 ? null : (
          <div className="ag-ttl-list" data-access-grants="grant-ttl-list">
            {grant.ttl.map((ttl, index) => (
              <span key={`${ttl}:${String(index)}`} className="ag-chip-item">
                <span title={ttl}>{formatTtl(ttl, t)}</span>
                <button
                  type="button"
                  className="ag-chip-remove"
                  disabled={disabled}
                  aria-label={t('rule.grant.ttlRemove', { ttl })}
                  data-access-grants="grant-ttl-remove"
                  onClick={() => {
                    onChange({ ...grant, ttl: grant.ttl.filter((_, itemIndex) => itemIndex !== index) })
                  }}
                >
                  ✕
                </button>
              </span>
            ))}
          </div>
        )}
        <div className="ag-row">
          <label className="ag-field-label" htmlFor={`${baseId}-ttl-custom`}>
            {t('rule.grant.ttlCustom')}
          </label>
          <input
            id={`${baseId}-ttl-custom`}
            className={`ag-input${ttlInvalid ? ' ag-input--invalid' : ''}`}
            data-access-grants="grant-ttl-input"
            placeholder={t('rule.grant.ttlCustomPlaceholder')}
            value={customTtl}
            disabled={disabled}
            aria-invalid={ttlInvalid || undefined}
            onChange={(event) => { setCustomTtl(event.target.value) }}
            onKeyDown={(event) => {
              if (event.key !== 'Enter') return
              event.preventDefault()
              addCustomTtl()
            }}
          />
          <button
            type="button"
            className="ag-btn ag-btn--sm"
            disabled={disabled || customTtl.trim().length === 0}
            data-access-grants="grant-ttl-add"
            onClick={addCustomTtl}
          >
            {t('rule.grant.ttlAdd')}
          </button>
        </div>
      </div>

      <div className="ag-grid-2">
        <label className="ag-field" htmlFor={`${baseId}-max-ttl`}>
          <span className="ag-field-label">{t('rule.grant.maxTtl')}</span>
          <input
            id={`${baseId}-max-ttl`}
            className={`ag-input${fieldInvalid('grant.maxTtl') ? ' ag-input--invalid' : ''}`}
            data-access-grants="grant-max-ttl"
            placeholder="1h"
            value={grant.maxTtl ?? ''}
            disabled={disabled}
            aria-invalid={fieldInvalid('grant.maxTtl') || undefined}
            onChange={(event) => {
              const value = event.target.value
              onChange(setGrantMaxTtl(grant, value.length === 0 ? undefined : value))
            }}
          />
          <span className="ag-field-hint">{t('rule.grant.maxTtlHint')}</span>
        </label>
        <label className="ag-field" htmlFor={`${baseId}-max-uses`}>
          <span className="ag-field-label">{t('rule.grant.maxUses')}</span>
          <input
            id={`${baseId}-max-uses`}
            type="number"
            min={1}
            max={1_000_000}
            step={1}
            className={`ag-input${fieldInvalid('grant.maxUses') ? ' ag-input--invalid' : ''}`}
            data-access-grants="grant-max-uses"
            value={grant.maxUses}
            disabled={disabled}
            aria-invalid={fieldInvalid('grant.maxUses') || undefined}
            onChange={(event) => {
              const parsed = Number(event.target.value)
              onChange({ ...grant, maxUses: Number.isFinite(parsed) ? parsed : 0 })
            }}
          />
          <span className="ag-field-hint">{t('rule.grant.maxUsesHint')}</span>
        </label>
      </div>

      <label className="ag-checkbox">
        <input
          type="checkbox"
          checked={grant.subagents}
          disabled={disabled}
          data-access-grants="grant-subagents"
          onChange={(event) => { onChange({ ...grant, subagents: event.target.checked }) }}
        />
        <span>{t('rule.grant.subagents')}</span>
      </label>

      <div className={`ag-field${fieldInvalid('grant.scopes') ? ' ag-field--invalid' : ''}`}>
        <span id={`${baseId}-scopes`} className="ag-field-label">{t('rule.grant.scopes')}</span>
        <div
          className={`ag-checkbox-group${fieldInvalid('grant.scopes') ? ' ag-checkbox-group--invalid' : ''}`}
          role="group"
          aria-labelledby={`${baseId}-scopes`}
          data-access-grants="grant-scopes"
        >
          {GRANT_SCOPES.map(scope => (
            <label key={scope} className="ag-checkbox">
              <input
                type="checkbox"
                checked={grant.scopes.includes(scope)}
                disabled={disabled}
                data-scope={scope}
                onChange={(event) => {
                  onChange({ ...grant, scopes: toggleListValue(grant.scopes, scope, event.target.checked) })
                }}
              />
              <span>{scopeLabel(scope, t)}</span>
            </label>
          ))}
        </div>
      </div>

      <AgentSelectorField
        t={t}
        idPrefix={`${baseId}-grant-agents`}
        label={t('rule.grant.agents')}
        hint={t('rule.grant.agentsHint')}
        agents={grant.agents ?? []}
        disabled={disabled}
        invalid={fieldInvalid('grant.agents')}
        groupAttr="grant-agents"
        presetsAttr="grant-agent-presets"
        onChange={(agents) => { onChange(setGrantAgents(grant, agents)) }}
      />
    </div>
  )
}

export interface RuleEditorProps {
  readonly t: Translate
  readonly rule: RuleFormState
  readonly issueLocations: readonly PolicyIssueLocation[]
  readonly disabled: boolean
  readonly onChange: (rule: RuleFormState) => void
  readonly onDone: () => void
}

export function RuleEditor(props: RuleEditorProps): ReactElement {
  const { t, rule, issueLocations, disabled, onChange, onDone } = props
  const baseId = useId()
  const fieldInvalid = (field: string): boolean => issueLocations.some(location => location.field === field)
  const matchInvalid = fieldInvalid('match')
    || fieldInvalid('match.tools')
    || fieldInvalid('match.effects')
    || fieldInvalid('match.paths')
    || fieldInvalid('match.agents')
  const grantInvalid = fieldInvalid('grant')
    || fieldInvalid('grant.ttl')
    || fieldInvalid('grant.maxTtl')
    || fieldInvalid('grant.maxUses')
    || fieldInvalid('grant.subagents')
    || fieldInvalid('grant.agents')
    || fieldInvalid('grant.scopes')
  const hasAnyIssue = issueLocations.length > 0
  const hasSelector = rule.match.tools.some(value => value.trim().length > 0)
    || rule.match.effects.length > 0
    || rule.match.paths.some(value => value.trim().length > 0)
    || rule.match.agents.some(value => value.trim().length > 0)

  const updateMatch = (patch: Partial<RuleFormState['match']>): void => {
    onChange({ ...rule, match: { ...rule.match, ...patch } })
  }

  const updateGrant = (grant: GrantFormState): void => {
    onChange({ ...rule, grant })
  }

  return (
    <section
      className={`ag-rule-card ag-rule-editor${hasAnyIssue ? ' ag-rule-card--invalid' : ''}`}
      data-access-grants="rule-editor"
      aria-label={t('rule.editor.title', { id: rule.id || '—' })}
    >
      <h4 className="ag-section-title" style={{ margin: 0 }}>
        {t('rule.editor.title', { id: rule.id || '—' })}
      </h4>
      <div className="ag-grid-2">
        <label className="ag-field" htmlFor={`${baseId}-id`}>
          <span className="ag-field-label">{t('rule.id')}</span>
          <input
            id={`${baseId}-id`}
            className={`ag-input${fieldInvalid('id') ? ' ag-input--invalid' : ''}`}
            data-access-grants="rule-id"
            value={rule.id}
            disabled={disabled}
            spellCheck={false}
            aria-invalid={fieldInvalid('id') || undefined}
            onChange={(event) => { onChange({ ...rule, id: event.target.value }) }}
          />
        </label>
        <label className="ag-field" htmlFor={`${baseId}-action`}>
          <span className="ag-field-label">{t('rule.action')}</span>
          <select
            id={`${baseId}-action`}
            className={`ag-select${fieldInvalid('action') ? ' ag-select--invalid' : ''}`}
            data-access-grants="rule-action"
            value={rule.action}
            disabled={disabled}
            aria-invalid={fieldInvalid('action') || undefined}
            onChange={(event) => { onChange(changeRuleAction(rule, event.target.value as Action)) }}
          >
            {RULE_ACTIONS.map(action => (
              <option key={action} value={action}>{actionLabel(action, t)}</option>
            ))}
          </select>
        </label>
      </div>

      <fieldset className={`ag-fieldset${matchInvalid ? ' ag-fieldset--invalid' : ''}`}>
        <legend>{t('rule.match')}</legend>

        <div className="ag-field">
          <label className="ag-field-label" htmlFor={`${baseId}-tools`}>{t('rule.match.tools')}</label>
          <textarea
            id={`${baseId}-tools`}
            className={`ag-textarea ag-textarea--sm${fieldInvalid('match.tools') ? ' ag-textarea--invalid' : ''}`}
            data-access-grants="rule-tools"
            spellCheck={false}
            value={rule.match.tools.join('\n')}
            disabled={disabled}
            aria-invalid={fieldInvalid('match.tools') || undefined}
            onChange={(event) => { updateMatch({ tools: splitLines(event.target.value) }) }}
          />
          <div className="ag-field-hint">{t('rule.match.toolsHint')}</div>
          <div className="ag-field-hint">{t('rule.match.toolSuggestions')}</div>
          <div
            className="ag-suggestion-group"
            role="group"
            aria-label={t('rule.match.toolSuggestions')}
          >
            {DSH_TOOL_SUGGESTIONS.map(tool => {
              const active = rule.match.tools.some(value => value.trim() === tool)
              return (
                <button
                  key={tool}
                  type="button"
                  className={`ag-suggestion${active ? ' ag-suggestion--active' : ''}`}
                  aria-pressed={active}
                  data-access-grants="rule-tool-suggestion"
                  data-tool={tool}
                  disabled={disabled}
                  onClick={() => {
                    const tools = active
                      ? rule.match.tools.filter(value => value.trim() !== tool)
                      : [...rule.match.tools.filter(value => value.trim().length > 0), tool]
                    updateMatch({ tools })
                  }}
                >
                  {tool}
                </button>
              )
            })}
          </div>
        </div>

        <div className="ag-field">
          <span id={`${baseId}-effects-label`} className="ag-field-label">{t('rule.match.effects')}</span>
          <div
            className={`ag-checkbox-group${fieldInvalid('match.effects') ? ' ag-checkbox-group--invalid' : ''}`}
            role="group"
            aria-labelledby={`${baseId}-effects-label`}
            data-access-grants="rule-effects"
          >
            {POLICY_EFFECT_CHOICES.map(effect => (
              <label key={effect} className="ag-checkbox">
                <input
                  type="checkbox"
                  checked={rule.match.effects.includes(effect)}
                  disabled={disabled}
                  data-effect={effect}
                  onChange={(event) => {
                    updateMatch({ effects: toggleListValue<PolicyEffect>(rule.match.effects, effect, event.target.checked) })
                  }}
                />
                <span>{effectLabel(effect, t)}</span>
              </label>
            ))}
          </div>
        </div>

        <div className="ag-field">
          <label className="ag-field-label" htmlFor={`${baseId}-paths`}>{t('rule.match.paths')}</label>
          <textarea
            id={`${baseId}-paths`}
            className={`ag-textarea ag-textarea--sm${fieldInvalid('match.paths') ? ' ag-textarea--invalid' : ''}`}
            data-access-grants="rule-paths"
            spellCheck={false}
            placeholder="src/**"
            value={rule.match.paths.join('\n')}
            disabled={disabled}
            aria-invalid={fieldInvalid('match.paths') || undefined}
            onChange={(event) => { updateMatch({ paths: splitLines(event.target.value) }) }}
          />
          <div className="ag-field-hint">{t('rule.match.pathsHint')}</div>
        </div>

        <AgentSelectorField
          t={t}
          idPrefix={`${baseId}-match-agents`}
          label={t('rule.match.agents')}
          agents={rule.match.agents}
          disabled={disabled}
          invalid={fieldInvalid('match.agents')}
          groupAttr="rule-agents"
          presetsAttr="rule-agent-presets"
          onChange={(agents) => { updateMatch({ agents }) }}
        />
        {hasSelector ? null : <div className="ag-field-warn">{t('rule.match.emptyHint')}</div>}
      </fieldset>

      {rule.action === 'ask'
        ? (
          <fieldset
            className={`ag-fieldset${grantInvalid ? ' ag-fieldset--invalid' : ''}`}
            data-access-grants="grant-section"
          >
            <legend>{t('rule.grant')}</legend>
            <label className="ag-checkbox">
              <input
                type="checkbox"
                checked={rule.grant !== undefined}
                disabled={disabled}
                data-access-grants="grant-enabled"
                onChange={(event) => { onChange(withRuleGrant(rule, event.target.checked)) }}
              />
              <span>{t('rule.grant.enable')}</span>
            </label>
            {rule.grant === undefined
              ? <div className="ag-field-hint">{t('rule.grant.hint')}</div>
              : (
                <GrantEditor
                  t={t}
                  grant={rule.grant}
                  disabled={disabled}
                  fieldInvalid={fieldInvalid}
                  onChange={updateGrant}
                />
              )}
          </fieldset>
        )
        : null}

      <div className="ag-form-actions">
        <button
          type="button"
          className="ag-btn ag-btn--sm"
          disabled={disabled}
          data-access-grants="rule-done"
          onClick={onDone}
        >
          {t('common.done')}
        </button>
      </div>
    </section>
  )
}
