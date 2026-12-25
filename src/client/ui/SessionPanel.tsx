/** Dropdown session panel: active grants, revocation and session settings. */

import { useMemo, useState, type ReactElement } from 'react'
import type { Action, Policy, SessionSettings, ValidationIssue } from '../../core/index.ts'
import type { AccessGrantsClient, ActionOutcome, SessionState } from '../store.ts'
import {
  actionLabel,
  actorLabel,
  buildSessionSettingsUpdate,
  effectLabel,
  errorText,
  formatDateTime,
  formatRemaining,
  formatTtl,
  grantRemainingUses,
  localizePolicyError,
  profileDisplayTitle,
  ruleActionChoices,
  scopeLabel,
  settingsDraftFrom,
  sourceLabel,
  statusLabel,
  summarizeGrants,
  type GrantView,
  type SettingsDraft,
  type Translate,
} from '../model.ts'
import { Alert, IssueList } from './common.tsx'
import { GrantIssueForm } from './GrantIssueForm.tsx'

function GrantCard(props: {
  readonly grant: GrantView
  readonly t: Translate
  readonly locale: 'en' | 'ru'
  readonly now: number
  readonly busy: boolean
  readonly onRevoke: (grant: GrantView) => void
}): ReactElement {
  const { grant, t, locale, now, busy, onRevoke } = props
  const paths = grant.capability.paths.length === 0 ? t('grant.noPaths') : grant.capability.paths.join(', ')
  return (
    <article className="ag-grant" data-access-grants="grant" data-grant-id={grant.id}>
      <div className="ag-grant-head">
        <span className="ag-grant-title">{grant.ruleId}</span>
        <span className="ag-badge ag-badge--ok">{statusLabel(grant.status, t)}</span>
      </div>
      <div className="ag-meta-grid">
        <span className="ag-meta-label">{t('grant.capability')}</span>
        <span>
          {grant.capability.tool} ({effectLabel(grant.capability.effect, t)})
        </span>
        <span className="ag-meta-label">{t('grant.paths')}</span>
        <span className="ag-paths">{paths}</span>
        <span className="ag-meta-label">{t('grant.scope')}</span>
        <span>{scopeLabel(grant.scope, t)}</span>
        <span className="ag-meta-label">{t('grant.ttl')}</span>
        <span>{formatTtl(grant.ttl, t)}</span>
        <span className="ag-meta-label">{t('grant.expires')}</span>
        <span>
          {grant.expiresAt === null
            ? formatTtl('session', t)
            : `${formatDateTime(grant.expiresAt, locale)} · ${formatRemaining(grant.expiresAt, now, t)}`}
        </span>
        <span className="ag-meta-label">{t('grant.remaining')}</span>
        <span>{t('grant.remainingUses', { remaining: grantRemainingUses(grant), max: grant.maxUses })}</span>
        <span className="ag-meta-label">{t('grant.source')}</span>
        <span>
          {sourceLabel(grant.source, t)} ·{' '}
          {t('grant.issuedBy', { actor: actorLabel(grant.issuedBy, t), time: formatDateTime(grant.issuedAt, locale) })}
        </span>
      </div>
      <div className="ag-row">
        <button
          type="button"
          className="ag-btn ag-btn--danger ag-btn--sm"
          disabled={busy}
          aria-label={t('grant.revokeAria', { id: grant.id })}
          data-access-grants="revoke-grant"
          onClick={() => { onRevoke(grant) }}
        >
          {busy ? t('panel.revoking') : t('panel.revoke')}
        </button>
      </div>
    </article>
  )
}

function SessionSettingsEditor(props: {
  readonly client: AccessGrantsClient
  readonly sessionId: string
  readonly policy: Policy
  readonly settings: SessionSettings | null
  readonly locale: 'en' | 'ru'
  readonly t: Translate
  readonly message: 'saved' | 'cleared' | null
  readonly onChanged: (outcome: 'saved' | 'cleared') => void
}): ReactElement {
  const { client, sessionId, policy, settings, locale, t, message, onChanged } = props
  const [draft, setDraft] = useState<SettingsDraft>(() => settingsDraftFrom(settings, policy))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<{ readonly code: string; readonly message: string } | null>(null)
  const [issues, setIssues] = useState<readonly ValidationIssue[]>([])

  const save = async (next: SettingsDraft): Promise<void> => {
    setBusy(true)
    setError(null)
    setIssues([])
    try {
      const update = buildSessionSettingsUpdate(sessionId, next, policy)
      const result: ActionOutcome = await client.setSessionSettings(sessionId, update.settings)
      if (!result.ok) {
        setError({ code: result.code, message: result.message })
        setIssues(Array.isArray(result.issues) ? result.issues as ValidationIssue[] : [])
        return
      }
      onChanged(update.settings === null ? 'cleared' : 'saved')
    } finally {
      setBusy(false)
    }
  }

  const setTightening = (ruleId: string, value: string): void => {
    const tightenings: Record<string, Action | ''> = { ...draft.tightenings }
    if (value === '') delete tightenings[ruleId]
    else tightenings[ruleId] = value as Action
    setDraft({ ...draft, tightenings })
  }

  return (
    <div className="ag-stack" data-access-grants="session-settings">
      <div className="ag-row">
        <label className="ag-row" htmlFor={`ag-profile-${sessionId}`}>
          <span className="ag-meta-label">{t('panel.settings.profile')}</span>
          <select
            id={`ag-profile-${sessionId}`}
            className="ag-select"
            value={draft.profileId}
            disabled={busy}
            onChange={(event) => { setDraft({ ...draft, profileId: event.target.value }) }}
          >
            <option value="">{t('panel.settings.profileDefault')}</option>
            {policy.sessionProfiles.map(profile => (
              <option key={profile.id} value={profile.id}>
                {profileDisplayTitle(profile, locale)}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="ag-section-title">{t('panel.settings.tightenings')}</div>
      {policy.rules.length === 0
        ? <div className="ag-subtle">{t('panel.settings.noRules')}</div>
        : (
          <div className="ag-stack">
            {policy.rules.map((rule) => {
              const value = draft.tightenings[rule.id] ?? ''
              const choices = ruleActionChoices(rule.action).filter(action => action !== rule.action)
              return (
                <div key={rule.id} className="ag-row ag-row--between">
                  <span className="ag-code" title={rule.id}>{rule.id}</span>
                  <span className="ag-subtle">
                    {t('panel.settings.ruleAction', { action: actionLabel(rule.action, t) })}
                  </span>
                  <select
                    className="ag-select"
                    aria-label={`${rule.id}: ${t('panel.settings.tightenings')}`}
                    value={value}
                    disabled={busy}
                    onChange={(event) => { setTightening(rule.id, event.target.value) }}
                  >
                    <option value="">{t('panel.settings.inherit')}</option>
                    {choices.map(action => (
                      <option key={action} value={action}>{actionLabel(action, t)}</option>
                    ))}
                  </select>
                </div>
              )
            })}
          </div>
        )}
      <div className="ag-row">
        <button
          type="button"
          className="ag-btn ag-btn--primary ag-btn--sm"
          disabled={busy}
          data-access-grants="save-session-settings"
          onClick={() => { void save(draft) }}
        >
          {busy ? t('panel.settings.saving') : t('panel.settings.save')}
        </button>
        <button
          type="button"
          className="ag-btn ag-btn--sm"
          disabled={busy}
          data-access-grants="clear-session-settings"
          onClick={() => { void save({ profileId: '', tightenings: {} }) }}
        >
          {t('panel.settings.clear')}
        </button>
      </div>
      {message === null
        ? null
        : <Alert kind="ok">{t(message === 'cleared' ? 'panel.settings.cleared' : 'panel.settings.saved')}</Alert>}
      {error === null ? null : <Alert kind="error">{errorText(error, t)}</Alert>}
      <IssueList issues={issues} t={t} />
    </div>
  )
}

export interface SessionPanelProps {
  readonly t: Translate
  readonly sessionId: string
  readonly client: AccessGrantsClient
  readonly state: SessionState
  readonly locale: 'en' | 'ru'
  readonly now: number
  readonly onClose: () => void
  readonly onOpenSettings: () => void
}

export function SessionPanel(props: SessionPanelProps): ReactElement {
  const { t, sessionId, client, state, locale, now, onClose, onOpenSettings } = props
  const snapshot = state.snapshot
  const [busyGrantId, setBusyGrantId] = useState<string | null>(null)
  const [revokingAll, setRevokingAll] = useState(false)
  const [actionError, setActionError] = useState<{ readonly code: string; readonly message: string } | null>(null)
  const [settingsMessage, setSettingsMessage] = useState<'saved' | 'cleared' | null>(null)

  const summary = useMemo(
    () => summarizeGrants(snapshot?.grants ?? [], now),
    [snapshot, now],
  )
  const policy = snapshot?.policy.policy ?? null
  const settingsKey = `${snapshot?.policy.hash ?? 'no-policy'}:${JSON.stringify(snapshot?.settings ?? null)}`

  const revoke = async (grant: GrantView): Promise<void> => {
    setBusyGrantId(grant.id)
    setActionError(null)
    try {
      const result = await client.revokeGrant(sessionId, grant.id)
      if (!result.ok) setActionError({ code: result.code, message: result.message })
    } finally {
      setBusyGrantId(null)
    }
  }

  const revokeAll = async (): Promise<void> => {
    setRevokingAll(true)
    setActionError(null)
    try {
      const result = await client.revokeAll(sessionId)
      if (!result.ok) setActionError({ code: result.code, message: result.message })
    } finally {
      setRevokingAll(false)
    }
  }

  return (
    <>
      <div className="ag-panel-header">
        <div>
          <h2 className="ag-panel-title">{t('panel.title')}</h2>
          <div className="ag-subtle">{t('panel.subtitle')}</div>
        </div>
        <button
          type="button"
          className="ag-btn ag-btn--ghost ag-btn--sm"
          aria-label={t('common.close')}
          onClick={onClose}
        >
          ✕
        </button>
      </div>

      {snapshot !== null && !snapshot.policy.ok
        ? (
          <Alert kind="warn">
            <div>{t('panel.policyUnavailable')}</div>
            {snapshot.policy.error === null ? null : (
              <div className="ag-code">{localizePolicyError(snapshot.policy.error, t)}</div>
            )}
          </Alert>
        )
        : null}
      {snapshot !== null && snapshot.policy.ok && (snapshot.errors.policy ?? snapshot.policy.error) !== null
        ? (
          <Alert kind="warn">
            <div>{t('panel.policyError')}</div>
            <div className="ag-code">
              {localizePolicyError((snapshot.errors.policy ?? snapshot.policy.error) as NonNullable<typeof snapshot.errors.policy>, t)}
            </div>
          </Alert>
        )
        : null}
      {snapshot?.errors.storage != null
        ? <Alert kind="error">{errorText(snapshot.errors.storage, t)}</Alert>
        : null}
      {snapshot?.errors.audit != null
        ? <Alert kind="error">{snapshot.errors.audit}</Alert>
        : null}
      {state.error !== null
        ? <Alert kind="error">{t('panel.error', { message: state.error.message })}</Alert>
        : null}
      {actionError !== null ? <Alert kind="error">{errorText(actionError, t)}</Alert> : null}

      <div className="ag-section">
        <div className="ag-row ag-row--between">
          <h3 className="ag-section-title" style={{ margin: 0 }}>
            {t('panel.title')} · {summary.activeCount}
          </h3>
          <div className="ag-row">
            <button
              type="button"
              className="ag-btn ag-btn--sm"
              disabled={state.loading}
              data-access-grants="refresh-snapshot"
              onClick={() => { void client.refreshSession(sessionId) }}
            >
              {state.loading ? t('panel.reloading') : t('panel.refresh')}
            </button>
            <button
              type="button"
              className="ag-btn ag-btn--danger ag-btn--sm"
              disabled={summary.activeCount === 0 || revokingAll || busyGrantId !== null}
              data-access-grants="revoke-all"
              onClick={() => { void revokeAll() }}
            >
              {revokingAll ? t('panel.revoking') : t('panel.revokeAll')}
            </button>
          </div>
        </div>
        {snapshot === null && state.loading ? <div className="ag-subtle">{t('panel.loading')}</div> : null}
        {snapshot !== null && summary.active.length === 0
          ? <div className="ag-subtle" data-access-grants="no-grants">{t('panel.none')}</div>
          : null}
        {summary.active.map(grant => (
          <GrantCard
            key={grant.id}
            grant={grant}
            t={t}
            locale={locale}
            now={now}
            busy={busyGrantId === grant.id || revokingAll}
            onRevoke={(item) => { void revoke(item) }}
          />
        ))}
      </div>

      {policy !== null
        ? (
          <div className="ag-section" data-access-grants="panel-grant-issue-section">
            <GrantIssueForm
              t={t}
              client={client}
              sessionId={sessionId}
              policy={policy}
              surface="panel"
            />
          </div>
        )
        : null}

      {policy !== null
        ? (
          <div className="ag-section">
            <h3 className="ag-section-title">{t('panel.settings.title')}</h3>
            <SessionSettingsEditor
              key={settingsKey}
              client={client}
              sessionId={sessionId}
              policy={policy}
              settings={snapshot?.settings ?? null}
              locale={locale}
              t={t}
              message={settingsMessage}
              onChanged={(outcome) => {
                setSettingsMessage(outcome)
                void client.refreshSession(sessionId)
              }}
            />
          </div>
        )
        : null}

      <div className="ag-section">
        <button
          type="button"
          className="ag-link"
          data-access-grants="open-settings"
          onClick={onOpenSettings}
        >
          {t('panel.openSettings')} →
        </button>
      </div>
    </>
  )
}
