/** Settings → Access grants: policy editor, profiles, session grants and audit. */

import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type Dispatch,
  type ReactElement,
  type SetStateAction,
} from 'react'
import { isAction, type ValidationIssue } from '../../core/index.ts'
import {
  normalizeSessionOptions,
  type AccessGrantsClient,
  type SessionListSource,
  type SessionOption,
  type SessionSource,
  type SessionState,
} from '../store.ts'
import {
  actionLabel,
  actorLabel,
  auditDetailText,
  auditField,
  auditTypeLabel,
  effectLabel,
  errorText,
  formatDateTime,
  formatRemaining,
  formatTtl,
  grantIsActiveAt,
  grantRemainingUses,
  initialPolicyEditorState,
  localizePolicyError,
  scopeLabel,
  sourceLabel,
  statusLabel,
  type GrantView,
  type PolicyEditorMode,
  type PolicyHostErrorLike,
  type PolicyView,
  type Translate,
} from '../model.ts'
import { policyFormFromPolicy, policyJsonFromForm, type PolicyFormState } from '../policy-form.ts'
import { Alert, IssueList, useNow } from './common.tsx'
import { GrantIssueForm } from './GrantIssueForm.tsx'
import { PolicyBuilder } from './PolicyBuilder.tsx'

const NOOP_SUBSCRIBE = (): (() => void) => () => {}
const EMPTY_SESSION_STATE: SessionState = { snapshot: null, loading: false, error: null }
const EMPTY_SESSION_SOURCE: SessionSource = {
  getSnapshot: () => EMPTY_SESSION_STATE,
  subscribe: () => () => {},
}

type BusyKind = 'validate' | 'save' | 'reload' | null

type Notice =
  | { readonly kind: 'ok' | 'warn'; readonly key: string; readonly params?: Readonly<Record<string, unknown>> }
  | { readonly kind: 'error'; readonly error: unknown }

interface SessionListStateLike {
  readonly byId?: unknown
  readonly mainId?: unknown
  readonly selectedId?: unknown
}

type UseSessionsLike = (selector: (state: SessionListStateLike) => unknown) => unknown

export interface SettingsPageProps {
  readonly t: Translate
  readonly client: AccessGrantsClient
  readonly sessionList: SessionListSource
  readonly getLocale: () => 'en' | 'ru'
  /** Standard root-slot Session list hook supplied by ui-session in DSH. */
  readonly useSessions?: UseSessionsLike
}

function PolicyEditor(props: {
  readonly t: Translate
  readonly client: AccessGrantsClient
  readonly locale: 'en' | 'ru'
  readonly tenantId: string
  readonly policyView: PolicyView | null
  readonly setPolicyView: Dispatch<SetStateAction<PolicyView | null>>
  readonly mode: PolicyEditorMode
  readonly setMode: (mode: PolicyEditorMode) => void
  readonly form: PolicyFormState | null
  readonly setForm: Dispatch<SetStateAction<PolicyFormState | null>>
  readonly text: string
  readonly setText: (value: string) => void
  readonly baseline: string
  readonly setBaseline: (value: string) => void
  readonly firstRunDraft: boolean
  readonly setFirstRunDraft: (value: boolean) => void
  readonly loadError: unknown
}): ReactElement {
  const {
    t, client, locale, tenantId, policyView, setPolicyView, mode, setMode, form, setForm,
    text, setText, baseline, setBaseline, firstRunDraft, setFirstRunDraft, loadError,
  } = props
  const [busy, setBusy] = useState<BusyKind>(null)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [hostError, setHostError] = useState<PolicyHostErrorLike | null>(null)
  const [issues, setIssues] = useState<readonly ValidationIssue[]>([])
  const tabBaseId = useId()
  const dirty = text !== baseline
  const effectiveMode: PolicyEditorMode = mode === 'form' && form !== null ? 'form' : 'json'
  const textRef = useRef(text)
  textRef.current = text

  useEffect(() => {
    if (!dirty) return
    const handler = (event: BeforeUnloadEvent): void => {
      event.preventDefault()
      event.returnValue = ''
    }
    window.addEventListener('beforeunload', handler)
    return () => { window.removeEventListener('beforeunload', handler) }
  }, [dirty])

  const refreshPolicyView = useCallback(async (): Promise<void> => {
    try {
      const fresh = await client.fetchPolicy()
      setPolicyView(fresh)
    } catch {
      // Keep the last known policy view; the save/reload result remains authoritative.
    }
  }, [client, setPolicyView])

  const validate = async (): Promise<void> => {
    if (busy !== null) return
    setBusy('validate')
    setNotice(null)
    setHostError(null)
    setIssues([])
    try {
      const result = await client.validatePolicy(text)
      if (result.ok) {
        setPolicyView(prev => prev === null || prev.policy === null ? prev : { ...prev, error: null, errorAt: null })
        setNotice({ kind: 'ok', key: 'settings.policy.valid', params: { hash: result.hash } })
      } else {
        setHostError(result.error)
        setIssues(result.error.issues ?? [])
        setNotice({ kind: 'warn', key: 'settings.policy.oldActive' })
      }
    } catch (error: unknown) {
      setNotice({ kind: 'error', error })
    } finally {
      setBusy(null)
    }
  }

  const save = async (): Promise<void> => {
    if (busy !== null) return
    setBusy('save')
    setNotice(null)
    setHostError(null)
    setIssues([])
    try {
      const result = await client.savePolicy(text)
      if (result.ok) {
        setText(result.text)
        setBaseline(result.text)
        setNotice({ kind: 'ok', key: 'settings.policy.saved', params: { hash: result.hash } })
        if (result.policy !== null) {
          setFirstRunDraft(false)
          if (effectiveMode !== 'form') setForm(policyFormFromPolicy(result.policy))
        }
        await refreshPolicyView()
        client.notifyPolicyChanged()
      } else {
        setHostError(result.error)
        setIssues(result.error.issues ?? [])
        setNotice({ kind: 'warn', key: 'settings.policy.oldActive' })
      }
    } catch (error: unknown) {
      setNotice({ kind: 'error', error })
    } finally {
      setBusy(null)
    }
  }

  const reload = async (): Promise<void> => {
    if (busy !== null) return
    if (dirty && !window.confirm(t('settings.policy.confirmReload'))) return
    setBusy('reload')
    setNotice(null)
    setHostError(null)
    setIssues([])
    try {
      const result = await client.reloadPolicy()
      if (result.ok) {
        if (result.policy !== null) {
          const nextForm = policyFormFromPolicy(result.policy)
          const tenant = tenantId.trim().length > 0 ? tenantId : result.policy.tenantId
          const canonical = policyJsonFromForm(nextForm, tenant)
          setText(canonical)
          setBaseline(canonical)
          setForm(nextForm)
          setFirstRunDraft(false)
        } else {
          setText(result.text)
          setBaseline(result.text)
          setForm(null)
          setMode('json')
        }
        setNotice({ kind: 'ok', key: 'settings.policy.reloaded', params: { hash: result.hash } })
        await refreshPolicyView()
        client.notifyPolicyChanged()
      } else {
        setHostError(result.error)
        setIssues(result.error.issues ?? [])
        setNotice({ kind: 'warn', key: 'settings.policy.reloadFailed' })
        await refreshPolicyView()
      }
    } catch (error: unknown) {
      setNotice({ kind: 'error', error })
    } finally {
      setBusy(null)
    }
  }

  const applyForm = (next: PolicyFormState): void => {
    setForm(next)
    setText(policyJsonFromForm(next, tenantId.trim().length > 0 ? tenantId : next.tenantId))
    setNotice(null)
    setHostError(null)
    setIssues([])
  }

  const openJsonTab = (): void => {
    if (busy !== null || effectiveMode === 'json') return
    if (form !== null) {
      setText(policyJsonFromForm(form, tenantId.trim().length > 0 ? tenantId : form.tenantId))
    }
    setMode('json')
  }

  const openFormTab = async (): Promise<void> => {
    if (busy !== null || effectiveMode === 'form') return
    const requestedText = text
    setBusy('validate')
    setNotice(null)
    setHostError(null)
    setIssues([])
    try {
      const result = await client.validatePolicy(requestedText)
      if (textRef.current !== requestedText) return
      if (!result.ok) {
        setHostError(result.error)
        setIssues(result.error.issues ?? [])
        setNotice({ kind: 'warn', key: 'settings.policy.formRequiresValid' })
        return
      }
      if (result.policy === null) {
        setHostError({
          code: 'invalid_response',
          message: 'Validated policy response is missing the normalized policy',
        })
        setNotice({ kind: 'warn', key: 'settings.policy.formRequiresValid' })
        return
      }
      const nextForm = policyFormFromPolicy(result.policy)
      setForm(nextForm)
      setText(policyJsonFromForm(nextForm, tenantId.trim().length > 0 ? tenantId : nextForm.tenantId))
      setMode('form')
      setPolicyView(prev => prev === null || prev.policy === null ? prev : { ...prev, error: null, errorAt: null })
    } catch (error: unknown) {
      setNotice({ kind: 'error', error })
    } finally {
      setBusy(null)
    }
  }

  const currentError = hostError ?? policyView?.error ?? null
  const currentIssues = currentError === null ? [] : issues.length > 0 ? issues : (currentError.issues ?? [])
  const showNoPolicy = policyView !== null && policyView.policy === null && policyView.error === null
  return (
    <section className="ag-card" data-access-grants="policy-editor">
      <div className="ag-row ag-row--between">
        <h3>{t('settings.policy.title')}</h3>
        <div className="ag-row">
          <button
            type="button"
            className="ag-btn ag-btn--sm"
            disabled={busy !== null}
            data-access-grants="policy-validate"
            onClick={() => { void validate() }}
          >
            {busy === 'validate' ? t('settings.policy.validating') : t('settings.policy.validate')}
          </button>
          <button
            type="button"
            className="ag-btn ag-btn--primary ag-btn--sm"
            disabled={busy !== null}
            data-access-grants="policy-save"
            onClick={() => { void save() }}
          >
            {busy === 'save' ? t('settings.policy.saving') : t('settings.policy.save')}
          </button>
          <button
            type="button"
            className="ag-btn ag-btn--sm"
            disabled={busy !== null}
            data-access-grants="policy-reload"
            onClick={() => { void reload() }}
          >
            {busy === 'reload' ? t('settings.policy.reloading') : t('settings.policy.reload')}
          </button>
        </div>
      </div>
      <div className="ag-subtle">{t('settings.policy.hint')}</div>
      <div className="ag-row ag-subtle">
        <span>{t('settings.tenant', { tenantId: tenantId || '—' })}</span>
        {policyView?.hash == null ? null : <span className="ag-code">{t('settings.policy.hash', { hash: policyView.hash })}</span>}
        {policyView?.loadedAt == null ? null : (
          <span>{t('settings.policy.loadedAt', { time: formatDateTime(policyView.loadedAt, locale) })}</span>
        )}
      </div>
      {dirty ? (
        <Alert kind="warn">
          {t('settings.policy.unsaved')}
        </Alert>
      ) : null}
      {showNoPolicy ? <Alert kind="warn">{t('settings.policy.noPolicy')}</Alert> : null}
      {firstRunDraft ? <Alert kind="warn">{t('settings.policy.firstRunDraft')}</Alert> : null}
      {loadError === null ? null : <Alert kind="error">{errorText(loadError, t)}</Alert>}
      {currentError === null ? null : (
        <Alert kind="error">
          {currentIssues.length > 0
            ? <div>{t('settings.policy.issues')}</div>
            : <div>{localizePolicyError(currentError, t)}</div>}
          <IssueList issues={currentIssues} t={t} />
        </Alert>
      )}
      {notice === null
        ? null
        : (
          <Alert kind={notice.kind}>
            {'error' in notice ? errorText(notice.error, t) : t(notice.key, notice.params)}
          </Alert>
        )}
      <div className="ag-tabs" role="tablist" aria-label={t('settings.policy.modesAria')}>
        <button
          type="button"
          role="tab"
          id={`${tabBaseId}-form-tab`}
          aria-selected={effectiveMode === 'form'}
          aria-controls={`${tabBaseId}-form-panel`}
          className={`ag-tab${effectiveMode === 'form' ? ' ag-tab--active' : ''}`}
          data-access-grants="policy-mode-form"
          disabled={busy !== null}
          onClick={() => { void openFormTab() }}
        >
          {t('settings.policy.modeForm')}
        </button>
        <button
          type="button"
          role="tab"
          id={`${tabBaseId}-json-tab`}
          aria-selected={effectiveMode === 'json'}
          aria-controls={`${tabBaseId}-json-panel`}
          className={`ag-tab${effectiveMode === 'json' ? ' ag-tab--active' : ''}`}
          data-access-grants="policy-mode-json"
          disabled={busy !== null}
          onClick={openJsonTab}
        >
          {t('settings.policy.modeJson')}
        </button>
      </div>
      {effectiveMode === 'form' && form !== null
        ? (
          <div
            id={`${tabBaseId}-form-panel`}
            role="tabpanel"
            aria-labelledby={`${tabBaseId}-form-tab`}
          >
            <PolicyBuilder
              t={t}
              locale={locale}
              tenantId={tenantId}
              form={form}
              issues={currentIssues}
              disabled={busy !== null}
              onChange={applyForm}
            />
          </div>
        )
        : (
          <div
            id={`${tabBaseId}-json-panel`}
            role="tabpanel"
            aria-labelledby={`${tabBaseId}-json-tab`}
            className="ag-stack"
          >
            <div className="ag-subtle">{t('settings.policy.jsonHint')}</div>
            <textarea
              className="ag-textarea"
              aria-label={t('settings.policy.editorAria')}
              data-access-grants="policy-text"
              spellCheck={false}
              value={text}
              disabled={busy !== null}
              onChange={(event) => {
                setText(event.target.value)
                setNotice(null)
                setHostError(null)
                setIssues([])
              }}
            />
          </div>
        )}
    </section>
  )
}

function GrantsCard(props: {
  readonly t: Translate
  readonly client: AccessGrantsClient
  readonly locale: 'en' | 'ru'
  readonly sessions: readonly SessionOption[]
  readonly onAuditRefresh: () => void
}): ReactElement {
  const { t, client, locale, sessions, onAuditRefresh } = props
  const [selectedId, setSelectedId] = useState('')
  const [busyGrantId, setBusyGrantId] = useState<string | null>(null)
  const [actionError, setActionError] = useState<{ readonly code: string; readonly message: string } | null>(null)

  useEffect(() => {
    if (sessions.length === 0) {
      setSelectedId('')
      return
    }
    if (!sessions.some(session => session.id === selectedId)) {
      setSelectedId(sessions[0]?.id ?? '')
    }
  }, [sessions, selectedId])

  useEffect(() => {
    if (selectedId !== '') void client.refreshSession(selectedId)
  }, [client, selectedId])

  useEffect(() => {
    if (selectedId === '') return
    return client.subscribePolicy(() => { void client.refreshSession(selectedId) })
  }, [client, selectedId])

  const source = selectedId === '' ? EMPTY_SESSION_SOURCE : client.sessionSource(selectedId)
  const state = useSyncExternalStore(
    source === EMPTY_SESSION_SOURCE ? NOOP_SUBSCRIBE : source.subscribe,
    source.getSnapshot,
    source.getSnapshot,
  )
  const snapshot = state.snapshot
  const grants: readonly GrantView[] = snapshot?.grants ?? []
  const now = useNow()

  const revoke = async (grant: GrantView): Promise<void> => {
    if (selectedId === '') return
    setBusyGrantId(grant.id)
    setActionError(null)
    try {
      const result = await client.revokeGrant(selectedId, grant.id)
      if (!result.ok) setActionError({ code: result.code, message: result.message })
      else onAuditRefresh()
    } finally {
      setBusyGrantId(null)
    }
  }

  return (
    <section className="ag-card" data-access-grants="settings-grants">
      <div className="ag-row ag-row--between">
        <h3>{t('settings.grants.title')}</h3>
        <div className="ag-row">
          <label className="ag-row">
            <span className="ag-subtle">{t('settings.grants.session')}</span>
            <select
              className="ag-select"
              data-access-grants="settings-session-select"
              value={selectedId}
              disabled={sessions.length === 0}
              onChange={(event) => { setSelectedId(event.target.value) }}
            >
              {sessions.length === 0 ? <option value="">{t('settings.grants.noSessions')}</option> : null}
              {sessions.map(session => (
                <option key={session.id} value={session.id}>
                  {session.title === session.id ? session.id : `${session.title} (${session.id})`}
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            className="ag-btn ag-btn--sm"
            disabled={selectedId === '' || state.loading}
            onClick={() => { if (selectedId !== '') void client.refreshSession(selectedId) }}
          >
            {state.loading ? t('panel.reloading') : t('common.refresh')}
          </button>
        </div>
      </div>
      {sessions.length === 0 ? <div className="ag-subtle">{t('settings.grants.noSessions')}</div> : null}
      {actionError === null ? null : <Alert kind="error">{errorText(actionError, t)}</Alert>}
      {state.error !== null ? <Alert kind="error">{errorText(state.error, t)}</Alert> : null}
      <GrantIssueForm
        t={t}
        client={client}
        sessionId={selectedId}
        policy={snapshot?.policy.policy ?? null}
        surface="settings"
        disabled={selectedId === ''}
        onIssued={onAuditRefresh}
      />
      {selectedId !== '' ? (
        <div className="ag-subtle">
          {t('settings.grants.showing', { count: grants.length, sessionId: selectedId })}
        </div>
      ) : null}
      {selectedId !== '' && state.loading && snapshot === null
        ? <div className="ag-subtle">{t('common.loading')}</div>
        : null}
      {selectedId !== '' && snapshot !== null && grants.length === 0
        ? <div className="ag-subtle">{t('settings.grants.none')}</div>
        : null}
      {grants.length > 0 ? (
        <div className="ag-table-wrap">
          <table className="ag-table">
            <thead>
              <tr>
                <th>{t('grant.rule')}</th>
                <th>{t('grant.capability')}</th>
                <th>{t('grant.scope')}</th>
                <th>{t('grant.ttl')}</th>
                <th>{t('grant.remaining')}</th>
                <th>{t('grant.source')}</th>
                <th>{t('grant.status')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {grants.map(grant => {
                const active = grantIsActiveAt(grant, now)
                const statusClass = active ? 'ok' : grant.revoked || grant.status === 'revoked' ? 'danger' : 'warn'
                return (
                  <tr key={grant.id} data-grant-id={grant.id}>
                    <td className="ag-code">{grant.ruleId}</td>
                    <td>
                      <div>{grant.capability.tool} ({effectLabel(grant.capability.effect, t)})</div>
                      <div className="ag-paths">
                        {grant.capability.paths.length === 0 ? t('grant.noPaths') : grant.capability.paths.join(', ')}
                      </div>
                    </td>
                    <td>{scopeLabel(grant.scope, t)}</td>
                    <td>
                      <div>{formatTtl(grant.ttl, t)}</div>
                      <div className="ag-subtle">
                        {grant.expiresAt === null
                          ? formatTtl('session', t)
                          : `${formatDateTime(grant.expiresAt, locale)} · ${formatRemaining(grant.expiresAt, now, t)}`}
                      </div>
                    </td>
                    <td>{t('grant.remainingUses', { remaining: grantRemainingUses(grant), max: grant.maxUses })}</td>
                    <td>
                      <div>{sourceLabel(grant.source, t)}</div>
                      <div className="ag-subtle">{t('grant.issuedBy', { actor: actorLabel(grant.issuedBy, t), time: formatDateTime(grant.issuedAt, locale) })}</div>
                    </td>
                    <td><span className={`ag-badge ag-badge--${statusClass}`}>{statusLabel(grant.status, t)}</span></td>
                    <td>
                      <button
                        type="button"
                        className="ag-btn ag-btn--danger ag-btn--sm"
                        disabled={!active || busyGrantId === grant.id}
                        aria-label={t('grant.revokeAria', { id: grant.id })}
                        data-access-grants="settings-revoke-grant"
                        onClick={() => { void revoke(grant) }}
                      >
                        {busyGrantId === grant.id ? t('panel.revoking') : t('panel.revoke')}
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  )
}

function AuditCard(props: {
  readonly t: Translate
  readonly client: AccessGrantsClient
  readonly locale: 'en' | 'ru'
  readonly refreshKey: number
}): ReactElement {
  const { t, client, locale, refreshKey } = props
  const [entries, setEntries] = useState<readonly unknown[] | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<{ readonly code: string; readonly message: string } | null>(null)

  const load = useCallback(async (): Promise<void> => {
    setLoading(true)
    setError(null)
    try {
      const result = await client.loadAudit(200)
      if (result.ok) setEntries(result.value)
      else setError({ code: result.code, message: result.message })
    } finally {
      setLoading(false)
    }
  }, [client])

  useEffect(() => {
    void load()
  }, [load, refreshKey])

  const rows = useMemo(() => entries ?? [], [entries])
  return (
    <section className="ag-card" data-access-grants="settings-audit">
      <div className="ag-row ag-row--between">
        <h3>{t('settings.audit.title')}</h3>
        <button
          type="button"
          className="ag-btn ag-btn--sm"
          disabled={loading}
          data-access-grants="audit-load"
          onClick={() => { void load() }}
        >
          {loading ? t('settings.audit.loading') : t('settings.audit.load')}
        </button>
      </div>
      {error === null
        ? null
        : <Alert kind="error">{t('settings.audit.error', { message: errorText(error, t) })}</Alert>}
      {entries !== null && rows.length === 0 ? <div className="ag-subtle">{t('settings.audit.empty')}</div> : null}
      {rows.length > 0 ? (
        <div className="ag-table-wrap">
          <table className="ag-table">
            <thead>
              <tr>
                <th>{t('settings.audit.time')}</th>
                <th>{t('settings.audit.type')}</th>
                <th>{t('settings.audit.code')}</th>
                <th>{t('settings.audit.action')}</th>
                <th>{t('settings.audit.tool')}</th>
                <th>{t('settings.audit.rule')}</th>
                <th>{t('settings.audit.session')}</th>
                <th>{t('settings.audit.grant')}</th>
                <th>{t('settings.audit.details')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((entry, index) => {
                const atText = auditField(entry, 'at')
                const at = Number(atText)
                const type = auditField(entry, 'type')
                const action = auditField(entry, 'action')
                const details = auditDetailText(entry)
                return (
                  <tr key={`${atText}:${type}:${String(index)}`}>
                    <td className="ag-code">{Number.isFinite(at) && at > 0 ? formatDateTime(at, locale) : atText || '—'}</td>
                    <td>{auditTypeLabel(type, t)}</td>
                    <td className="ag-code">{auditField(entry, 'code') || auditField(entry, 'reasonCode') || '—'}</td>
                    <td>{action === '' ? '—' : isAction(action) ? actionLabel(action, t) : action}</td>
                    <td className="ag-code">{auditField(entry, 'tool') || '—'}</td>
                    <td className="ag-code">{auditField(entry, 'ruleId') || '—'}</td>
                    <td className="ag-code">{auditField(entry, 'sessionId') || '—'}</td>
                    <td className="ag-code">{auditField(entry, 'grantId') || '—'}</td>
                    <td>
                      <span className="ag-code" title={details}>
                        {details.length > 160 ? `${details.slice(0, 160)}…` : details || '—'}
                      </span>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  )
}

function SettingsPageView(props: SettingsPageProps & { readonly sessions: readonly SessionOption[] }): ReactElement {
  const { t, client, getLocale, sessions } = props
  const locale = getLocale()
  const [tenantId, setTenantId] = useState('')
  const [policyView, setPolicyView] = useState<PolicyView | null>(null)
  const [form, setForm] = useState<PolicyFormState | null>(null)
  const [mode, setMode] = useState<PolicyEditorMode>('json')
  const [text, setText] = useState('')
  const [baseline, setBaseline] = useState('')
  const [firstRunDraft, setFirstRunDraft] = useState(false)
  const [loadError, setLoadError] = useState<unknown>(null)
  const [auditRefreshKey, setAuditRefreshKey] = useState(0)
  const refreshAudit = useCallback(() => { setAuditRefreshKey(value => value + 1) }, [])

  useEffect(() => {
    let cancelled = false
    const load = async (): Promise<void> => {
      try {
        const snapshot = await client.fetchSnapshot()
        if (cancelled) return
        const initial = initialPolicyEditorState(snapshot.policy, snapshot.tenantId)
        setTenantId(snapshot.tenantId)
        setPolicyView(snapshot.policy)
        setText(initial.text)
        setBaseline(initial.baseline)
        setForm(initial.form)
        setMode(initial.mode)
        setFirstRunDraft(initial.firstRunDraft)
        setLoadError(null)
      } catch (error: unknown) {
        if (!cancelled) setLoadError(error)
      }
    }
    void load()
    return () => { cancelled = true }
  }, [client])

  return (
    <section className="ag-settings" data-access-grants="settings-page">
      <div className="ag-stack">
        <h2>{t('settings.title')}</h2>
        <div className="ag-subtle">{t('settings.subtitle')}</div>
      </div>
      <PolicyEditor
        t={t}
        client={client}
        locale={locale}
        tenantId={tenantId}
        policyView={policyView}
        setPolicyView={setPolicyView}
        mode={mode}
        setMode={setMode}
        form={form}
        setForm={setForm}
        text={text}
        setText={setText}
        baseline={baseline}
        setBaseline={setBaseline}
        firstRunDraft={firstRunDraft}
        setFirstRunDraft={setFirstRunDraft}
        loadError={loadError}
      />
      <GrantsCard t={t} client={client} locale={locale} sessions={sessions} onAuditRefresh={refreshAudit} />
      <AuditCard t={t} client={client} locale={locale} refreshKey={auditRefreshKey} />
    </section>
  )
}

function SettingsPageWithHook(props: SettingsPageProps & { readonly useSessions: UseSessionsLike }): ReactElement {
  const { useSessions } = props
  const byId = useSessions(state => state !== null && typeof state === 'object' ? state.byId : undefined)
  const sessions = useMemo(() => normalizeSessionOptions(byId), [byId])
  return <SettingsPageView {...props} sessions={sessions} />
}

function SettingsPageWithSource(props: SettingsPageProps): ReactElement {
  const { sessionList } = props
  const sessions = useSyncExternalStore(sessionList.subscribe, sessionList.getSnapshot, sessionList.getSnapshot)
  return <SettingsPageView {...props} sessions={sessions} />
}

export function SettingsPage(props: SettingsPageProps): ReactElement {
  if (typeof props.useSessions === 'function') {
    return <SettingsPageWithHook {...props} useSessions={props.useSessions} />
  }
  return <SettingsPageWithSource {...props} />
}
