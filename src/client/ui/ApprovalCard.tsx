/** Dedicated access-grants approval card rendered in the composer chain. */

import {
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type KeyboardEvent,
  type ReactElement,
} from 'react'
import { ACCESS_GRANTS_APPROVAL_ID } from '../../shared/approval.ts'
import type { AccessGrantsClient } from '../store.ts'
import type { PendingQuestionLike } from '../approval-select.ts'
import {
  buildApprovalCardData,
  effectLabel,
  errorText,
  type ApprovalChoiceView,
  type Translate,
} from '../model.ts'

export interface ApprovalCardProps {
  readonly t: Translate
  readonly matched: PendingQuestionLike
  readonly client: AccessGrantsClient
}

function ApprovalFlow(props: {
  readonly t: Translate
  readonly pending: PendingQuestionLike
  readonly client: AccessGrantsClient
}): ReactElement | null {
  const { t, pending, client } = props
  const question = pending.questions?.[0]
  // Rebuild on every render: `t` is a stable function that reads the active
  // locale, so memoizing on `t` would keep stale labels after a language switch.
  const cardData = question === undefined ? null : buildApprovalCardData(question, t)
  const snapshot = useSyncExternalStore(pending.subscribe, pending.snapshot, pending.snapshot)
  const initialChoice = cardData?.choices.find(choice => choice.kind === cardData.defaultKind && choice.kind !== 'deny')
    ?? cardData?.choices.find(choice => choice.kind === 'once')
    ?? cardData?.choices.find(choice => choice.kind === 'deny')
  const [selectedHostLabel, setSelectedHostLabel] = useState<string>(initialChoice?.hostLabel ?? '')
  const [busy, setBusy] = useState<'answer' | 'cancel' | null>(null)
  const [error, setError] = useState<unknown>(null)
  const [outcome, setOutcome] = useState<'sent' | 'cancelled' | null>(null)
  const rootRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (initialChoice !== undefined && selectedHostLabel === '') {
      setSelectedHostLabel(initialChoice.hostLabel)
    }
  }, [initialChoice, selectedHostLabel])

  useEffect(() => {
    rootRef.current?.focus()
  }, [])

  if (question === undefined || cardData === null) return null
  const { metadata, choices } = cardData
  const deny = choices.find(choice => choice.kind === 'deny')
  const allowChoices = choices.filter(choice => choice.kind !== 'deny')
  const selected = choices.find(choice => choice.hostLabel === selectedHostLabel) ?? initialChoice
  const closed = snapshot.closed === true
  const locked = busy !== null || closed || outcome !== null

  const submit = async (choice: ApprovalChoiceView | undefined): Promise<void> => {
    if (choice === undefined || locked) return
    setBusy('answer')
    setError(null)
    try {
      await pending.answer({ answers: [{ id: ACCESS_GRANTS_APPROVAL_ID, selected: [choice.hostLabel] }] })
      setOutcome('sent')
      setBusy(null)
      if (typeof pending.sessionId === 'string' && pending.sessionId.length > 0) {
        client.refreshSessionSoon(pending.sessionId)
      }
    } catch (cause: unknown) {
      setError(cause)
      setBusy(null)
    }
  }

  const cancel = async (): Promise<void> => {
    if (locked) return
    setBusy('cancel')
    setError(null)
    try {
      await pending.dismiss()
      setOutcome('cancelled')
      setBusy(null)
    } catch (cause: unknown) {
      setError(cause)
      setBusy(null)
    }
  }

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>): void => {
    if (event.key !== 'Escape') return
    event.preventDefault()
    event.stopPropagation()
    void cancel()
  }

  const detailLines = [
    t('approval.rule', { rule: metadata.ruleId ?? t('approval.ruleDefault') }),
    t('approval.effect', { effect: effectLabel(metadata.effect, t) }),
    metadata.paths.length === 0
      ? t('approval.noPaths')
      : t('approval.paths', { paths: metadata.paths.join(', ') }),
  ]

  return (
    <div className="ag-approval-wrap">
      <div
        ref={rootRef}
        className="ag-approval-card"
        role="group"
        aria-label={t('approval.aria')}
        aria-busy={busy !== null}
        tabIndex={-1}
        data-access-grants="approval-card"
        onKeyDown={onKeyDown}
      >
        <div className="ag-approval-header">
          <div>
            <div className="ag-subtle">{t('approval.header')}</div>
            <h2 className="ag-approval-title">{t('approval.title', { tool: metadata.tool })}</h2>
          </div>
          <button
            type="button"
            className="ag-btn ag-btn--ghost ag-btn--sm"
            aria-label={t('common.cancel')}
            title={t('common.cancel')}
            disabled={locked}
            data-access-grants="approval-cancel"
            onClick={() => { void cancel() }}
          >
            ✕
          </button>
        </div>
        <div className="ag-approval-detail">{detailLines.join('\n')}</div>
        <fieldset className="ag-approval-options" disabled={locked}>
          <legend>{t('approval.legend')}</legend>
          {allowChoices.map((choice) => {
            const checked = selected?.hostLabel === choice.hostLabel
            return (
              <label
                key={choice.hostLabel}
                className={`ag-radio${checked ? ' ag-radio--selected' : ''}`}
                data-access-grants="approval-option"
                data-choice-kind={choice.kind}
                data-choice-ttl={choice.ttl ?? ''}
              >
                <input
                  type="radio"
                  name="ag-approval-choice"
                  value={choice.hostLabel}
                  checked={checked}
                  onChange={() => { setSelectedHostLabel(choice.hostLabel) }}
                />
                <span>{choice.label}</span>
              </label>
            )
          })}
        </fieldset>
        <div className="ag-subtle">{t('approval.defaultHint')}</div>
        <div className="ag-subtle">{t('approval.secureNote')}</div>
        {outcome === null && (closed || snapshot.state === 'continued')
          ? <div className="ag-alert ag-alert--warn" role="status">{t('approval.expired')}</div>
          : null}
        {outcome === 'sent' ? <div className="ag-alert ag-alert--ok" role="status">{t('approval.sent')}</div> : null}
        {outcome === 'cancelled'
          ? <div className="ag-alert ag-alert--warn" role="status">{t('approval.cancelled')}</div>
          : null}
        {error === null ? null : <div className="ag-alert ag-alert--error" role="alert">{errorText(error, t)}</div>}
        <div className="ag-approval-footer">
          <span className="ag-subtle">{t('approval.waiting')}</span>
          <div className="ag-approval-actions">
            <button
              type="button"
              className="ag-btn ag-btn--danger"
              disabled={locked || deny === undefined}
              data-access-grants="approval-deny"
              onClick={() => { void submit(deny) }}
            >
              {t('approval.deny')}
            </button>
            <button
              type="button"
              className="ag-btn ag-btn--primary"
              disabled={locked || selected === undefined}
              data-access-grants="approval-confirm"
              onClick={() => { void submit(selected) }}
            >
              {busy === 'answer'
                ? t('approval.sent')
                : selected === undefined
                  ? t('approval.confirm', { choice: '' })
                  : selected.label}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}

export function ApprovalCard(props: ApprovalCardProps): ReactElement {
  const { t, matched, client } = props
  const key = matched.key ?? 'access-grants-approval'
  return <ApprovalFlow key={key} t={t} pending={matched} client={client} />
}
