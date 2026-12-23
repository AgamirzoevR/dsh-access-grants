/** Dedicated access-grants approval card rendered in the composer chain. */

import {
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type KeyboardEvent,
  type ReactElement,
} from 'react'
import { ACCESS_GRANTS_APPROVAL_ID, isApprovalMetadata } from '../../shared/approval.ts'
import type { AccessGrantsClient } from '../store.ts'
import {
  buildApprovalCardData,
  effectLabel,
  errorText,
  formatTtl,
  type ApprovalQuestionLike,
  type ApprovalChoiceView,
  type Translate,
} from '../model.ts'

/** Structural view of DSH's public PendingQuestion carrier (no runtime import). */
export interface PendingQuestionSnapshot {
  readonly closed?: boolean
  readonly channel?: 'waterfall' | 'rpc' | 'none'
  readonly state?: 'open' | 'continued'
}

export interface PendingQuestionLike {
  readonly kind?: string
  readonly key?: string
  readonly sessionId?: string
  readonly questions?: readonly ApprovalQuestionLike[]
  readonly dismissal?: 'hide' | 'cancel'
  snapshot(): PendingQuestionSnapshot
  subscribe(listener: () => void): () => void
  answer(answer: { readonly answers: readonly { readonly id: string; readonly selected: readonly string[] }[] }): Promise<void>
  dismiss(): Promise<void>
}

export interface ApprovalCardProps {
  readonly t: Translate
  readonly matched: PendingQuestionLike
  readonly client: AccessGrantsClient
}

function isPendingQuestion(value: unknown): value is PendingQuestionLike {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const candidate = value as Partial<PendingQuestionLike>
  return Array.isArray(candidate.questions)
    && typeof candidate.answer === 'function'
    && typeof candidate.dismiss === 'function'
    && typeof candidate.snapshot === 'function'
    && typeof candidate.subscribe === 'function'
}

function questionMatches(question: ApprovalQuestionLike): boolean {
  if (question.id !== ACCESS_GRANTS_APPROVAL_ID) return false
  if (!isApprovalMetadata(question.accessGrantsApproval)) return false
  const metadata = question.accessGrantsApproval
  const options = question.options ?? []
  if (options.length !== metadata.options.length) return false
  return metadata.options.every((option, index) => options[index]?.label === option.label)
}

/** Chain selector: matches only our marked approval question; everything else delegates to DSH. */
export function selectAccessGrantsApproval(owner: { readonly pendingInteraction?: unknown }): PendingQuestionLike | null {
  const candidate = owner.pendingInteraction
  if (!isPendingQuestion(candidate)) return null
  if (candidate.kind !== undefined && candidate.kind !== 'question') return null
  if (!Array.isArray(candidate.questions) || candidate.questions.length !== 1) return null
  const question = candidate.questions[0]
  if (question === undefined || !questionMatches(question)) return null
  return candidate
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
  const [error, setError] = useState<string | null>(null)
  const [sent, setSent] = useState(false)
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

  const submit = async (choice: ApprovalChoiceView | undefined): Promise<void> => {
    if (choice === undefined || busy !== null || closed || sent) return
    setBusy('answer')
    setError(null)
    try {
      await pending.answer({ answers: [{ id: ACCESS_GRANTS_APPROVAL_ID, selected: [choice.hostLabel] }] })
      setSent(true)
      if (typeof pending.sessionId === 'string' && pending.sessionId.length > 0) {
        client.refreshSessionSoon(pending.sessionId)
      }
    } catch (cause: unknown) {
      setError(errorText(cause, t))
      setBusy(null)
    }
  }

  const cancel = async (): Promise<void> => {
    if (busy !== null || closed || sent) return
    setBusy('cancel')
    setError(null)
    try {
      await pending.dismiss()
    } catch (cause: unknown) {
      setError(errorText(cause, t))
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
            disabled={busy !== null || closed || sent}
            data-access-grants="approval-cancel"
            onClick={() => { void cancel() }}
          >
            ✕
          </button>
        </div>
        <div className="ag-approval-detail">{detailLines.join('\n')}</div>
        <fieldset className="ag-approval-options" disabled={busy !== null || closed || sent}>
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
        {closed || snapshot.state === 'continued'
          ? <div className="ag-alert ag-alert--warn" role="status">{t('approval.expired')}</div>
          : null}
        {sent ? <div className="ag-alert ag-alert--ok" role="status">{t('approval.sent')}</div> : null}
        {error === null ? null : <div className="ag-alert ag-alert--error" role="alert">{error}</div>}
        <div className="ag-approval-footer">
          <span className="ag-subtle">{t('approval.waiting')}</span>
          <div className="ag-approval-actions">
            <button
              type="button"
              className="ag-btn ag-btn--danger"
              disabled={busy !== null || closed || sent || deny === undefined}
              data-access-grants="approval-deny"
              onClick={() => { void submit(deny) }}
            >
              {t('approval.deny')}
            </button>
            <button
              type="button"
              className="ag-btn ag-btn--primary"
              disabled={busy !== null || closed || sent || selected === undefined}
              data-access-grants="approval-confirm"
              onClick={() => { void submit(selected) }}
            >
              {busy === 'answer'
                ? t('approval.sent')
                : selected === undefined
                  ? t('approval.confirm', { choice: '' })
                  : selected.kind === 'once'
                    ? t('approval.once')
                    : selected.kind === 'deny'
                      ? t('approval.deny')
                      : selected.ttl === 'session'
                        ? t('approval.ttlSession')
                        : t('approval.ttl', { duration: formatTtl(selected.ttl ?? '', t) })}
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
