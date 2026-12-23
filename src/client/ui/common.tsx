/** Shared presentational helpers for the access-grants browser surfaces. */

import { useEffect, useState, type ReactElement, type ReactNode } from 'react'
import type { ValidationIssue } from '../../core/index.ts'
import { errorText, issueSummary, type Translate } from '../model.ts'

/** Alert box with a semantic role. */
export function Alert(props: {
  readonly kind: 'error' | 'warn' | 'ok'
  readonly children: ReactNode
  readonly role?: 'alert' | 'status'
}): ReactElement {
  return (
    <div
      className={`ag-alert ag-alert--${props.kind}`}
      role={props.role ?? (props.kind === 'error' ? 'alert' : 'status')}
    >
      {props.children}
    </div>
  )
}

/** Validation issue list localized by code. */
export function IssueList(props: {
  readonly issues: readonly ValidationIssue[]
  readonly t: Translate
}): ReactElement | null {
  if (props.issues.length === 0) return null
  return (
    <ul className="ag-issues" data-access-grants="issues">
      {props.issues.map((issue, index) => (
        <li key={`${issue.path}:${issue.code}:${String(index)}`}>
          <span className="ag-code">{issue.path}</span>: {issueSummary(issue, props.t)}
        </li>
      ))}
    </ul>
  )
}

/** Localize an ActionOutcome/RuntimeFailure-style object or thrown error. */
export function outcomeErrorText(
  failure: { readonly code: string; readonly message: string },
  t: Translate,
): string {
  return errorText({ code: failure.code, message: failure.message }, t)
}

/** Current client clock, refreshed on an interval for countdowns and expiring states. */
export function useNow(intervalMs = 15_000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => { setNow(Date.now()) }, intervalMs)
    return () => { clearInterval(timer) }
  }, [intervalMs])
  return now
}
