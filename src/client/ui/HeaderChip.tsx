/** Session header chip and body-portalled session access panel. */

import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type CSSProperties,
  type ReactElement,
} from 'react'
import { createPortal } from 'react-dom'
import { openAccessSettingsSection } from '../actions.ts'
import type { AccessGrantsClient } from '../store.ts'
import { summarizeGrants, type Translate } from '../model.ts'
import { useNow } from './common.tsx'
import { SessionPanel } from './SessionPanel.tsx'

export interface HeaderChipProps {
  readonly t: Translate
  readonly sessionId: string
  readonly client: AccessGrantsClient
  readonly getLocale: () => 'en' | 'ru'
}

export function HeaderChip(props: HeaderChipProps): ReactElement {
  const { t, sessionId, client, getLocale } = props
  const source = client.sessionSource(sessionId)
  const state = useSyncExternalStore(source.subscribe, source.getSnapshot, source.getSnapshot)
  const now = useNow()
  const [open, setOpen] = useState(false)
  const [position, setPosition] = useState<CSSProperties>({ visibility: 'hidden' })
  const buttonRef = useRef<HTMLButtonElement | null>(null)
  const panelRef = useRef<HTMLDivElement | null>(null)
  const panelId = useId()
  const locale = getLocale()

  const failed = state.error !== null
  const summary = summarizeGrants(state.snapshot?.grants ?? [], now)
  const label = failed
    ? t('header.chip.error')
    : summary.expiringSoon
      ? t('header.chip.expiring', { count: summary.activeCount })
      : t('header.chip', { count: summary.activeCount })
  const ariaLabel = failed
    ? t('header.ariaError')
    : summary.expiringSoon
      ? t('header.ariaExpiring', { count: summary.activeCount })
      : t('header.aria', { count: summary.activeCount })

  const refresh = useCallback((): void => {
    void client.refreshSession(sessionId)
  }, [client, sessionId])

  useEffect(() => {
    refresh()
    const onFocus = (): void => { refresh() }
    const onVisibility = (): void => {
      if (document.visibilityState === 'visible') refresh()
    }
    window.addEventListener('focus', onFocus)
    document.addEventListener('visibilitychange', onVisibility)
    const unsubscribePolicy = client.subscribePolicy(refresh)
    return () => {
      window.removeEventListener('focus', onFocus)
      document.removeEventListener('visibilitychange', onVisibility)
      unsubscribePolicy()
    }
  }, [client, refresh])

  useEffect(() => {
    if (!open) return
    refresh()
    const onKey = (event: KeyboardEvent): void => {
      if (event.key !== 'Escape') return
      event.preventDefault()
      event.stopPropagation()
      setOpen(false)
      buttonRef.current?.focus()
    }
    const onPointer = (event: MouseEvent): void => {
      const target = event.target as Node | null
      if (target === null) return
      if (panelRef.current?.contains(target) === true) return
      if (buttonRef.current?.contains(target) === true) return
      setOpen(false)
    }
    document.addEventListener('keydown', onKey, true)
    document.addEventListener('mousedown', onPointer, true)
    return () => {
      document.removeEventListener('keydown', onKey, true)
      document.removeEventListener('mousedown', onPointer, true)
    }
  }, [open, refresh])

  useLayoutEffect(() => {
    if (!open) {
      setPosition({ visibility: 'hidden' })
      return
    }
    const place = (): void => {
      const button = buttonRef.current
      if (button === null) return
      const rect = button.getBoundingClientRect()
      const width = Math.min(390, window.innerWidth - 16)
      const left = Math.max(8, Math.min(rect.left, window.innerWidth - width - 8))
      const top = Math.min(rect.bottom + 6, Math.max(8, window.innerHeight - 520))
      setPosition({ top, left, width, visibility: 'visible' })
    }
    place()
    window.addEventListener('resize', place)
    window.addEventListener('scroll', place, true)
    return () => {
      window.removeEventListener('resize', place)
      window.removeEventListener('scroll', place, true)
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    panelRef.current?.focus()
  }, [open])

  const openSettings = (): void => {
    setOpen(false)
    void openAccessSettingsSection(t('settings.nav'))
  }

  return (
    <>
      <button
        ref={buttonRef}
        type="button"
        className={[
          'ag-chip',
          failed ? 'ag-chip--error' : '',
          !failed && summary.activeCount > 0 ? 'ag-chip--active' : '',
          !failed && summary.expiringSoon ? 'ag-chip--expiring' : '',
        ].filter(Boolean).join(' ')}
        data-access-grants="header-chip"
        data-state={failed ? 'error' : summary.activeCount === 0 ? 'empty' : summary.expiringSoon ? 'expiring' : 'active'}
        aria-label={ariaLabel}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        title={t('header.title')}
        onClick={() => { setOpen(value => !value) }}
      >
        {!failed && summary.activeCount > 0 ? <span className="ag-chip-dot" aria-hidden="true" /> : null}
        <span>{label}</span>
      </button>
      {open
        ? createPortal(
          <div
            ref={panelRef}
            id={panelId}
            className="ag-panel"
            role="dialog"
            aria-label={t('panel.title')}
            tabIndex={-1}
            style={position}
            data-access-grants="session-panel"
          >
            <SessionPanel
              t={t}
              sessionId={sessionId}
              client={client}
              state={state}
              locale={locale}
              now={now}
              onClose={() => { setOpen(false); buttonRef.current?.focus() }}
              onOpenSettings={openSettings}
            />
          </div>,
          document.body,
        )
        : null}
    </>
  )
}
