/**
 * dsh-access-grants browser entry (Stage 0 spike).
 *
 * Registers EN/RU dictionaries, the session header chip, the Settings page,
 * and the owner-only Remote contribution for `ctx.remote.accessGrants`.
 */

import { createElement, useState, type ReactElement } from 'react'
import type { ClientContext, RemoteResult, Translate } from '../dsh-types.ts'

/** Cordis client plugin name. */
export const name = 'access-grants'

/** Client services required before registration. */
export const inject = ['slots', 'locale', 'remote']

const NS = 'accessGrants'

const en = {
  'header.chip': 'Access: {count}',
  'header.title': 'Session access grants',
  'header.ping': 'Check Remote',
  'header.ping.ok': 'Remote OK',
  'header.ping.error': 'Remote error',
  'settings.nav': 'Access grants',
  'settings.title': 'Access grants',
  'settings.description': 'Stage 0 scaffold: policy editing and grant management arrive in later stages.',
  'settings.remote.title': 'Owner-only Remote check',
  'settings.remote.button': 'Call accessGrants.ping',
  'settings.remote.pending': 'Calling…',
  'settings.remote.ok': 'Owner-only Remote call succeeded.',
  'settings.remote.error': 'Owner-only Remote call failed: {message}',
} as const

type LocaleKey = keyof typeof en

const ru: Record<LocaleKey, string> = {
  'header.chip': 'Права: {count}',
  'header.title': 'Права доступа сессии',
  'header.ping': 'Проверить Remote',
  'header.ping.ok': 'Remote доступен',
  'header.ping.error': 'Ошибка Remote',
  'settings.nav': 'Права доступа',
  'settings.title': 'Права доступа',
  'settings.description': 'Каркас Этапа 0: редактирование политик и управление грантами появятся на следующих этапах.',
  'settings.remote.title': 'Owner-only Remote-проверка',
  'settings.remote.button': 'Вызвать accessGrants.ping',
  'settings.remote.pending': 'Вызов…',
  'settings.remote.ok': 'Owner-only Remote-вызов выполнен.',
  'settings.remote.error': 'Owner-only Remote-вызов не выполнен: {message}',
}

interface PingPayload {
  readonly ok: boolean
  readonly plugin?: string
}

interface AccessGrantsRemote {
  ping(): Promise<RemoteResult<PingPayload>>
}

const strictCodec = {
  mode: 'strict',
  typeSymbol: 'dsh-access-grants#Stage0Json',
  create: () => ({ parse: (value: unknown) => value }),
  jsonSchema: { type: 'object' },
}

/** Hand-written strict descriptor set for Stage 0; generated Typert arrives later. */
const remoteContribution = {
  package: 'dsh-access-grants',
  descriptors: [
    {
      id: 'dsh-access-grants#accessGrants/ping',
      service: 'accessGrants',
      namespace: 'accessGrants',
      method: 'ping',
      invocation: { kind: 'direct' },
      parameters: [],
      result: {
        ...strictCodec,
        typeSymbol: 'dsh-access-grants#PingResult',
        description: 'Stage 0 owner-only Remote check.',
      },
    },
    {
      id: 'dsh-access-grants#accessGrants/snapshot',
      service: 'accessGrants',
      namespace: 'accessGrants',
      method: 'snapshot',
      invocation: { kind: 'direct' },
      parameters: [{
        name: 'request',
        wire: 'request',
        source: 'json',
        codec: {
          ...strictCodec,
          typeSymbol: 'dsh-access-grants#SnapshotRequest',
          description: 'Optional session id selector for the snapshot.',
        },
      }],
      result: {
        ...strictCodec,
        typeSymbol: 'dsh-access-grants#AccessGrantsSnapshot',
        description: 'Policy, grants, settings and errors snapshot.',
      },
    },
  ],
}

interface InjectedPing {
  readonly ping: () => Promise<unknown>
}

interface HeaderChipProps extends InjectedPing {
  readonly t: Translate
}

function HeaderChip({ t, ping }: HeaderChipProps): ReactElement {
  const [status, setStatus] = useState<'idle' | 'pending' | 'ok' | 'error'>('idle')
  const label = status === 'ok'
    ? `${t('header.chip', { count: 0 })} · ${t('header.ping.ok')}`
    : status === 'error'
      ? `${t('header.chip', { count: 0 })} · ${t('header.ping.error')}`
      : t('header.chip', { count: 0 })
  return createElement(
    'button',
    {
      type: 'button',
      title: t('header.title'),
      'data-access-grants': 'header-chip',
      'aria-label': t('header.title'),
      disabled: status === 'pending',
      onClick: () => {
        setStatus('pending')
        void ping().then(() => setStatus('ok'), () => setStatus('error'))
      },
    },
    label,
  )
}

interface SettingsPageProps extends InjectedPing {
  readonly t: Translate
}

function SettingsPage({ t, ping }: SettingsPageProps): ReactElement {
  const [state, setState] = useState<{ readonly kind: 'idle' | 'pending' | 'ok' | 'error'; readonly message?: string }>({ kind: 'idle' })
  const message = state.kind === 'ok'
    ? t('settings.remote.ok')
    : state.kind === 'error'
      ? t('settings.remote.error', { message: state.message ?? '' })
      : state.kind === 'pending'
        ? t('settings.remote.pending')
        : ''
  return createElement(
    'section',
    { 'data-access-grants': 'settings-page' },
    createElement('h2', null, t('settings.title')),
    createElement('p', null, t('settings.description')),
    createElement('h3', null, t('settings.remote.title')),
    createElement(
      'button',
      {
        type: 'button',
        disabled: state.kind === 'pending',
        onClick: () => {
          setState({ kind: 'pending' })
          void ping().then(
            () => setState({ kind: 'ok' }),
            (error: unknown) => setState({ kind: 'error', message: error instanceof Error ? error.message : String(error) }),
          )
        },
      },
      state.kind === 'pending' ? t('settings.remote.pending') : t('settings.remote.button'),
    ),
    message === '' ? null : createElement('p', { role: state.kind === 'error' ? 'alert' : 'status' }, message),
  )
}

async function pingRemote(ctx: ClientContext): Promise<void> {
  // The namespace service is mounted by this plugin itself, so read it through
  // `ctx.get` instead of `ctx.remote.accessGrants` (which would require a
  // static `remote.accessGrants` entry in `inject` and deadlock startup).
  const remote = ctx.get('remote.accessGrants') as AccessGrantsRemote | undefined
  if (remote === undefined) throw new Error('remote.accessGrants is not mounted')
  const result = await remote.ping()
  if (!result.ok) {
    throw new Error(result.error === undefined ? 'Remote call failed' : `${result.error.code}: ${result.error.message}`)
  }
  if (result.value?.ok !== true) throw new Error('unexpected ping response')
}

/**
 * Mount the Stage 0 client spike.
 * @param ctx - client Cordis context.
 */
export async function apply(ctx: ClientContext): Promise<void> {
  await ctx.remote.$mount(remoteContribution)

  ctx.effect(() => ctx.locale.register(NS, { en, ru }), 'access-grants: dictionaries')
  const t = ctx.locale.bind(NS)

  const injected = (): InjectedPing => ({
    ping: () => pingRemote(ctx),
  })

  ctx.slots.inject('conversation.session.header.actions', () => ctx.slots.register({
    name: 'conversation.session.header.actions',
    id: 'access-grants',
    order: 50,
    locale: NS,
    inject: injected,
  }, HeaderChip))

  ctx.slots.inject('settings.section', () => ctx.slots.register({
    name: 'settings.section',
    id: 'access-grants',
    order: 100,
    label: () => t('settings.nav'),
    locale: NS,
    inject: injected,
  }, SettingsPage))
}
