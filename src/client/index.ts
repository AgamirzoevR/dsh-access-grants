/**
 * dsh-access-grants browser entry (Stage 3).
 *
 * Registers EN/RU dictionaries, the session header chip with its body-portalled
 * panel, the Settings page (policy editor, grants, audit, profiles), the
 * ownership approval card in the composer chain, and the strict Remote
 * contribution for every owner-only host method.
 */

import type { ClientContext } from '../dsh-types.ts'
import { en, ru } from './locales.ts'
import { mountRemote } from './remote.ts'
import { AccessGrantsClient, createSessionListSource } from './store.ts'
import { selectAccessGrantsApproval } from './approval-select.ts'
import { ApprovalCard } from './ui/ApprovalCard.tsx'
import { HeaderChip } from './ui/HeaderChip.tsx'
import { SettingsPage } from './ui/SettingsPage.tsx'
import { injectStyles } from './ui/styles.ts'

/** Cordis client plugin name. */
export const name = 'access-grants'

/** Client services required before registration. */
export const inject = ['slots', 'locale', 'remote']

const NS = 'accessGrants'

function activeLocale(ctx: ClientContext): 'en' | 'ru' {
  try {
    const active = typeof ctx.locale.getLocale === 'function' ? ctx.locale.getLocale().active : undefined
    return typeof active === 'string' && active.toLowerCase().startsWith('ru') ? 'ru' : 'en'
  } catch {
    return 'en'
  }
}

/**
 * Mount the Stage 3 browser UI.
 * @param ctx - client Cordis context.
 */
export async function apply(ctx: ClientContext): Promise<void> {
  const disposeRemote = await mountRemote(ctx)
  ctx.effect(() => disposeRemote, 'access-grants: remote contribution')

  ctx.effect(() => ctx.locale.register(NS, { en, ru }), 'access-grants: dictionaries')
  const t = ctx.locale.bind(NS)
  const client = new AccessGrantsClient(ctx)
  const sessionList = createSessionListSource(ctx)
  const getLocale = (): 'en' | 'ru' => activeLocale(ctx)

  ctx.effect(() => {
    if (typeof document === 'undefined') return () => {}
    return injectStyles(document)
  }, 'access-grants: styles')

  ctx.slots.inject('conversation.session.header.actions', () => ctx.slots.register({
    name: 'conversation.session.header.actions',
    id: 'access-grants',
    order: 50,
    locale: NS,
    inject: () => ({ client, getLocale }),
  }, HeaderChip))

  ctx.slots.inject('settings.section', () => ctx.slots.register({
    name: 'settings.section',
    id: 'access-grants',
    order: 100,
    label: () => t('settings.nav'),
    locale: NS,
    inject: () => ({ client, sessionList, getLocale }),
  }, SettingsPage))

  // Our slim approval card shadows the generic question flow only for marked
  // access-grants approval requests; every other pending question delegates to
  // DSH's installed question card unchanged.
  ctx.slots.inject('conversation.composer', () => ctx.slots.register({
    name: 'conversation.composer',
    priority: -100,
    select: selectAccessGrantsApproval as (owner: never) => unknown,
    locale: NS,
    inject: () => ({ client }),
  }, ApprovalCard))
}
