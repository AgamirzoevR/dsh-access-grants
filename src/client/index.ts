/**
 * dsh-access-grants browser entry (Stage 3).
 *
 * Registers EN/RU dictionaries, the session header chip with its body-portalled
 * panel, the Settings page (policy editor, grants, audit, profiles) with its
 * navigation icon, the ownership approval card in the composer chain, and the strict Remote
 * contribution for every owner-only host method.
 */

import type { ClientContext } from '../dsh-types.ts'
import {
  registerLocaleDictionaries,
  registerSlot,
  resolveUiLocale,
} from '../compat/client.ts'
import { en, ru } from './locales.ts'
import { mountRemote } from './remote.ts'
import { AccessGrantsClient, createSessionListSource } from './store.ts'
import { selectAccessGrantsApproval } from './approval-select.ts'
import { ApprovalCard } from './ui/ApprovalCard.tsx'
import { HeaderChip } from './ui/HeaderChip.tsx'
import { SettingsIcon } from './ui/SettingsIcon.tsx'
import { SettingsPage } from './ui/SettingsPage.tsx'
import { injectStyles } from './ui/styles.ts'

/** Cordis client plugin name. */
export const name = 'access-grants'

/** Client services required before registration. */
export const inject = ['slots', 'locale', 'remote']

const NS = 'accessGrants'

/**
 * Mount the Stage 3 browser UI with the structural compatibility layer.
 * @param ctx - client Cordis context.
 */
export async function apply(ctx: ClientContext): Promise<void> {
  const disposeRemote = await mountRemote(ctx)
  ctx.effect(() => disposeRemote, 'access-grants: remote contribution')

  ctx.effect(
    () => registerLocaleDictionaries(ctx.locale, NS, { en, ru }),
    'access-grants: dictionaries',
  )
  const t = ctx.locale.bind(NS)
  const client = new AccessGrantsClient(ctx)
  const sessionList = createSessionListSource(ctx)
  const getLocale = (): 'en' | 'ru' => resolveUiLocale(ctx.locale)

  ctx.effect(() => {
    if (typeof document === 'undefined') return () => {}
    return injectStyles(document)
  }, 'access-grants: styles')

  registerSlot(ctx.slots, {
    name: 'conversation.session.header.actions',
    id: 'access-grants',
    order: 50,
    locale: NS,
    inject: () => ({ client, getLocale }),
  }, HeaderChip)

  registerSlot(ctx.slots, {
    name: 'settings.section',
    id: 'access-grants',
    order: 100,
    label: () => t('settings.nav'),
    locale: NS,
    inject: () => ({ client, sessionList, getLocale }),
  }, SettingsPage)

  registerSlot(ctx.slots, {
    name: 'settings.section.icon',
    id: 'access-grants',
    order: 100,
    label: () => t('settings.nav'),
    locale: NS,
  }, SettingsIcon)

  // Our slim approval card shadows the generic question flow only for marked
  // access-grants approval requests; every other pending question delegates to
  // DSH's installed question card unchanged.
  registerSlot(ctx.slots, {
    name: 'conversation.composer',
    priority: -100,
    select: selectAccessGrantsApproval as (owner: never) => unknown,
    locale: NS,
    inject: () => ({ client }),
  }, ApprovalCard)
}
