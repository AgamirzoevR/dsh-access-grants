/**
 * Structural client API adapters shared by DSH 0.2.2-rc.1 and 0.3.0-rc.4.
 *
 * Both versions expose the same Cordis services (`slots`, `locale`, `remote`)
 * but differ in type-only import paths and in overload details. The browser
 * bundle must never import DSH packages as values, so the whole surface is
 * accessed structurally with feature detection and no version checks.
 */

export type Translator = (key: string, params?: Record<string, unknown>) => string

export interface LocaleSnapshotLike {
  readonly active?: unknown
}

export interface ClientLocaleApi {
  register?: (
    namespace: string,
    localeOrDictionaries: string | Record<string, Record<string, string>>,
    dictionary?: Record<string, string>,
  ) => (() => void) | undefined
  bind?: (namespace: string) => Translator
  getLocale?: () => LocaleSnapshotLike
}

export interface SlotRegistrationLike {
  readonly name: string
  readonly id?: string
  readonly key?: string
  readonly order?: number
  readonly priority?: number
  readonly label?: string | (() => string)
  readonly locale?: string
  readonly select?: (owner: never) => unknown
  readonly inject?: (...args: readonly unknown[]) => object
  readonly children?: Record<string, { readonly kind: string; readonly scope: string }>
}

export interface ClientSlotsApi {
  inject?: (name: string, callback: () => () => void) => () => void
  register: (options: SlotRegistrationLike, component: unknown) => () => void
}

export interface ClientRemoteApi {
  $mount: (contribution: unknown) => Promise<(() => Promise<void> | void) | undefined> | (() => Promise<void> | void) | undefined
}

function codedError(code: string, message: string): Error {
  const error = new Error(message) as Error & { code?: string }
  error.code = code
  return error
}

/**
 * Resolve the active UI locale to the plugin's supported set, feature-detecting
 * `ctx.locale.getLocale()` and failing safe to English on any error.
 */
export function resolveUiLocale(locale: unknown): 'en' | 'ru' {
  if (typeof locale !== 'object' || locale === null) return 'en'
  const candidate = locale as ClientLocaleApi
  if (typeof candidate.getLocale !== 'function') return 'en'
  try {
    const snapshot = candidate.getLocale()
    const active = snapshot !== null && typeof snapshot === 'object' ? snapshot.active : undefined
    return typeof active === 'string' && active.toLowerCase().startsWith('ru') ? 'ru' : 'en'
  } catch {
    return 'en'
  }
}

/**
 * Register EN/RU dictionaries with `ctx.locale.register`, preferring the
 * two-argument namespace map supported by both versions and falling back to
 * per-locale three-argument calls when a build only exposes that overload.
 */
export function registerLocaleDictionaries(
  locale: unknown,
  namespace: string,
  dictionaries: Readonly<Record<string, Readonly<Record<string, string>>>>,
): () => void {
  if (typeof locale !== 'object' || locale === null) {
    throw codedError('locale_unavailable', 'locale service is unavailable')
  }
  const candidate = locale as ClientLocaleApi
  if (typeof candidate.register !== 'function') {
    throw codedError('locale_unavailable', 'locale.register is unavailable')
  }
  const disposeFns: (() => void)[] = []
  const disposeAll = (): void => {
    for (const dispose of disposeFns.splice(0).reverse()) {
      try { dispose() } catch { /* ignore */ }
    }
  }
  const invoke = (fn: unknown): void => {
    if (typeof fn === 'function') disposeFns.push(fn as () => void)
  }
  try {
    invoke(candidate.register.call(locale, namespace, dictionaries as Record<string, Record<string, string>>))
    return disposeAll
  } catch (mapError: unknown) {
    disposeAll()
    const entries = Object.entries(dictionaries)
    try {
      for (const [localeId, dictionary] of entries) {
        invoke(candidate.register.call(locale, namespace, localeId, dictionary as Record<string, string>))
      }
    } catch {
      disposeAll()
      throw mapError
    }
    return disposeAll
  }
}

/**
 * Register one slot entry, using the cross-plugin `ctx.slots.inject` lifecycle
 * wrapper when present (both target versions) and falling back to a direct
 * registration on older structural surfaces.
 */
export function registerSlot(
  slots: unknown,
  options: SlotRegistrationLike,
  component: unknown,
): () => void {
  if (typeof slots !== 'object' || slots === null) {
    throw codedError('slots_unavailable', 'slots service is unavailable')
  }
  const candidate = slots as Partial<ClientSlotsApi>
  if (typeof candidate.register !== 'function') {
    throw codedError('slots_unavailable', 'slots.register is unavailable')
  }
  const register = (): () => void => candidate.register!.call(slots, options, component)
  if (typeof candidate.inject === 'function') {
    return candidate.inject.call(slots, options.name, register) ?? (() => {})
  }
  return register() ?? (() => {})
}

/**
 * Mount a strict Remote contribution, validating the returned disposer shape
 * and turning teardown failures into a harmless no-op.
 */
export async function mountClientRemote(
  remote: unknown,
  contribution: unknown,
): Promise<() => Promise<void>> {
  if (typeof remote !== 'object' || remote === null) {
    throw codedError('remote_unavailable', 'remote service is unavailable')
  }
  const candidate = remote as Partial<ClientRemoteApi>
  if (typeof candidate.$mount !== 'function') {
    throw codedError('remote_unavailable', 'remote.$mount is unavailable')
  }
  let dispose: (() => Promise<void> | void) | undefined
  try {
    dispose = await candidate.$mount.call(remote, contribution)
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error)
    throw codedError('remote_unavailable', `remote.$mount failed: ${message}`)
  }
  if (typeof dispose !== 'function') {
    throw codedError('remote_unavailable', 'remote.$mount did not return a disposer')
  }
  return async () => {
    try {
      await dispose()
    } catch {
      // Teardown is best effort; the plugin is unloading anyway.
    }
  }
}
