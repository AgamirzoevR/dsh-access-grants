/**
 * Small DOM bridge for opening the host Settings panel on our section.
 * DSH exposes the Settings shell as slot-owned UI without a client service
 * method for opening a section; clicking its own trigger/menu item is the
 * compatible user-equivalent transition. Failures are ignored (the user can
 * still open Settings from the sidebar).
 */

function delay(ms: number): Promise<void> {
  return new Promise(resolve => { setTimeout(resolve, ms) })
}

function visible(element: Element): boolean {
  if (!(element instanceof HTMLElement)) return false
  const style = window.getComputedStyle(element)
  return style.display !== 'none' && style.visibility !== 'hidden'
}

function findSettingsModal(): HTMLElement | null {
  const modal = document.querySelector<HTMLElement>('[data-shortcut-modal="settings"]')
  return modal !== null && visible(modal) ? modal : null
}

function selectSection(label: string): boolean {
  const modal = findSettingsModal()
  if (modal === null) return false
  const buttons = [...modal.querySelectorAll<HTMLButtonElement>('nav button')]
  const target = buttons.find(button => button.textContent?.trim() === label)
    ?? buttons.find(button => button.textContent?.trim().includes(label))
  if (target === undefined) return false
  target.click()
  return true
}

function enabledVisibleButton(selector: string): HTMLButtonElement | null {
  const candidates = [...document.querySelectorAll<HTMLButtonElement>(selector)]
    .filter(button => visible(button) && !button.disabled)
  return candidates.length === 1 ? candidates[0] ?? null : null
}

function clickSettingsTrigger(): boolean {
  // 1. Slot-marked trigger content from compatible DSH builds.
  const triggerContent = document.querySelector('[data-slot="settings.trigger"]')
  const marked = triggerContent?.closest('button') ?? null
  if (marked instanceof HTMLButtonElement && visible(marked) && !marked.disabled) {
    marked.click()
    return true
  }
  // 2. Account launcher menu (DSH 0.3.0): the trigger carries its own marker
  // attributes; its first menu entry is Settings.
  const accountTrigger = enabledVisibleButton('button[aria-haspopup="menu"][data-signed-out]')
    ?? enabledVisibleButton('button[aria-haspopup="menu"][data-collapsed]')
  if (accountTrigger !== null) {
    accountTrigger.click()
    return true
  }
  // 3. Fallback sidebar Settings button (opens the dialog directly).
  const dialogTrigger = enabledVisibleButton('button[aria-haspopup="dialog"]')
  if (dialogTrigger !== null) {
    dialogTrigger.click()
    return true
  }
  return false
}

/**
 * Open Settings and select the access-grants section.
 * @param label - localized Settings nav label of this plugin's section.
 * @returns whether a visible Settings dialog was reached.
 */
export async function openAccessSettingsSection(label: string): Promise<boolean> {
  if (typeof document === 'undefined') return false
  if (findSettingsModal() !== null) {
    selectSection(label)
    return true
  }
  const clicked = clickSettingsTrigger()
  if (clicked) {
    await delay(50)
    const menus = [...document.querySelectorAll<HTMLElement>('[role="menu"]')].filter(visible)
    if (menus.length > 0) {
      const item = menus[0]?.querySelector<HTMLElement>('[role="menuitem"]') ?? null
      if (item !== null && visible(item)) {
        await delay(30)
        item.click()
      }
    }
  }
  for (let attempt = 0; attempt < 20; attempt += 1) {
    if (findSettingsModal() !== null) {
      if (selectSection(label)) return true
      await delay(30)
      if (selectSection(label)) return true
      return true
    }
    await delay(30)
  }
  return false
}
