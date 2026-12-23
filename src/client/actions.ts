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
  // 1. Standard sidebar Settings trigger (present when no launcher occupies the seat).
  const triggerContent = document.querySelector('[data-slot="settings.trigger"]')
  const trigger = triggerContent?.closest('button') ?? null
  if (trigger instanceof HTMLButtonElement && visible(trigger) && !trigger.disabled) {
    trigger.click()
  } else {
    // 2. Account launcher menu: its first item is always Settings.
    const launcher = document.querySelector('[data-slot="settings.launcher"]')
    const menuTrigger = launcher?.querySelector<HTMLButtonElement>('button[aria-haspopup="menu"]')
      ?? document.querySelector<HTMLButtonElement>('button[aria-haspopup="menu"]')
    if (menuTrigger !== undefined && menuTrigger !== null) {
      menuTrigger.click()
      await delay(30)
      const menuItem = document.querySelector<HTMLElement>('[role="menuitem"]')
      menuItem?.click()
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
