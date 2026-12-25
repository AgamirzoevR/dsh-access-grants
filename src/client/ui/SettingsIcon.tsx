/**
 * Settings navigation glyph for Access grants: a shield outline with a
 * padlock, drawn in currentColor so it follows the DSH theme. Kept
 * self-contained because the client bundle may only require the React baseline.
 */

import type { ReactElement } from 'react'

export interface SettingsIconProps {
  /** Requested square edge in pixels (supplied by the settings shell). */
  readonly size?: number
  /** Whether the section is selected (supplied by the settings shell). */
  readonly active?: boolean
}

export function SettingsIcon(props: SettingsIconProps): ReactElement {
  const { size = 16, active = false } = props
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      focusable="false"
      data-access-grants="settings-icon"
      data-active={active ? 'true' : 'false'}
    >
      <path
        d="M8 1.75 2.75 3.85v4.03c0 3.23 2.2 5.34 5.25 6.37 3.05-1.03 5.25-3.14 5.25-6.37V3.85L8 1.75Z"
        fill="currentColor"
        fillOpacity={active ? 0.12 : 0}
        stroke="currentColor"
        strokeWidth={active ? 1.4 : 1.25}
        strokeLinejoin="round"
      />
      <rect
        x="5.85"
        y="7.35"
        width="4.3"
        height="3.3"
        rx="0.65"
        stroke="currentColor"
        strokeWidth="1.15"
      />
      <path
        d="M6.7 7.35V6.4a1.3 1.3 0 0 1 2.6 0v.95"
        stroke="currentColor"
        strokeWidth="1.15"
        strokeLinecap="round"
      />
      <path
        d="M8 8.55v1.05"
        stroke="currentColor"
        strokeWidth="1.15"
        strokeLinecap="round"
      />
    </svg>
  )
}
