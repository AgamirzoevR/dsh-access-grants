/**
 * Scoped styles injected by the client plugin. Uses DSH theme CSS variables
 * with neutral fallbacks so the UI follows the host light/dark theme without
 * importing any stylesheet or third-party package.
 */

export const STYLE_ID = 'dsh-access-grants-client-styles'

export const STYLES = `
.ag-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 26px;
  max-width: 240px;
  padding: 3px 9px;
  border: 1px solid var(--dsw-alias-border-l2, #d0d7de);
  border-radius: 999px;
  background: transparent;
  color: var(--dsw-alias-label-primary, inherit);
  font: inherit;
  font-size: 12px;
  line-height: 1.2;
  cursor: pointer;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.ag-chip:hover {
  background: var(--dsw-alias-interactive-bg-hover, rgba(127, 127, 127, 0.12));
}
.ag-chip:focus-visible,
.ag-btn:focus-visible,
.ag-link:focus-visible,
.ag-input:focus-visible,
.ag-select:focus-visible,
.ag-textarea:focus-visible,
.ag-radio:focus-within,
.ag-tab:focus-visible,
.ag-suggestion:focus-visible,
.ag-checkbox input:focus-visible,
.ag-chip-remove:focus-visible {
  outline: 2px solid var(--dsw-focus-ring-color, #2563eb);
  outline-offset: 2px;
}
.ag-chip--active {
  border-color: var(--dsw-alias-state-success-primary, #1a7f37);
  color: var(--dsw-alias-state-success-primary, #1a7f37);
}
.ag-chip--expiring {
  border-color: var(--dsw-alias-state-warn-primary, #9a6700);
  color: var(--dsw-alias-state-warn-label, #9a6700);
}
.ag-chip--error {
  border-color: var(--dsw-alias-state-error-primary, #cf222e);
  color: var(--dsw-alias-state-error-primary, #cf222e);
}
.ag-chip-dot {
  width: 6px;
  height: 6px;
  flex: none;
  border-radius: 50%;
  background: currentColor;
}
.ag-panel {
  position: fixed;
  z-index: 1000;
  box-sizing: border-box;
  width: 390px;
  max-width: calc(100vw - 16px);
  max-height: min(72vh, 680px);
  overflow: auto;
  padding: 14px;
  border: 1px solid var(--dsw-alias-border-l2, #d0d7de);
  border-radius: 12px;
  background: var(--dsw-alias-bg-layer-2, var(--dsw-alias-bg-base, #ffffff));
  color: var(--dsw-alias-label-primary, #1f2328);
  box-shadow: var(--dsw-elevation-prominent, 0 10px 32px rgba(0, 0, 0, 0.2));
  font-family: var(--dsw-font-family, system-ui, -apple-system, Segoe UI, sans-serif);
  font-size: 13px;
  line-height: 1.45;
  text-align: left;
}
.ag-panel-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}
.ag-panel-title {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
  color: var(--dsw-alias-label-primary, inherit);
}
.ag-subtle {
  color: var(--dsw-alias-label-secondary, #59636e);
  font-size: 12px;
}
.ag-section {
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
}
.ag-section-title {
  margin: 0 0 8px;
  font-size: 12px;
  font-weight: 650;
  letter-spacing: 0.02em;
  text-transform: uppercase;
  color: var(--dsw-alias-label-secondary, #59636e);
}
.ag-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.ag-row--between {
  justify-content: space-between;
}
.ag-stack {
  display: grid;
  gap: 8px;
}
.ag-grant {
  display: grid;
  gap: 5px;
  margin-top: 8px;
  padding: 10px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 9px;
  background: var(--dsw-alias-bg-layer-1, transparent);
}
.ag-grant-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.ag-grant-title {
  font-weight: 650;
  word-break: break-word;
}
.ag-meta-grid {
  display: grid;
  grid-template-columns: minmax(76px, auto) 1fr;
  gap: 2px 8px;
  font-size: 12px;
}
.ag-meta-label {
  color: var(--dsw-alias-label-secondary, #59636e);
}
.ag-paths {
  font-family: var(--ds-font-family-code, ui-monospace, SFMono-Regular, Consolas, monospace);
  font-size: 11px;
  word-break: break-all;
}
.ag-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.25));
  border-radius: 999px;
  background: var(--dsw-alias-bg-layer-3, rgba(127, 127, 127, 0.12));
  color: var(--dsw-alias-label-secondary, inherit);
  font-size: 11px;
  white-space: nowrap;
}
.ag-badge--ok {
  color: var(--dsw-alias-state-success-primary, #1a7f37);
  border-color: currentColor;
}
.ag-badge--warn {
  color: var(--dsw-alias-state-warn-label, #9a6700);
  border-color: currentColor;
}
.ag-badge--danger {
  color: var(--dsw-alias-state-error-primary, #cf222e);
  border-color: currentColor;
}
.ag-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 28px;
  padding: 4px 10px;
  border: 1px solid var(--dsw-alias-border-l2, #d0d7de);
  border-radius: 7px;
  background: var(--dsw-alias-bg-layer-1, transparent);
  color: inherit;
  font: inherit;
  font-size: 12px;
  line-height: 1.2;
  cursor: pointer;
}
.ag-btn:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover, rgba(127, 127, 127, 0.12));
}
.ag-btn:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.ag-btn--primary {
  border-color: transparent;
  background: var(--dsw-alias-button-primary-fill, #2563eb);
  color: var(--dsw-alias-label-primary-foreground, var(--dsw-alias-label-on-color, #ffffff));
}
.ag-btn--primary:hover:not(:disabled) {
  background: var(--dsw-alias-button-primary-hover, #1d4ed8);
}
.ag-btn--danger {
  color: var(--dsw-alias-state-error-primary, #cf222e);
  border-color: currentColor;
}
.ag-btn--danger:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover-danger, rgba(207, 34, 46, 0.1));
}
.ag-btn--ghost {
  border-color: transparent;
  background: transparent;
}
.ag-btn--sm {
  min-height: 24px;
  padding: 2px 7px;
  font-size: 11px;
}
.ag-link {
  padding: 0;
  border: 0;
  background: transparent;
  color: var(--dsw-alias-link, #2563eb);
  font: inherit;
  font-size: 12px;
  text-decoration: underline;
  cursor: pointer;
}
.ag-alert {
  margin-top: 8px;
  padding: 8px 10px;
  border: 1px solid var(--dsw-alias-border-l2, #d0d7de);
  border-radius: 8px;
  font-size: 12px;
}
.ag-alert--error {
  border-color: var(--dsw-alias-state-error-primary, #cf222e);
  color: var(--dsw-alias-state-error-primary, #cf222e);
  background: rgba(207, 34, 46, 0.07);
}
.ag-alert--warn {
  border-color: var(--dsw-alias-state-warn-primary, #9a6700);
  color: var(--dsw-alias-state-warn-label, #9a6700);
  background: rgba(154, 103, 0, 0.08);
}
.ag-alert--ok {
  border-color: var(--dsw-alias-state-success-primary, #1a7f37);
  color: var(--dsw-alias-state-success-primary, #1a7f37);
  background: rgba(26, 127, 55, 0.08);
}
.ag-issues {
  margin: 4px 0 0;
  padding-left: 18px;
  font-size: 12px;
}
.ag-code {
  font-family: var(--ds-font-family-code, ui-monospace, SFMono-Regular, Consolas, monospace);
  font-size: 11px;
}
.ag-select,
.ag-input {
  max-width: 100%;
  padding: 4px 7px;
  border: 1px solid var(--dsw-alias-border-l2, #d0d7de);
  border-radius: 6px;
  background: var(--dsw-alias-bg-base, transparent);
  color: inherit;
  font: inherit;
  font-size: 12px;
}
.ag-textarea {
  box-sizing: border-box;
  width: 100%;
  min-height: 300px;
  padding: 10px;
  border: 1px solid var(--dsw-alias-border-l2, #d0d7de);
  border-radius: 8px;
  background: var(--dsw-alias-bg-base, transparent);
  color: inherit;
  font-family: var(--ds-font-family-code, ui-monospace, SFMono-Regular, Consolas, monospace);
  font-size: 12px;
  line-height: 1.45;
  tab-size: 2;
  resize: vertical;
}
.ag-settings {
  box-sizing: border-box;
  display: grid;
  gap: 14px;
  width: 100%;
  max-width: 1020px;
  padding: 0 4px 24px;
  color: var(--dsw-alias-label-primary, inherit);
  font-family: var(--dsw-font-family, system-ui, -apple-system, Segoe UI, sans-serif);
  font-size: 13px;
  line-height: 1.45;
}
.ag-settings h2,
.ag-settings h3 {
  margin: 0;
}
.ag-settings h2 {
  font-size: 18px;
}
.ag-settings h3 {
  font-size: 14px;
  font-weight: 650;
}
.ag-card {
  display: grid;
  gap: 10px;
  padding: 14px;
  border: 1px solid var(--dsw-alias-settings-card-stroke, var(--dsw-alias-border-l2, #d0d7de));
  border-radius: 12px;
  background: var(--dsw-alias-settings-card-fill, transparent);
}
.ag-table-wrap {
  max-height: 380px;
  overflow: auto;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 8px;
}
.ag-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
.ag-table th,
.ag-table td {
  padding: 6px 8px;
  border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.18));
  text-align: left;
  vertical-align: top;
  word-break: break-word;
}
.ag-table th {
  position: sticky;
  top: 0;
  z-index: 1;
  background: var(--dsw-alias-bg-layer-2, var(--dsw-alias-bg-base, #ffffff));
  color: var(--dsw-alias-label-secondary, #59636e);
  font-weight: 650;
}
.ag-approval-wrap {
  width: 100%;
  display: flex;
  justify-content: center;
}
.ag-approval-card {
  box-sizing: border-box;
  display: grid;
  gap: 10px;
  width: 100%;
  max-width: 760px;
  padding: 14px;
  border: 1px solid var(--dsw-alias-border-l2, #d0d7de);
  border-radius: 12px;
  background: var(--dsw-alias-bg-layer-2, var(--dsw-alias-bg-base, #ffffff));
  color: var(--dsw-alias-label-primary, #1f2328);
  box-shadow: var(--dsw-elevation-panel, 0 6px 20px rgba(0, 0, 0, 0.16));
  font-family: var(--dsw-font-family, system-ui, -apple-system, Segoe UI, sans-serif);
  font-size: 13px;
  line-height: 1.45;
}
.ag-approval-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.ag-approval-title {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
}
.ag-approval-detail {
  padding: 8px 10px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 8px;
  background: var(--dsw-alias-bg-layer-1, transparent);
  font-family: var(--ds-font-family-code, ui-monospace, SFMono-Regular, Consolas, monospace);
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-word;
}
.ag-approval-options {
  margin: 0;
  padding: 0;
  border: 0;
  display: grid;
  gap: 6px;
}
.ag-approval-options legend {
  margin-bottom: 4px;
  padding: 0;
  font-weight: 650;
}
.ag-radio {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 8px;
  cursor: pointer;
}
.ag-radio--selected {
  border-color: var(--dsw-alias-brand-primary, #2563eb);
  background: rgba(37, 99, 235, 0.06);
}
.ag-radio input {
  accent-color: var(--dsw-alias-brand-primary, #2563eb);
  margin: 0;
}
.ag-approval-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.ag-approval-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.ag-tabs {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
}
.ag-tab {
  padding: 6px 12px;
  border: 0;
  border-bottom: 2px solid transparent;
  border-radius: 6px 6px 0 0;
  background: transparent;
  color: var(--dsw-alias-label-secondary, #59636e);
  font: inherit;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.ag-tab:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover, rgba(127, 127, 127, 0.12));
}
.ag-tab:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.ag-tab--active {
  border-bottom-color: var(--dsw-alias-brand-primary, #2563eb);
  color: var(--dsw-alias-label-primary, inherit);
}
.ag-form {
  display: grid;
  gap: 12px;
}
.ag-fieldset {
  display: grid;
  gap: 8px;
  min-width: 0;
  margin: 0;
  padding: 10px 12px 12px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 8px;
}
.ag-fieldset > legend {
  padding: 0 4px;
  color: var(--dsw-alias-label-primary, inherit);
  font-size: 12px;
  font-weight: 650;
}
.ag-fieldset--invalid {
  border-color: var(--dsw-alias-state-error-primary, #cf222e);
}
.ag-field {
  display: grid;
  gap: 4px;
  min-width: 0;
}
.ag-field-label {
  color: var(--dsw-alias-label-primary, inherit);
  font-size: 12px;
  font-weight: 600;
}
.ag-field-hint {
  color: var(--dsw-alias-label-secondary, #59636e);
  font-size: 11px;
  line-height: 1.4;
}
.ag-field-warn {
  color: var(--dsw-alias-state-warn-label, #9a6700);
  font-size: 11px;
  line-height: 1.4;
}
.ag-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 8px;
}
.ag-input--invalid,
.ag-select--invalid,
.ag-textarea--invalid {
  border-color: var(--dsw-alias-state-error-primary, #cf222e);
}
.ag-field--invalid .ag-input,
.ag-field--invalid .ag-select,
.ag-field--invalid .ag-textarea {
  border-color: var(--dsw-alias-state-error-primary, #cf222e);
}
.ag-field--invalid .ag-suggestion-group,
.ag-field--invalid .ag-ttl-list {
  outline: 1px solid var(--dsw-alias-state-error-primary, #cf222e);
  outline-offset: 4px;
  border-radius: 4px;
}
.ag-checkbox-group {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 14px;
}
.ag-checkbox-group--invalid {
  outline: 1px solid var(--dsw-alias-state-error-primary, #cf222e);
  outline-offset: 4px;
  border-radius: 4px;
}
.ag-checkbox {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  cursor: pointer;
}
.ag-checkbox input {
  accent-color: var(--dsw-alias-brand-primary, #2563eb);
  margin: 0;
}
.ag-suggestion-group {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.ag-suggestion {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border: 1px solid var(--dsw-alias-border-l2, #d0d7de);
  border-radius: 999px;
  background: transparent;
  color: var(--dsw-alias-label-secondary, #59636e);
  font: inherit;
  font-size: 11px;
  cursor: pointer;
}
.ag-suggestion:hover:not(:disabled) {
  background: var(--dsw-alias-interactive-bg-hover, rgba(127, 127, 127, 0.12));
}
.ag-suggestion--active {
  border-color: var(--dsw-alias-brand-primary, #2563eb);
  background: var(--dsw-alias-bg-layer-3, rgba(127, 127, 127, 0.12));
  color: var(--dsw-alias-label-primary, inherit);
}
.ag-suggestion:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.ag-rule-list {
  display: grid;
  gap: 8px;
}
.ag-rule-list--invalid {
  outline: 1px solid var(--dsw-alias-state-error-primary, #cf222e);
  outline-offset: 4px;
  border-radius: 8px;
}
.ag-rule-card {
  display: grid;
  gap: 6px;
  padding: 10px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 8px;
  background: var(--dsw-alias-bg-layer-1, transparent);
}
.ag-rule-card--invalid {
  border-color: var(--dsw-alias-state-error-primary, #cf222e);
}
.ag-rule-card--editing {
  border-color: var(--dsw-alias-brand-primary, #2563eb);
}
.ag-rule-main {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.ag-rule-title {
  font-weight: 650;
  word-break: break-word;
}
.ag-rule-summary {
  color: var(--dsw-alias-label-secondary, #59636e);
  font-size: 12px;
  line-height: 1.4;
  word-break: break-word;
}
.ag-rule-actions {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}
.ag-form-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.ag-textarea--sm {
  min-height: 64px;
}
.ag-ttl-list {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.ag-chip-item {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 4px 2px 8px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 999px;
  background: var(--dsw-alias-bg-layer-3, rgba(127, 127, 127, 0.12));
  color: var(--dsw-alias-label-primary, inherit);
  font-size: 11px;
}
.ag-chip-remove {
  padding: 0 3px;
  border: 0;
  background: transparent;
  color: var(--dsw-alias-label-secondary, #59636e);
  font: inherit;
  font-size: 11px;
  line-height: 1;
  cursor: pointer;
}
.ag-chip-remove:disabled {
  opacity: 0.5;
  cursor: not-allowed;
}
.ag-tightening-row {
  display: grid;
  grid-template-columns: minmax(140px, 1fr) minmax(120px, 1fr) auto;
  align-items: end;
  gap: 6px;
  padding: 8px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 8px;
}
.ag-tightening-row.ag-rule-card--invalid {
  border-color: var(--dsw-alias-state-error-primary, #cf222e);
}
.ag-tightening-warning {
  grid-column: 1 / -1;
}
.ag-grant-issue {
  display: grid;
  gap: 10px;
  padding: 10px 12px;
  border: 1px solid var(--dsw-alias-border-l1, rgba(127, 127, 127, 0.22));
  border-radius: 8px;
  background: var(--dsw-alias-bg-layer-1, transparent);
}
.ag-grant-issue--disabled {
  opacity: 0.6;
}
.ag-hidden {
  display: none !important;
}
`

export function injectStyles(doc: Document = document): () => void {
  const existing = doc.getElementById(STYLE_ID)
  if (existing !== null) {
    return () => { /* another instance owns the shared style element */ }
  }
  const style = doc.createElement('style')
  style.id = STYLE_ID
  style.textContent = STYLES
  ;(doc.head ?? doc.documentElement).appendChild(style)
  return () => {
    if (style.parentNode !== null) style.parentNode.removeChild(style)
  }
}
