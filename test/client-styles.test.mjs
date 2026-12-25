import { test } from 'node:test';
import assert from 'node:assert/strict';
import { STYLES } from '../src/client/ui/styles.ts';

test('primary button uses DSH primary foreground token for contrast on DSH primary fill', () => {
  const block = /\.ag-btn--primary\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(block, /background:\s*var\(--dsw-alias-button-primary-fill/);
  assert.match(block, /color:\s*var\(--dsw-alias-label-primary-foreground/);
  assert.match(block, /var\(--dsw-alias-label-on-color,\s*#ffffff\)/);
});

test('policy editor controls use DSH tokens, focus rings and invalid-field styling', () => {
  assert.match(STYLES, /\.ag-tab:focus-visible/);
  assert.match(STYLES, /\.ag-suggestion:focus-visible/);
  assert.match(STYLES, /\.ag-checkbox input:focus-visible/);
  const tabs = /\.ag-tabs\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(tabs, /border-bottom:\s*1px solid var\(--dsw-alias-border-l1/);
  const active = /\.ag-tab--active\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(active, /var\(--dsw-alias-brand-primary/);
  const invalid = /\.ag-input--invalid,\s*\.ag-select--invalid,\s*\.ag-textarea--invalid\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(invalid, /border-color:\s*var\(--dsw-alias-state-error-primary/);
  const fieldInvalid = /\.ag-field--invalid \.ag-input,\s*\.ag-field--invalid \.ag-select,\s*\.ag-field--invalid \.ag-textarea\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(fieldInvalid, /border-color:\s*var\(--dsw-alias-state-error-primary/);
  const ttlInvalid = /\.ag-field--invalid \.ag-suggestion-group,\s*\.ag-field--invalid \.ag-ttl-list\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(ttlInvalid, /var\(--dsw-alias-state-error-primary/);
  const ruleInvalid = /\.ag-rule-card--invalid\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(ruleInvalid, /var\(--dsw-alias-state-error-primary/);
  const checkbox = /\.ag-checkbox input\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(checkbox, /accent-color:\s*var\(--dsw-alias-brand-primary/);
});

test('grant issue form styles use DSH tokens and disabled state', () => {
  const form = /\.ag-grant-issue\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(form, /border:\s*1px solid var\(--dsw-alias-border-l1/);
  assert.match(form, /background:\s*var\(--dsw-alias-bg-layer-1/);
  assert.match(form, /border-radius:\s*8px/);
  const disabled = /\.ag-grant-issue--disabled\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(disabled, /opacity:\s*0\.6/);
  assert.match(STYLES, /\.ag-input:focus-visible/);
  assert.match(STYLES, /\.ag-textarea:focus-visible/);
});
