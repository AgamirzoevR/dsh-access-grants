import { test } from 'node:test';
import assert from 'node:assert/strict';
import { STYLES } from '../src/client/ui/styles.ts';

test('primary button uses DSH primary foreground token for contrast on DSH primary fill', () => {
  const block = /\.ag-btn--primary\s*\{([^}]*)\}/.exec(STYLES)?.[1] ?? '';
  assert.match(block, /background:\s*var\(--dsw-alias-button-primary-fill/);
  assert.match(block, /color:\s*var\(--dsw-alias-label-primary-foreground/);
  assert.match(block, /var\(--dsw-alias-label-on-color,\s*#ffffff\)/);
});
