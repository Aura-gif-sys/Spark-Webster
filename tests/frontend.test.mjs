import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');

test('signed-out auth branch updates sync badge', () => {
  assert.match(html, /syncStatusText\.textContent = 'Sign in to sync'/);
  assert.match(html, /bg-blue-50 text-blue-700 border border-blue-100/);
});

test('mobile composer clears fixed bottom nav', () => {
  assert.match(html, /bottom-20/);
});
