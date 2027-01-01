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

test('domain status panel, pending check, and expiry reminder hooks exist', () => {
  assert.match(html, /id="domain-status-panel"/);
  assert.match(html, /id="domain-status-summary"/);
  assert.match(html, /id="domain-status-dns"/);
  assert.match(html, /id="domain-status-ssl"/);
  assert.match(html, /id="domain-pending-notice"/);
  assert.match(html, /window\.spCheckPendingDomain = async function/);
  assert.match(html, /window\.spRenderDomainExpiry = function/);
  assert.match(html, /addEventListener\('visibilitychange', maybeCheck\)/);
});

test('AI provider test, usage cap, offline queue, template gallery, duplicate site exist', () => {
  assert.match(html, /window\.spTestAiProvider = async function/);
  assert.match(html, /id="user-ai-usage"/);
  assert.match(html, /window\.spSaveAiLimit = async function/);
  assert.match(html, /webster_offline_drafts/);
  assert.match(html, /window\.spFlushOfflineDrafts = async function/);
  assert.match(html, /window\.spDuplicateSite = async function/);
  assert.match(html, /sp-template-gallery/);
  assert.match(html, /sp-a11y-focus/);
  assert.match(html, /sp-skip-link/);
});

test('offline restore picks the newest draft and flush keeps newer cloud state', () => {
  assert.match(html, /candidates\.sort\(\(a, b\) => \(b\.ts - a\.ts\) \|\| \(b\.priority - a\.priority\)\)/);
  assert.match(html, /cloudTs > queuedTs/);
});

test('domain step one and buy action use the Cloudflare registrations link', () => {
  const link = 'https://dash.cloudflare.com/bb5fe531b7c3cc1920b379299f901b51/domains/registrations';
  assert.ok(html.includes(link));
  const count = html.split(link).length - 1;
  assert.ok(count >= 2, 'link should appear in the step one anchor and in spBuyDomain');
});

test('Kinetix template copies AI content into its motion HTML', () => {
  assert.match(html, /function spApplySpecToKinetixHtml\(html, spec, color\)/);
  assert.match(html, /spApplySpecToKinetixHtml\(custom\.data\.html, spec, color\)/);
  assert.match(html, /websiteState\.templateKey = 'kinetix'/);
  assert.ok(!html.includes("fetch('./kinetix')"));
});

test('navigation and scrollable views handle overflow', () => {
  assert.ok(html.includes('#app-workspace > div:first-child{ min-height:0; overflow-y:auto;'));
  assert.ok(html.includes('overflow-x:auto;overflow-y:hidden;'));
  assert.ok(html.includes('#auth-section > .auth-shell{ margin:auto; }'));
  assert.ok(html.includes('#gemini-starter-view{ justify-content:safe center; }'));
});
