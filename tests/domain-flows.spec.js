import { test, expect } from '@playwright/test';

test.describe('Domain and AI provider flows', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('webster-onboarded', '1'));
  });

  test('domain status panel shows DNS, SSL, and live state', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(async () => {
      window.SparkWebster.domainStatus = async () => ({
        domain: 'shop.example', mapped: true, live: true, status: 'live',
        dns: { exists: true, type: 'CNAME', target: 'spark-webster.sparkx.workers.dev', proxied: true }
      });
      document.getElementById('user-domain-display').textContent = 'shop.example';
      document.getElementById('app-workspace').classList.remove('hidden');
      document.getElementById('domain-view').classList.remove('hidden');
      await window.spDomainStatus('shop.example', true);
    });
    const panel = page.locator('#domain-status-panel');
    await expect(panel).toBeVisible();
    await expect(page.locator('#domain-status-summary')).toHaveText('Live');
    await expect(page.locator('#domain-status-dns')).toContainText('CNAME');
    await expect(page.locator('#domain-status-ssl')).toHaveText('Active');
  });

  test('pending domain auto-verifies on return and moves to step two', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    const result = await page.evaluate(async () => {
      localStorage.setItem('webster_pending_domain', 'pending.example');
      window.SparkFirebase = { auth: { currentUser: { uid: 'u1', getIdToken: async () => 't' } } };
      window.__usedDomain = null;
      window.SparkWebster.verifyDomainPurchase = async () => ({ purchased: true, expiresAt: new Date(Date.now() + 10 * 86400000).toISOString() });
      window.spUseDomain = async (name) => { window.__usedDomain = name; return true; };
      const ok = await window.spCheckPendingDomain(false);
      return { ok, used: window.__usedDomain, pending: localStorage.getItem('webster_pending_domain') };
    });
    expect(result.ok).toBe(true);
    expect(result.used).toBe('pending.example');
    expect(result.pending).toBeNull();
  });

  test('template gallery shows cards and closes', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(() => window.spShowTemplates());
    const dialog = page.getByRole('dialog', { name: 'Template gallery' });
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Coffee shop');
    await dialog.getByRole('button', { name: 'Close template gallery' }).click();
    await expect(dialog).toHaveCount(0);
  });

  test('custom provider test button calls the test endpoint', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    const result = await page.evaluate(async () => {
      window.SparkFirebase = { auth: { currentUser: { uid: 'u1', getIdToken: async () => 't' } } };
      window.__testCall = null;
      window.SparkWebster.callCloudflare = async (path, opts) => {
        if (path.startsWith('/api/user/ai-usage')) return { month: '2027-01', used: 1, limit: 200 };
        window.__testCall = { path, opts };
        return { ok: true, model: 'demo-model', text: 'OK' };
      };
      document.getElementById('user-ai-api-key').value = 'secret';
      document.getElementById('user-ai-base-url').value = 'https://provider.example/v1';
      document.getElementById('user-ai-model').value = 'demo-model';
      await window.spTestAiProvider();
      return { call: window.__testCall, status: document.getElementById('user-ai-status').textContent };
    });
    expect(result.call.path).toBe('/api/user/ai-provider/test');
    expect(result.status).toContain('Connection OK');
  });

  test('newer queued offline draft wins over an older cloud draft', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    const result = await page.evaluate(async () => {
      window.SparkFirebase = { auth: { currentUser: { uid: 'u1', getIdToken: async () => 't' } } };
      const siteId = window.spSiteId();
      const sections = JSON.parse(JSON.stringify(websiteState.sections || []));
      const older = new Date(Date.now() - 60000).toISOString();
      const newer = new Date().toISOString();

      localStorage.removeItem('webster_local_draft');
      localStorage.setItem('webster_offline_drafts', JSON.stringify({
        [siteId]: { siteId, state: JSON.stringify({ brandName: 'Queued Newer', sections }), savedAt: newer }
      }));
      window.SparkWebster.loadDraft = async () => ({
        draft: { state: JSON.stringify({ brandName: 'Cloud Older', sections }), savedAt: older }
      });
      window.__spDraftRestored = false;
      const ok = await window.spRestoreDraft();
      const first = websiteState.brandName;

      const olderQueue = new Date(Date.now() - 120000).toISOString();
      const newerCloud = new Date().toISOString();
      localStorage.setItem('webster_offline_drafts', JSON.stringify({
        [siteId]: { siteId, state: JSON.stringify({ brandName: 'Queue Older', sections }), savedAt: olderQueue }
      }));
      window.SparkWebster.loadDraft = async () => ({
        draft: { state: JSON.stringify({ brandName: 'Cloud Newer', sections }), savedAt: newerCloud }
      });
      window.__spDraftRestored = false;
      const ok2 = await window.spRestoreDraft();
      return { ok, first, ok2, second: websiteState.brandName };
    });
    expect(result.ok).toBe(true);
    expect(result.first).toBe('Queued Newer');
    expect(result.ok2).toBe(true);
    expect(result.second).toBe('Cloud Newer');
  });
});
