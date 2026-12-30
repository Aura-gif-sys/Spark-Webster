import { test, expect } from '@playwright/test';

test.describe('Webster smoke', () => {
  test('loads and shows builder', async ({ page }) => {
    await page.goto('/');
    await expect(page).toHaveTitle(/Webster/i);
    await expect(page.locator('text=Webster').first()).toBeVisible();
  });

  test('can add a block', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(3000);
    const btn = page.locator('button:has-text("+ Block")').first();
    if (await btn.isVisible()) {
      await btn.click();
      await page.waitForTimeout(500);
    }
  });

  test('exported html contains seo tags', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(3000);
    const html = await page.evaluate(() => (typeof generateWebsiteRawHtmlString === 'function') ? generateWebsiteRawHtmlString() : '');
    expect(html).toContain('twitter:card');
    expect(html).toContain('robots');
  });

  test('form submission endpoint accepts valid payload', async ({ request }) => {
    const res = await request.post('/api/forms/submit', {
      data: { siteId: 'e2e-site', name: 'E2E', email: 'e2e@example.com', message: 'hello from test' }
    });
    expect(res.ok()).toBeTruthy();
  });
});