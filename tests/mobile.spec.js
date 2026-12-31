import { test, expect } from '@playwright/test';

for (const theme of ['light', 'dark', 'amoled']) {
  test(`mobile layout has no horizontal overflow - ${theme}`, async ({ page }) => {
    await page.addInitScript((t) => localStorage.setItem('webster-theme', t), theme);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await page.waitForTimeout(2000);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  });

  test(`mobile bottom nav is visible - ${theme}`, async ({ page }) => {
    await page.addInitScript((t) => localStorage.setItem('webster-theme', t), theme);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await page.waitForTimeout(2000);
    await page.evaluate(() => {
      const ws = document.getElementById('app-workspace');
      if (ws) ws.classList.remove('hidden');
    });
    await page.waitForTimeout(300);
    await expect(page.locator('.oneui-bottom-nav')).toBeVisible();
  });
}
