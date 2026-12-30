// Playwright smoke test (run with: npx playwright test tests/smoke.spec.js)
import { test, expect } from '@playwright/test';

test('home page loads and shows Webster', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveTitle(/Webster/i);
  await expect(page.locator('body')).toBeVisible();
});

test('auth screen is visible', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#auth-section')).toBeVisible();
});