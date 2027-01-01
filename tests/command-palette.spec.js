import { test, expect } from '@playwright/test';

function setupPlan(page) {
  return page.evaluate(() => {
    window.websiteState = {
      brandName: 'Test Brand',
      sitePlan: {
        brandName: 'Test Brand',
        tagline: 'A tagline',
        pages: [{ path: '/', title: 'Home', sections: [{ type: 'hero', headline: 'Hi', subheadline: 'sub', paragraphs: ['para'], items: [{ title: 'Item', desc: 'desc' }] }] }],
        nav: [{ label: 'Home', path: '/' }]
      }
    };
  });
}

test.describe('Command-palette actions', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('webster-onboarded', '1'));
  });

  test('find and replace updates plan text', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    const answers = ['Hi', 'Hello'];
    page.on('dialog', async (d) => { await d.accept(answers.shift()); });
    await page.evaluate(() => window.spFindReplace());
    const title = await page.evaluate(() => window.websiteState.sitePlan.pages[0].sections[0].headline);
    expect(title).toBe('Hello');
  });

  test('edit 404 stores html', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    page.on('dialog', async (d) => { await d.accept('<h1>nope</h1>'); });
    await page.evaluate(() => window.spEdit404());
    const html = await page.evaluate(() => window.websiteState.sitePlan.notFoundHtml);
    expect(html).toBe('<h1>nope</h1>');
  });

  test('favicon sets plan favicon', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    page.on('dialog', async (d) => { await d.accept('Z'); });
    await page.evaluate(() => window.spFavicon());
    const fav = await page.evaluate(() => window.websiteState.sitePlan.favicon);
    expect(fav).toContain('data:image/png');
  });

  test('OG image sets plan ogImage', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    await page.evaluate(() => window.spOgImage());
    const og = await page.evaluate(() => window.websiteState.sitePlan.ogImage);
    expect(og).toContain('data:image/png');
  });

  test('page code stores head and body code', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    const answers = ['1', '<meta x>', '<script>y</script>'];
    page.on('dialog', async (d) => { await d.accept(answers.shift()); });
    await page.evaluate(() => window.spPageCode());
    const r = await page.evaluate(() => ({ h: window.websiteState.sitePlan.pages[0].headCode, b: window.websiteState.sitePlan.pages[0].bodyCode }));
    expect(r.h).toBe('<meta x>');
    expect(r.b).toBe('<script>y</script>');
  });

  test('site search returns matching pages', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    const res = await page.evaluate(() => window.spSiteSearch('para'));
    expect(res.length).toBe(1);
    expect(res[0].path).toBe('/');
  });

  test('AI SEO pass calls aiChat and sets seo fields', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    await page.evaluate(() => {
      window.SparkWebster = window.SparkWebster || {};
      window.SparkWebster.aiChat = async () => ({ text: '{"seoTitle":"T","seoDescription":"D"}' });
    });
    await page.evaluate(() => window.spAiSeoPass());
    await page.waitForTimeout(200);
    const r = await page.evaluate(() => ({ t: window.websiteState.sitePlan.pages[0].seoTitle, d: window.websiteState.sitePlan.pages[0].seoDescription }));
    expect(r.t).toBe('T');
    expect(r.d).toBe('D');
  });

  test('analytics breakdown calls endpoint', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    await page.evaluate(() => {
      window.SparkFirebase = { auth: { currentUser: { uid: 'u1', getIdToken: async () => 't' } } };
      window.SparkWebster = window.SparkWebster || {};
      window.SparkWebster.callCloudflare = async (path) => {
        window.__bp = path;
        return { referrers: [{ referrer: 'x', views: 3 }], devices: [{ device: 'desktop', views: 3 }] };
      };
      window.spSiteId = () => 'site';
    });
    await page.evaluate(() => window.spAnalyticsBreakdown());
    await page.waitForTimeout(200);
    const p = await page.evaluate(() => window.__bp);
    expect(p).toContain('/api/analytics/breakdown');
  });

  test('form conversion calls summary endpoint', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await setupPlan(page);
    await page.evaluate(() => {
      window.SparkFirebase = { auth: { currentUser: { uid: 'u1', getIdToken: async () => 't' } } };
      window.SparkWebster = window.SparkWebster || {};
      window.SparkWebster.callCloudflare = async (path) => {
        window.__cp = path;
        return { views: 10, submissions: 2 };
      };
      window.spSiteId = () => 'site';
    });
    await page.evaluate(() => window.spFormConversion());
    await page.waitForTimeout(200);
    const p = await page.evaluate(() => window.__cp);
    expect(p).toContain('/api/analytics/summary');
  });
});
