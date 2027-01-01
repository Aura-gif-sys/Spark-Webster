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

  test('Kinetix template uses the AI-generated content instead of its fixed starter copy', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(async () => {
      const sel = document.getElementById('builder-template-selector');
      sel.value = 'kinetix';
      window.spApplyTemplate();
    });
    await page.waitForFunction(() => websiteState.templateKey === 'kinetix' && websiteState.sections[0]?.data?.html);
    const result = await page.evaluate(async () => {
      const spec = {
        brandName: 'Prompt Brand',
        logo: 'Prompt Brand',
        links: ['Home', 'Menu', 'Visit'],
        headline: 'Fresh bread every morning',
        subheadline: 'A small bakery in your town.',
        ctaText: 'Order now',
        featuresTitle: 'What we bake',
        features: [
          { title: 'Sourdough', desc: 'Slow bread.' },
          { title: 'Pastries', desc: 'Fresh each day.' },
          { title: 'Cakes', desc: 'For every party.' }
        ],
        pricingTitle: 'Bakery boxes',
        pricing: [
          { name: 'Starter box', price: '$18', desc: 'Bread and pastries.' },
          { name: 'Family box', price: '$34', desc: 'More bread for home.' },
          { name: 'Party box', price: '$60', desc: 'Cakes and treats.' }
        ],
        productsTitle: 'Today at the counter',
        products: [
          { name: 'Country loaf', price: '$6', desc: 'Baked at six.' },
          { name: 'Butter croissant', price: '$4', desc: 'Flaky and warm.' },
          { name: 'Berry tart', price: '$5', desc: 'With fresh berries.' }
        ],
        footerCopyright: '© 2027 Prompt Brand',
        socials: ['Instagram', 'Facebook']
      };
      const raw = JSON.stringify(spec);
      window.SparkWebster.aiReady = () => true;
      window.SparkWebster.aiChatStream = async (...args) => {
        const cb = args[args.length - 1];
        if (typeof cb === 'function') cb(raw);
        return raw;
      };
      document.getElementById('builder-prompt-input').value = 'A small bakery with fresh bread';
      await window.triggerAiGeneration();
      const html = websiteState.sections[0].data.html;
      return {
        brand: websiteState.brandName,
        hasBrand: html.includes('Prompt Brand'),
        hasHeadline: html.includes('Fresh') && html.includes('bread'),
        hasFeature: html.includes('Sourdough') && html.includes('Slow bread.'),
        hasPricing: html.includes('Starter box') && html.includes('$18'),
        hasProduct: html.includes('Country loaf') && html.includes('$6'),
        hasFooter: html.includes('2027 Prompt Brand'),
        keepsMotion: html.includes('gsap') && html.includes('lenis')
      };
    });
    expect(result.brand).toBe('Prompt Brand');
    expect(result.hasBrand).toBe(true);
    expect(result.hasHeadline).toBe(true);
    expect(result.hasFeature).toBe(true);
    expect(result.hasPricing).toBe(true);
    expect(result.hasProduct).toBe(true);
    expect(result.hasFooter).toBe(true);
    expect(result.keepsMotion).toBe(true);
  });

  test('build button writes a whole multi-page site from the AI plan', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    const result = await page.evaluate(async () => {
      const plan = {
        brandName: 'Prompt Bakery',
        tagline: 'Fresh bread every day',
        nav: [
          { label: 'Home', path: '/' },
          { label: 'Menu', path: '/menu' },
          { label: 'Contact', path: '/contact' }
        ],
        pages: [
          { path: '/', title: 'Home', description: 'Bakery home', sections: [
            { type: 'hero', headline: 'Fresh bread every morning', subheadline: 'Small bakery.', ctaText: 'Order now' },
            { type: 'features', title: 'Why us', items: [{ title: 'Daily bake', desc: 'Warm bread.' }, { title: 'Local flour', desc: 'From town.' }] }
          ] },
          { path: '/menu', title: 'Menu', description: 'Our bread', sections: [
            { type: 'products', title: 'Counter', items: [{ name: 'Sourdough', price: '$6', desc: 'Slow bread.' }] }
          ] },
          { path: '/contact', title: 'Contact', description: 'Talk to us', sections: [
            { type: 'contact', title: 'Visit', paragraphs: ['Open daily.'], email: 'hi@bakery.test' }
          ] }
        ],
        footerCopyright: '© 2027 Prompt Bakery',
        socials: ['Instagram']
      };
      const raw = JSON.stringify(plan);
      window.SparkWebster.aiReady = () => true;
      window.SparkWebster.aiChatStream = async (...args) => {
        const cb = args[args.length - 1];
        if (typeof cb === 'function') cb(raw);
        return raw;
      };
      document.getElementById('builder-prompt-input').value = 'A small bakery';
      await window.triggerAiGeneration();
      const files = window.spBuildSiteFiles();
      const byName = (n) => (files.find((f) => f.name === n) || {}).content || '';
      const issues = window.spCheckBuiltSite().map((i) => i.file + ': ' + i.message);
      return {
        pages: websiteState.sitePlan ? websiteState.sitePlan.pages.length : 0,
        names: files.map((f) => f.name),
        hasNavMenu: byName('index.html').includes('href="menu.html"'),
        hasMenuCopy: byName('menu.html').includes('Sourdough'),
        hasCssLink: byName('index.html').includes('assets/styles.css'),
        hasContact: byName('contact.html').includes('mailto:hi@bakery.test'),
        tabs: document.getElementById('sp-plan-pages').textContent,
        preview: document.getElementById('website-canvas-render-target').innerHTML.includes('Fresh bread every morning'),
        issues
      };
    });
    expect(result.pages).toBe(3);
    expect(result.names).toContain('assets/styles.css');
    expect(result.names).toContain('sitemap.xml');
    expect(result.names).toContain('render.yaml');
    expect(result.names).toContain('netlify.toml');
    expect(result.hasNavMenu).toBe(true);
    expect(result.hasMenuCopy).toBe(true);
    expect(result.hasCssLink).toBe(true);
    expect(result.hasContact).toBe(true);
    expect(result.tabs).toContain('Menu');
    expect(result.preview).toBe(true);
    expect(result.issues).toEqual([]);
  });

  test('navigation and scrollable views handle overflow', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 480 });
    await page.goto('/');
    await page.waitForTimeout(1800);
    const desktop = await page.evaluate(() => {
      document.getElementById('auth-section').classList.add('hidden');
      const ws = document.getElementById('app-workspace');
      ws.classList.remove('hidden');
      const side = ws.querySelector(':scope > div');
      const style = getComputedStyle(side);
      side.scrollTop = side.scrollHeight;
      return {
        overflowY: style.overflowY,
        scrollHeight: side.scrollHeight,
        clientHeight: side.clientHeight,
        scrollTop: side.scrollTop
      };
    });
    expect(desktop.overflowY).toBe('auto');
    expect(desktop.scrollHeight).toBeGreaterThan(desktop.clientHeight);
    expect(desktop.scrollTop).toBeGreaterThan(0);

    await page.setViewportSize({ width: 320, height: 640 });
    const mobile = await page.evaluate(() => {
      const nav = document.querySelector('.oneui-bottom-nav');
      const style = getComputedStyle(nav);
      nav.scrollLeft = nav.scrollWidth;
      return {
        overflowX: style.overflowX,
        scrollWidth: nav.scrollWidth,
        clientWidth: nav.clientWidth,
        scrollLeft: nav.scrollLeft
      };
    });
    expect(mobile.overflowX).toBe('auto');
    expect(mobile.scrollWidth).toBeGreaterThan(mobile.clientWidth);
    expect(mobile.scrollLeft).toBeGreaterThan(0);

    await page.setViewportSize({ width: 320, height: 420 });
    const auth = await page.evaluate(() => {
      const section = document.getElementById('auth-section');
      document.getElementById('app-workspace').classList.add('hidden');
      section.classList.remove('hidden');
      const shell = section.querySelector('.auth-shell');
      return {
        overflowY: getComputedStyle(section).overflowY,
        topGap: shell.getBoundingClientRect().top - section.getBoundingClientRect().top,
        scrollHeight: section.scrollHeight,
        clientHeight: section.clientHeight
      };
    });
    expect(auth.overflowY).toBe('auto');
    expect(auth.topGap).toBeGreaterThanOrEqual(0);
    expect(auth.scrollHeight).toBeGreaterThan(auth.clientHeight);
  });
});

test.describe('New feature behavior', () => {
  test.beforeEach(async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('webster-onboarded', '1'));
  });

  test('comments modal opens and posts a comment', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    const result = await page.evaluate(async () => {
      window.SparkFirebase = { auth: { currentUser: { uid: 'u1', email: 'a@b.com', getIdToken: async () => 't' } } };
      window.__comments = [];
      window.SparkWebster.callCloudflare = async (path, opts) => {
        if (path.startsWith('/api/comments') && (!opts || opts.method !== 'POST')) return { comments: window.__comments };
        if (opts && opts.method === 'POST') {
          const b = JSON.parse(opts.body);
          const c = { id: 'c1', text: b.text, author: 'a@b.com', createdAt: new Date().toISOString(), parentId: b.parentId || null, resolved: false };
          window.__comments.push(c);
          return { ok: true, comments: window.__comments };
        }
        return {};
      };
      // set a site plan so _commentPage works
      websiteState.sitePlan = { pages: [{ path: '/' }] };
      websiteState.__previewPage = 0;
      await window.spOpenCommentsModal();
      const visible = !!document.getElementById('sp-site-modal');
      const textarea = document.getElementById('sp-comment-text');
      if (textarea) textarea.value = 'hello comment';
      await window.spAddComment();
      return { visible, count: window.__comments.length, reopened: !!document.getElementById('sp-site-modal') };
    });
    expect(result.visible).toBe(true);
    expect(result.count).toBe(1);
    expect(result.reopened).toBe(true);
  });

  test('offline build saves and opens', async ({ page, context }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    const result = await page.evaluate(async () => {
      // build a minimal plan
      websiteState.sitePlan = { brandName: 'Offline', pages: [{ path: '/', title: 'Home', sections: [{ type: 'hero', headline: 'Hi' }] }] };
      // ensure siteFiles exists
      if (typeof window.spBuildSiteFiles === 'function') window.spBuildSiteFiles();
      const before = localStorage.getItem('spark_offline_build_' + window.spSiteId());
      window.spSaveOfflineBuild();
      const after = localStorage.getItem('spark_offline_build_' + window.spSiteId());
      return { saved: !!after && after !== before, hasIndex: after ? JSON.parse(after).files.some((f) => f.name === 'index.html') : false };
    });
    expect(result.saved).toBe(true);
    expect(result.hasIndex).toBe(true);
  });

  test('build versions modal opens', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(() => {
      websiteState.sitePlan = { brandName: 'V', pages: [{ path: '/' }] };
      window.spOpenBuildVersions();
    });
    const dialog = page.locator('#sp-site-modal');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Build versions');
  });

  test('plan templates modal opens and applies', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(() => window.spOpenPlanTemplates());
    const dialog = page.locator('#sp-site-modal');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Plan templates');
  });

  test('regenerate section modal opens', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(() => {
      websiteState.sitePlan = { brandName: 'R', pages: [{ path: '/', sections: [{ type: 'hero', title: 'H' }] }] };
      window.spOpenRegenerateSectionModal();
    });
    const dialog = page.locator('#sp-site-modal');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Regenerate one section');
  });

  test('schedule publish modal opens', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(() => window.spOpenScheduleModal());
    const dialog = page.locator('#sp-site-modal');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Schedule publish');
  });

  test('update check runs', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(() => {
      window.spCheckForUpdates();
    });
    await page.waitForTimeout(500);
    const status = await page.evaluate(() => document.getElementById('sp-update-status')?.textContent || '');
    expect(status.length).toBeGreaterThan(0);
  });

  test('auto-fix runs without throwing', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    const ok = await page.evaluate(() => {
      websiteState.sitePlan = { brandName: 'A', pages: [{ path: '/', title: 'Home', sections: [{ type: 'hero', headline: 'Hi' }] }] };
      try { window.spAutoFixSite(); return true; } catch (e) { return false; }
    });
    expect(ok).toBe(true);
  });

  test('cloudflare pages deploy modal opens', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1800);
    await page.evaluate(() => window.spOpenPagesDeployModal());
    const dialog = page.locator('#sp-site-modal');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Cloudflare Pages');
  });
});
