// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

const SEED_PASSWORD =
  process.env.E2E_SEED_PASSWORD || 'QaTestPassword123!';

const PUBLIC_PAGES = [
  '/',
  '/map',
  '/about',
  '/changelog',
  '/terms',
  '/privacy',
  '/login',
  '/register',
  '/auth/forgot-password',
];

const VIEWPORTS = [
  { name: 'iphone', width: 390, height: 844 },
  { name: 'pixel', width: 412, height: 915 },
  { name: 'tablet', width: 810, height: 1080 },
  { name: 'desktop', width: 1280, height: 800 },
];

async function loginAs(page, email) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', SEED_PASSWORD);
  await Promise.all([
    page.waitForURL(/\/dashboard/, { timeout: 15000 }),
    page.click('button[type="submit"]'),
  ]);
}

test.describe('Full navigation, guards, and multi-viewport checks', () => {
  test('public routes have valid titles, links, anchors, and branded error pages', async ({
    page,
  }) => {
    const checkedLinks = new Set();
    for (const route of PUBLIC_PAGES) {
      const resp = await page.goto(route, { waitUntil: 'domcontentloaded' });
      expect(resp?.status(), `HTTP status on ${route}`).toBeLessThan(400);
      await expect(page).toHaveTitle(/.+/);

      const dom = await page.evaluate(() => {
        const links = Array.from(document.querySelectorAll('a[href]')).map((a) => ({
          href: a.getAttribute('href') || '',
          bsToggle: a.getAttribute('data-bs-toggle') || '',
        }));
        const ids = new Set(Array.from(document.querySelectorAll('[id]')).map((el) => el.id));
        const brokenHashes = links
          .filter((l) => l.href.startsWith('#') && l.href.length > 1 && !l.bsToggle)
          .filter((l) => !ids.has(l.href.slice(1)));
        const deadHashes = links.filter((l) => l.href === '#' && !l.bsToggle);
        return { links, brokenHashes, deadHashes };
      });

      expect(dom.brokenHashes, `Broken # anchors on ${route}`).toEqual([]);
      expect(dom.deadHashes, `Dead # links on ${route}`).toEqual([]);

      for (const l of dom.links) {
        if (
          !l.href ||
          l.href.startsWith('#') ||
          l.href.startsWith('mailto:') ||
          l.href.startsWith('tel:') ||
          l.href.startsWith('/auth/google') ||
          /^https?:\/\//i.test(l.href) ||
          checkedLinks.has(l.href)
        ) {
          continue;
        }
        checkedLinks.add(l.href);
        const linkResp = await page.request.get(l.href, {
          maxRedirects: 5,
          failOnStatusCode: false,
        });
        expect(linkResp.status(), `Broken link ${l.href} from ${route}`).toBeLessThan(400);
      }
    }

    // Verify branded HTML 400 pages on missing/invalid auth tokens (not bare text)
    for (const [ep, expectedText] of [
      ['/auth/verify-email', 'Verification Link Incomplete'],
      ['/auth/reset-password', 'Reset Link Incomplete'],
    ]) {
      const resp = await page.goto(ep, { waitUntil: 'domcontentloaded' });
      expect(resp?.status(), `Status on ${ep}`).toBe(400);
      await expect(page.locator('main')).toContainText(expectedText);
      await expect(page.locator('main a[href]')).toHaveCount(1);
    }

    // Verify /auth/google never redirects to an empty client_id when OAuth is unconfigured
    const gResp = await page.request.get('/auth/google', {
      maxRedirects: 0,
      failOnStatusCode: false,
    });
    if (gResp.status() >= 300 && gResp.status() < 400) {
      expect(gResp.headers()['location'] || '').not.toContain('client_id=&');
    } else {
      expect(gResp.status()).toBe(503);
    }
  });

  test('authenticated CSRF enforcement and /platform OAuth guard', async ({ page }) => {
    await loginAs(page, 'qa-site-admin@example.org');

    const protectedPosts = [
      '/claim_swarm',
      '/unclaim_swarm',
      '/assign_swarm',
      '/update_swarm_status',
      '/admin/approve_user',
      '/admin/reject_user',
      '/admin/delete_swarm',
      '/admin/promote_user',
      '/demo/generate_sample_data',
    ];
    for (const ep of protectedPosts) {
      const status = await page.evaluate(async (url) => {
        const r = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: 'swarmID=qa-swarm-a&id=qa-swarm-a&userID=u-none&status=Verified',
          redirect: 'manual',
        });
        return r.status;
      }, ep);
      expect(status, `Missing CSRF on ${ep}`).toBe(403);
    }

    const platStatus = await page.evaluate(async () => {
      const r = await fetch('/platform', { redirect: 'manual' });
      return r.status;
    });
    expect(platStatus, 'Password site_admin must get 403 on /platform').toBe(403);

    // Multi-viewport overflow check on /admin, /swarmlist, /collectorsmap
    for (const route of ['/admin', '/swarmlist', '/collectorsmap']) {
      for (const vp of VIEWPORTS) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.goto(route, { waitUntil: 'domcontentloaded' });
        await page.waitForTimeout(200);
        const overflow = await page.evaluate(
          () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        );
        expect(overflow, `Horizontal overflow on ${route} @ ${vp.name}`).toBeLessThanOrEqual(1);
      }
    }
  });

  test('collector login redirect, role-aware footer, and OpenFreeMap font stack', async ({
    page,
  }) => {
    const font404s = [];
    page.on('response', (r) => {
      if (r.url().includes('tiles.openfreemap.org/fonts/') && r.status() >= 400) {
        font404s.push(`${r.status()} ${r.url()}`);
      }
    });

    await loginAs(page, 'qa-collector-a@example.org');

    // Signed-in /login redirects to /dashboard
    await page.goto('/login', { waitUntil: 'domcontentloaded' });
    await expect(page).toHaveURL(/\/dashboard/);

    // Footer shows Dashboard instead of Admin sign-in for signed-in collector
    await expect(page.locator('footer a[href="/login?role=site_admin"]')).toHaveCount(0);
    await expect(page.locator('footer a[href="/dashboard"]')).toHaveCount(1);

    // Collectors map never requests missing DIN Offc Pro glyphs
    await page.goto('/collectorsmap', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(1000);
    expect(font404s).toEqual([]);
  });

  test('phone throttle surfaces plain-text message instead of raw JSON', async ({ page }) => {
    const dialogs = [];
    page.on('dialog', async (d) => {
      dialogs.push(d.message());
      await d.accept();
    });

    await page.route('**/confirm_swarm', async (route) => {
      await route.fulfill({
        status: 429,
        contentType: 'application/json',
        body: JSON.stringify({
          error: 'Too many reports from this phone number recently — please call your local club directly if urgent.',
        }),
      });
    });

    await page.goto('/map', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(400);
    await page.click('#reportSwarmBtn');
    await page.waitForSelector('#reportSwarmModal.show');
    await page.fill('#reporterName', 'Throttle Tester');
    await page.fill('#reporterPhone', '416-555-3939');
    await page.fill('#intersection', 'Queen & Spadina');
    await page.fill('#description', 'Checking plain-text 429 alert');
    await page.evaluate(() => {
      document.getElementById('latitude').value = '43.6487';
      document.getElementById('longitude').value = '-79.3963';
    });
    await page.click('button[form="reportSwarmForm"]');
    await expect.poll(() => dialogs.length, { timeout: 10000 }).toBeGreaterThan(0);
    expect(dialogs[0]).toContain('Too many reports from this phone number recently');
    expect(dialogs[0]).not.toContain('{"error"');
  });
});
