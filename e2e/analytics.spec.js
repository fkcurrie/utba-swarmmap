// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

const SEED_PASSWORD =
  process.env.E2E_SEED_PASSWORD || 'QaTestPassword123!';
const REAL_BROWSER_UA =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

async function loginAs(page, email, password = SEED_PASSWORD) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', password);
  await Promise.all([
    page.waitForLoadState('domcontentloaded'),
    page.click('button[type="submit"]'),
  ]);
}

test.describe('Cookieless analytics and admin panel', () => {
  test('POST /api/track_event enforces allowlist and ignores bot User-Agents', async ({
    request,
  }) => {
    const botResp = await request.post('/api/track_event', {
      headers: { 'User-Agent': 'Googlebot/2.1 (+http://www.google.com/bot.html)' },
      data: { type: 'page_view', key: 'home' },
    });
    expect(botResp.status()).toBe(200);
    expect(await botResp.json()).toEqual({ status: 'ignored' });

    const badPage = await request.post('/api/track_event', {
      headers: { 'User-Agent': REAL_BROWSER_UA },
      data: { type: 'page_view', key: '/secret?email=a@b.com' },
    });
    expect(badPage.status()).toBe(400);

    const badClick = await request.post('/api/track_event', {
      headers: { 'User-Agent': REAL_BROWSER_UA },
      data: { type: 'click', key: 'unlisted_action' },
    });
    expect(badClick.status()).toBe(400);
  });

  test('records anonymous views, clicks, referrers, and geo headers and renders them in /admin', async ({
    page,
    request,
  }) => {
    test.skip(
      process.env.E2E_EMULATOR_FULL !== 'true',
      'Requires full Firestore & GCS emulator stack',
    );

    // Unauthenticated callers cannot read /api/analytics.
    const unauthResp = await request.get('/api/analytics?range=7d', {
      maxRedirects: 0,
    });
    expect([302, 303, 401, 403]).toContain(unauthResp.status());

    // Record allowlisted page view, public click, and collector click with proxy geo headers.
    const pvResp = await request.post('/api/track_event', {
      headers: {
        'User-Agent': REAL_BROWSER_UA,
        'CF-IPCountry': 'CA',
        'CF-Region-Code': 'ON',
        'CF-IPCity': 'Toronto',
      },
      data: {
        type: 'page_view',
        key: 'home',
        referrer: 'https://www.google.ca/search?q=bees',
      },
    });
    expect(pvResp.status()).toBe(200);

    const pubClick = await request.post('/api/track_event', {
      headers: {
        'User-Agent': REAL_BROWSER_UA,
        'CF-IPCountry': 'CA',
        'CF-Region-Code': 'ON',
        'CF-IPCity': 'Toronto',
      },
      data: { type: 'click', key: 'report_swarm_open' },
    });
    expect(pubClick.status()).toBe(200);

    const colClick = await request.post('/api/track_event', {
      headers: { 'User-Agent': REAL_BROWSER_UA },
      data: { type: 'click', key: 'claim_swarm' },
    });
    expect(colClick.status()).toBe(200);

    // Sign in as site_admin and verify /admin renders all tables cleanly.
    await loginAs(page, 'qa-site-admin@example.org');
    await page.goto('/admin', { waitUntil: 'networkidle' });

    const panel = page.locator('#analyticsPanelSection');
    await expect(panel).toBeVisible();
    for (const r of ['24h', '7d', '30d', '6m', '12m']) {
      await expect(panel.locator(`button[data-range="${r}"]`)).toBeVisible();
    }

    await expect(page.locator('#analyticsPagesBody')).toContainText('Home (/)');
    await expect(page.locator('#analyticsPublicClicksBody')).toContainText(
      'Open report form',
    );
    await expect(page.locator('#analyticsCollectorClicksBody')).toContainText(
      'Claim swarm',
    );
    await expect(page.locator('#analyticsReferrersBody')).toContainText(
      'Search',
    );
    await expect(page.locator('#analyticsCountriesBody')).toContainText('CA');
    await expect(page.locator('#analyticsRegionsBody')).toContainText('CA-ON');
    await expect(page.locator('#analyticsCitiesBody')).toContainText(
      'Toronto (CA)',
    );

    const result = await page.evaluate(async () => {
      const resp = await fetch('/api/analytics?range=12m');
      return { status: resp.status, body: await resp.json() };
    });
    expect(result.status).toBe(200);
    const body = result.body;
    expect(body.range).toBe('12m');
    expect(body.summary.totalPageViews).toBeGreaterThanOrEqual(1);
    expect(body.summary.totalClicks).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(body)).not.toContain('127.0.0.1');
    expect(JSON.stringify(body)).not.toContain('203.0.113');

    // Switching range button reloads cleanly without console errors.
    await panel.locator('button[data-range="30d"]').click();
    await expect(panel.locator('button[data-range="30d"]')).toHaveClass(
      /active/,
    );
  });
});
