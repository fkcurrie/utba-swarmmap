// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

const ENABLED = process.env.E2E_EMULATOR_FULL === 'true';
const PASSWORD = process.env.E2E_SEED_PASSWORD || 'QaTestPassword123!';

async function login(page, email) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', PASSWORD);
  await Promise.all([
    page.waitForURL(/\/dashboard/, { timeout: 15000 }),
    page.click('button[type="submit"]'),
  ]);
}

test.describe('Cross-club isolation and public API privacy', () => {
  test('public APIs strip contactEmail and enforce heatmap k-anonymity caching', async ({
    request,
  }) => {
    const orgsResp = await request.get('/api/organizations');
    expect(orgsResp.status()).toBe(200);
    const orgs = await orgsResp.json();
    expect(Array.isArray(orgs)).toBe(true);
    for (const org of orgs) {
      expect(org).not.toHaveProperty('contactEmail');
    }

    const hmResp = await request.get('/api/stats/heatmap');
    expect(hmResp.status()).toBe(200);
    expect(hmResp.headers()['cache-control'] || '').toContain('max-age=900');
    const hm = await hmResp.json();
    expect(hm.kThreshold).toBeGreaterThanOrEqual(3);
  });

  test('Club B admin cannot read or mutate Club A swarms or collectors', async ({
    browser,
  }) => {
    test.skip(!ENABLED, 'Set E2E_EMULATOR_FULL=true against seeded emulators');

    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await login(page, 'qa-admin-b@example.org');

    // /get_swarms must not return Club A reports or PII.
    const swarmsResp = await page.request.get('/get_swarms');
    expect(swarmsResp.status()).toBe(200);
    const swarmsBody = await swarmsResp.text();
    expect(swarmsBody).not.toContain('Queen & Broadview');
    expect(swarmsBody).not.toContain('555-0101');
    expect(swarmsBody).not.toContain('qa-swarm-a');

    // /collector_admin must not list Club A users.
    await page.goto('/collector_admin', { waitUntil: 'domcontentloaded' });
    const caText = await page.locator('body').innerText();
    expect(caText).not.toContain('Alice Catcher');
    expect(caText).not.toContain('qa-collector-a@example.org');

    // Direct cross-club POST /assign_swarm with valid CSRF must return 403.
    await page.goto('/dashboard', { waitUntil: 'domcontentloaded' });
    const csrf = await page
      .locator('input[name="csrf_token"]')
      .first()
      .inputValue();
    const assignResp = await page.request.post('/assign_swarm', {
      form: {
        csrf_token: csrf,
        swarmID: 'qa-swarm-a',
        action: 'assign',
      },
    });
    expect(assignResp.status()).toBe(403);

    await ctx.close();
  });
});
