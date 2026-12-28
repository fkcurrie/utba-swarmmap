// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const ENABLED = process.env.E2E_EMULATOR_FULL === 'true';
const PASSWORD = process.env.E2E_SEED_PASSWORD || 'QaTestPassword123!';

async function loginWithPassword(page, email, password = PASSWORD) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', password);
  await Promise.all([
    page.waitForURL(/\/dashboard/, { timeout: 15000 }),
    page.click('button[type="submit"]'),
  ]);
}

async function assertNoSevereAxe(page, label) {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
    .analyze();
  const severe = results.violations.filter(
    (v) => v.impact === 'critical' || v.impact === 'serious',
  );
  if (severe.length > 0) {
    console.error(
      `Axe violations on ${label}:\n` +
        severe
          .map(
            (v) =>
              `[${v.impact}] ${v.id}: ${v.help} (${v.nodes
                .slice(0, 3)
                .map((n) => n.target.join(' '))
                .join(', ')})`,
          )
          .join('\n'),
    );
  }
  expect(severe, `Severe a11y violations on ${label}`).toEqual([]);
}

test.describe('Additional user pathways (non-OAuth)', () => {
  test('public routing, residency, register, forgot-password, and anon /auth', async ({
    page,
    request,
  }) => {
    const preview = await request.get(
      '/api/route_preview?lat=43.6532&lng=-79.3832',
    );
    expect(preview.status()).toBe(200);
    const previewBody = await preview.json();
    expect(previewBody).toHaveProperty('uncovered');
    expect(Array.isArray(previewBody.matchedOrgIDs)).toBe(true);

    const countries = await request.get('/api/residency/countries');
    expect(countries.status()).toBe(200);
    const list = await countries.json();
    expect(Array.isArray(list)).toBe(true);
    expect(list.length).toBeGreaterThan(0);

    const authAnon = await request.get('/auth');
    expect(authAnon.status()).toBe(200);
    expect((await authAnon.json()).authenticated).toBe(false);

    for (const route of ['/register', '/auth/forgot-password']) {
      const resp = await page.goto(route, { waitUntil: 'domcontentloaded' });
      expect(resp.status(), route).toBe(200);
      await assertNoSevereAxe(page, route);
    }
  });

  test('club slug redirect, intake config, register, forgot-password, and feedback', async ({
    page,
    request,
  }) => {
    test.skip(!ENABLED, 'Set E2E_EMULATOR_FULL=true against seeded emulators');

    const slugResp = await request.get('/c/qa-club-toronto', {
      maxRedirects: 0,
    });
    expect(slugResp.status()).toBe(302);
    expect(slugResp.headers().location || '').toMatch(
      /\/map\?org=qa-club-toronto$/,
    );

    const intakeResp = await request.get(
      '/api/organizations/qa-club-toronto/intake_config',
    );
    expect(intakeResp.status()).toBe(200);

    // Registration form submits cleanly without 5xx.
    await page.goto('/register', { waitUntil: 'domcontentloaded' });
    await page.fill('#name', 'Pathway Test Collector');
    await page.fill('#email', `pathway-${Date.now()}@example.org`);
    await page.fill('#phone', '4165550142');
    await page.fill('#location', 'Toronto, ON');
    await page.fill('#password', 'StrongPass123!');
    await page
      .getByRole('button', { name: /Next: Experience Details/i })
      .click();
    await expect(page.locator('#experience_years')).toBeVisible();
    await page.fill('#experience_years', '3');
    await page.fill('#equipment', 'Nuc box and smoker');
    await page.fill('#competency_notes', 'Experienced with tree swarms');
    const [regResp] = await Promise.all([
      page.waitForResponse((r) => r.url().includes('/auth/register')),
      page.click('#applicationForm button[type="submit"]'),
    ]);
    expect(regResp.status()).toBe(200);
    await expect(page.locator('body')).toContainText(/Application Submitted/i);

    // Forgot-password form returns non-enumerating confirmation.
    await page.goto('/auth/forgot-password', { waitUntil: 'domcontentloaded' });
    await page.fill('#email', 'qa-collector-a@example.org');
    await page.click(
      'form[action="/auth/forgot-password"] button[type="submit"]',
    );
    await page.waitForLoadState('domcontentloaded');
    await expect(page.locator('body')).toContainText(/if an account exists/i);

    // Feedback modal endpoint returns clean 503 (never 500) when GITHUB_TOKEN is unset.
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    const fbResp = await page.request.post('/api/feedback', {
      data: {
        type: 'bug',
        title: 'E2E feedback smoke',
        description: 'Automated pathway verification',
        context: { url: '/' },
      },
    });
    expect([200, 201, 503]).toContain(fbResp.status());
    if (fbResp.status() === 503) {
      expect(await fbResp.text()).toMatch(/GitHub integration not configured/i);
    }
  });

  test('collector views, club admin approval, site admin visits API, auth axe-core, and logout', async ({
    browser,
  }) => {
    test.skip(!ENABLED, 'Set E2E_EMULATOR_FULL=true against seeded emulators');

    // 1. Collector checks /auth, /dashboard, /swarmlist, /collectorsmap + axe-core.
    const colCtx = await browser.newContext();
    const colPage = await colCtx.newPage();
    await loginWithPassword(colPage, 'qa-collector-a@example.org');

    const authOk = await colPage.request.get('/auth');
    expect(authOk.status()).toBe(200);
    expect((await authOk.json()).authenticated).toBe(true);

    for (const route of ['/dashboard', '/swarmlist', '/collectorsmap']) {
      const resp = await colPage.goto(route, { waitUntil: 'domcontentloaded' });
      expect(resp.status(), route).toBe(200);
      await assertNoSevereAxe(colPage, route);
    }

    // Logout clears session cleanly.
    await colPage.goto('/logout', { waitUntil: 'domcontentloaded' });
    const authAfter = await colPage.request.get('/auth');
    expect((await authAfter.json()).authenticated).toBe(false);
    await colCtx.close();

    // 2. Club admin views /collector_admin (axe-core) and approves qa-pending-a.
    const adminACtx = await browser.newContext();
    const adminAPage = await adminACtx.newPage();
    await loginWithPassword(adminAPage, 'qa-admin-a@example.org');
    await adminAPage.goto('/collector_admin', {
      waitUntil: 'domcontentloaded',
    });
    await assertNoSevereAxe(adminAPage, '/collector_admin');
    const approveForm = adminAPage
      .locator('form[action="/admin/approve_user"]')
      .filter({
        has: adminAPage.locator('input[name="userID"][value="qa-pending-a"]'),
      });
    await expect(approveForm).toBeVisible();
    await Promise.all([
      adminAPage.waitForURL(/\/collector_admin/),
      approveForm.locator('button[type="submit"]').click(),
    ]);
    await expect(approveForm).toHaveCount(0);
    await expect(adminAPage.locator('body')).toContainText(
      'qa-pending-a@example.org',
    );
    await adminACtx.close();

    // 3. Site admin views /admin (axe-core) and checks /api/visits JSON endpoint.
    const siteCtx = await browser.newContext();
    const sitePage = await siteCtx.newPage();
    await loginWithPassword(sitePage, 'qa-site-admin@example.org');
    await sitePage.goto('/admin', { waitUntil: 'domcontentloaded' });
    await assertNoSevereAxe(sitePage, '/admin');
    const visitsResp = await sitePage.request.get('/api/visits');
    expect(visitsResp.status()).toBe(200);
    const visitsBody = await visitsResp.json();
    expect(visitsBody).not.toBeNull();
    expect(typeof visitsBody).toBe('object');
    expect(Array.isArray(visitsBody)).toBe(false);
    await siteCtx.close();
  });
});
