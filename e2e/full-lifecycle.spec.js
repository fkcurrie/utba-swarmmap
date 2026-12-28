// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

const ENABLED = process.env.E2E_EMULATOR_FULL === 'true';
const PASSWORD = process.env.E2E_SEED_PASSWORD || 'QaTestPassword123!';

async function loginWithPassword(page, email, password) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', password);
  await Promise.all([
    page.waitForURL(/\/dashboard/, { timeout: 15000 }),
    page.click('button[type="submit"]'),
  ]);
}

test.describe('Unmocked multi-role emulator lifecycle', () => {
  test.skip(!ENABLED, 'Set E2E_EMULATOR_FULL=true against seeded emulators');

  test('club admin dispatches swarm to catcher, catcher completes, other club isolated', async ({
    browser,
  }) => {
    // 1. Club A admin signs in and dispatches qa-swarm-a to Alice Catcher (same club).
    const adminACtx = await browser.newContext();
    const adminAPage = await adminACtx.newPage();
    await loginWithPassword(adminAPage, 'qa-admin-a@example.org', PASSWORD);
    await expect(adminAPage.locator('body')).toContainText('Queen & Broadview');
    await expect(adminAPage.locator('body')).not.toContainText('Long Street');

    const dispatchForm = adminAPage
      .locator('form[action="/assign_swarm"]')
      .filter({
        has: adminAPage.locator('input[name="swarmID"][value="qa-swarm-a"]'),
      })
      .filter({ has: adminAPage.locator('select[name="collectorID"]') });
    await expect(dispatchForm).toBeVisible();
    await dispatchForm
      .locator('select[name="collectorID"]')
      .selectOption({ label: 'Alice Catcher' });
    await dispatchForm.locator('button[type="submit"]').click();
    await adminAPage.waitForLoadState('domcontentloaded');
    await expect(adminAPage.locator('body')).toContainText('Team Assignments');
    await adminACtx.close();

    // 2. Club A catcher signs in and verifies assignment, marks Verified -> Captured.
    const catcherACtx = await browser.newContext();
    const catcherAPage = await catcherACtx.newPage();
    await loginWithPassword(
      catcherAPage,
      'qa-collector-a@example.org',
      PASSWORD,
    );
    await expect(catcherAPage.locator('body')).toContainText(
      'Queen & Broadview',
    );
    await catcherAPage.getByRole('button', { name: 'Verify' }).click();
    await catcherAPage.waitForLoadState('domcontentloaded');
    await catcherAPage.getByRole('button', { name: 'Captured' }).click();
    await catcherAPage.waitForLoadState('domcontentloaded');
    await catcherACtx.close();

    // 3. Club B admin signs in and MUST NOT see Club A's swarm or catchers.
    const adminBCtx = await browser.newContext();
    const adminBPage = await adminBCtx.newPage();
    await loginWithPassword(adminBPage, 'qa-admin-b@example.org', PASSWORD);
    await expect(adminBPage.locator('body')).toContainText('Long Street');
    await expect(adminBPage.locator('body')).not.toContainText(
      'Queen & Broadview',
    );
    await expect(adminBPage.locator('body')).not.toContainText('Alice Catcher');
    await adminBCtx.close();

    // 4. Site admin password session must NOT bypass Google OAuth gate on /platform,
    //    and can manage users/swarms on /admin.
    const siteCtx = await browser.newContext();
    const sitePage = await siteCtx.newPage();
    await loginWithPassword(sitePage, 'qa-site-admin@example.org', PASSWORD);
    const platformResp = await sitePage.goto('/platform', {
      waitUntil: 'domcontentloaded',
    });
    expect(platformResp.status()).toBe(403);
    await sitePage.goto('/admin', { waitUntil: 'domcontentloaded' });
    await expect(sitePage.locator('body')).toContainText('Admin Toronto');
    await siteCtx.close();
  });
});
