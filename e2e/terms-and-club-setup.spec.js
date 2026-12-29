// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const SEED_PASSWORD =
  process.env.E2E_SEED_PASSWORD || 'QaTestPassword123!';

async function loginAs(page, email, password = SEED_PASSWORD) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', password);
  await Promise.all([
    page.waitForLoadState('domcontentloaded'),
    page.click('button[type="submit"]'),
  ]);
}

async function fillClubSetupBasics(modal, name, slug, email) {
  await modal.locator('#orgName').fill(name);
  if (!(await modal.locator('#orgSlug').isVisible())) {
    await modal.locator('#orgSlugEditToggle').click();
  }
  await modal.locator('#orgSlug').fill(slug);
  await modal.locator('#orgCountrySelect').selectOption('CA');
  await modal.locator('#orgAdvancedCoords').evaluate((el) => {
    el.open = true;
  });
  await modal.locator('#orgLat').fill('43.6532');
  await modal.locator('#orgLng').fill('-79.3832');
  await modal.locator('#orgRadius').fill('30');
  await modal.locator('#orgEmail').fill(email);
}

test.describe('Terms page and club local terms flows', () => {
  test('/terms renders global plain-English sections, passes WCAG, and fits mobile & desktop', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    const resp = await page.goto('/terms', { waitUntil: 'networkidle' });
    expect(resp.status()).toBe(200);

    const bodyText = await page.locator('main').innerText();
    for (const phrase of [
      '1. Who runs this site',
      '2. A directory, not a removal service',
      '3. Emergencies and lookalike insects',
      '4. If you report a swarm',
      '5. If you volunteer as a collector',
      '6. If you run a beekeeping club',
      '7. Photos, automatic checks, and acceptable use',
      '8. Risk, availability, and local sponsor listings',
      '9. Governing law, updates, and contact',
      'Ontario, Canada',
      'mandatory legal protections',
      'under 16',
      'fuel costs or a private fee',
      'beekeeping shops or bee services',
      'self-hosted copy',
    ]) {
      expect(bodyText, `missing phrase "${phrase}"`).toContain(phrase);
    }

    const desktopOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 1,
    );
    expect(desktopOverflow, 'desktop horizontal overflow on /terms').toBe(
      false,
    );

    const results = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
      .analyze();
    const serious = results.violations.filter((v) =>
      ['critical', 'serious'].includes(v.impact),
    );
    expect(
      serious,
      serious.map((v) => `${v.id}: ${v.help}`).join('\n'),
    ).toEqual([]);

    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(150);
    const mobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 1,
    );
    expect(mobileOverflow, 'mobile horizontal overflow on /terms').toBe(false);
  });

  test('club setup modal allows leaving terms blank or supplying an https:// link', async ({
    page,
  }) => {
    const captured = [];
    await page.route('**/api/organizations/apply', async (route) => {
      const body = JSON.parse(route.request().postData() || '{}');
      captured.push(body);
      await route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({ slug: body.slug, status: 'pending' }),
      });
    });

    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await page
      .getByRole('button', { name: /Set up your club/i })
      .first()
      .click();
    const modal = page.locator('#applyOrgModal');
    await expect(modal).toHaveClass(/show/, { timeout: 10000 });
    await expect(modal).toContainText(/add this later/i);

    // Case 1: Leave optional local terms blank.
    await fillClubSetupBasics(
      modal,
      'Blank Terms Club',
      'blank-terms-e2e',
      'blank@example.org',
    );
    await modal.locator('#applyOrgSubmitBtn').click();
    await expect(modal.locator('#applyOrgStatus')).toContainText(
      /Application received/i,
    );
    expect(captured[0].termsURL).toBe('');

    // Case 2: Supply an https:// terms URL.
    await fillClubSetupBasics(
      modal,
      'Linked Terms Club',
      'linked-terms-e2e',
      'linked@example.org',
    );
    await modal
      .locator('#orgTermsURL')
      .fill('https://club.example.org/swarm-waiver');
    await modal.locator('#applyOrgSubmitBtn').click();
    await expect(modal.locator('#applyOrgStatus')).toContainText(
      /linked-terms-e2e/i,
    );
    expect(captured[1].termsURL).toBe('https://club.example.org/swarm-waiver');

    await page.unroute('**/api/organizations/apply');
  });

  test('club setup .txt upload renders safely at /c/{slug}/terms and club admin settings manage local terms', async ({
    page,
  }) => {
    test.skip(
      process.env.E2E_EMULATOR_FULL !== 'true',
      'Requires full Firestore & GCS emulator stack',
    );

    const uniqueSlug = `terms-e2e-${Date.now().toString(36)}`;
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await page
      .getByRole('button', { name: /Set up your club/i })
      .first()
      .click();
    const modal = page.locator('#applyOrgModal');
    await expect(modal).toHaveClass(/show/, { timeout: 10000 });

    await fillClubSetupBasics(
      modal,
      'Terms Upload Club',
      uniqueSlug,
      'terms-upload@example.org',
    );
    await modal.locator('#orgTermsFile').setInputFiles({
      name: 'club-waiver.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from(
        'Local swarm waiver line 1.\n<script>window.__termsXss = true;</script>',
      ),
    });

    const [applyResp] = await Promise.all([
      page.waitForResponse((r) =>
        r.url().includes('/api/organizations/apply'),
      ),
      modal.locator('#applyOrgSubmitBtn').click(),
    ]);
    expect(applyResp.status()).toBe(201);
    await expect(modal.locator('#applyOrgStatus')).toContainText(
      /Application received/i,
    );

    // Visit /c/{slug}/terms and confirm safe plain-text rendering with zero XSS execution.
    const clubTermsResp = await page.goto(`/c/${uniqueSlug}/terms`, {
      waitUntil: 'domcontentloaded',
    });
    expect(clubTermsResp.status()).toBe(200);
    expect(await page.evaluate(() => Boolean(window.__termsXss))).toBe(false);
    await expect(page.locator('pre')).toContainText(
      'Local swarm waiver line 1.',
    );
    await expect(page.locator('pre')).toContainText(
      '<script>window.__termsXss = true;</script>',
    );
    await expect(
      page.locator(`a[href="/map?org=${uniqueSlug}"]`),
    ).toBeVisible();
    await expect(page.locator('main a[href="/terms"]')).toBeVisible();

    // Missing club terms returns branded 404 linking back to /terms.
    const missingResp = await page.goto('/c/does-not-exist-terms/terms', {
      waitUntil: 'domcontentloaded',
    });
    expect(missingResp.status()).toBe(404);
    await expect(page.locator('main a[href="/terms"]')).toBeVisible();

    // Log in as Club A admin, add local terms via /collector_admin, verify links, then clear cleanly.
    await loginAs(page, 'qa-admin-a@example.org');
    await page.goto('/collector_admin', { waitUntil: 'domcontentloaded' });
    await expect(page.locator('#clubSettingsForm')).toBeVisible();

    await page.locator('#clubTermsFile').setInputFiles({
      name: 'toronto-club-terms.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('Toronto club local bee safety rules.'),
    });
    await Promise.all([
      page.waitForURL('**/collector_admin?saved=1'),
      page.locator('#clubSettingsForm button[type="submit"]').click(),
    ]);
    await expect(page.locator('main')).toContainText('Club settings saved.');
    await expect(
      page.locator('a[href="/c/qa-club-toronto/terms"]'),
    ).toBeVisible();

    // Verify subtle links on /map?org= and /register?org=
    await page.goto('/map?org=qa-club-toronto', {
      waitUntil: 'domcontentloaded',
    });
    await expect(
      page.locator('a[href="/c/qa-club-toronto/terms"]'),
    ).toBeVisible();

    await page.goto('/register?org=qa-club-toronto', {
      waitUntil: 'domcontentloaded',
    });
    await expect(
      page.locator('a[href="/c/qa-club-toronto/terms"]'),
    ).toBeVisible();

    // Clean up: clear local club terms so seeded Club A returns to standard state.
    await page.goto('/collector_admin', { waitUntil: 'domcontentloaded' });
    await page.locator('#clubClearTerms').check();
    await Promise.all([
      page.waitForURL('**/collector_admin?saved=1'),
      page.locator('#clubSettingsForm button[type="submit"]').click(),
    ]);
    await page.goto('/map?org=qa-club-toronto', {
      waitUntil: 'domcontentloaded',
    });
    await expect(
      page.locator('a[href="/c/qa-club-toronto/terms"]'),
    ).toHaveCount(0);
  });
});
