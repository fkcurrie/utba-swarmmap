// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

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

test.describe('Expanded end-to-end flows', () => {
  test('two-browser concurrent claim race keeps assignment consistent', async ({
    browser,
  }) => {
    const ctx1 = await browser.newContext();
    const ctx2 = await browser.newContext();
    const p1 = await ctx1.newPage();
    const p2 = await ctx2.newPage();

    try {
      await Promise.all([
        loginAs(p1, 'qa-admin-a@example.org'),
        loginAs(p2, 'qa-collector-a@example.org'),
      ]);
      await Promise.all([
        p1.goto('/dashboard', { waitUntil: 'domcontentloaded' }),
        p2.goto('/dashboard', { waitUntil: 'domcontentloaded' }),
      ]);

      const btn1 = p1
        .locator('form[action="/assign_swarm"]:has(input[value="qa-swarm-a"]) button:has-text("Claim")')
        .first();
      const btn2 = p2
        .locator('form[action="/assign_swarm"]:has(input[value="qa-swarm-a"]) button:has-text("Claim")')
        .first();

      if ((await btn1.count()) > 0 && (await btn2.count()) > 0) {
        await Promise.allSettled([
          btn1.click().then(() => p1.waitForLoadState('domcontentloaded')),
          btn2.click().then(() => p2.waitForLoadState('domcontentloaded')),
        ]);
        await p1.waitForTimeout(400);
        await p2.waitForTimeout(400);

        await Promise.all([
          p1.goto('/dashboard', { waitUntil: 'domcontentloaded' }),
          p2.goto('/dashboard', { waitUntil: 'domcontentloaded' }),
        ]);
        // At least one sees it claimed in My Assignments; never both holding it simultaneously.
        const c1 = await p1
          .locator('#myAssignmentsCard, :text("My Assignments")')
          .locator('..')
          .locator('form[action="/update_swarm_status"] input[value="qa-swarm-a"]')
          .count();
        const c2 = await p2
          .locator('#myAssignmentsCard, :text("My Assignments")')
          .locator('..')
          .locator('form[action="/update_swarm_status"] input[value="qa-swarm-a"]')
          .count();
        expect(c1 + c2, 'Exactly zero or one owner may hold qa-swarm-a after race').toBeLessThanOrEqual(1);

        // Clean up by unclaiming if either browser won it.
        for (const p of [p1, p2]) {
          const unclaim = p
            .locator('form[action="/assign_swarm"]:has(input[value="qa-swarm-a"]):has(input[value="unassign"]) button')
            .first();
          if (await unclaim.count()) {
            await Promise.all([p.waitForLoadState('domcontentloaded'), unclaim.click()]);
          }
        }
      }
    } finally {
      await ctx1.close();
      await ctx2.close();
    }
  });

  test('multi-step /register enforces email & password rules and preserves input on Back', async ({
    page,
  }) => {
    await page.goto('/register', { waitUntil: 'domcontentloaded' });
    await page.fill('#name', 'Jane Beekeeper');
    await page.fill('#email', 'not-an-email');
    await page.fill('#phone', '416-555-1234');
    await page.fill('#location', 'Toronto');
    await page.fill('#password', 'validpass123');
    await page.locator('#step1 button[type="button"]').click();
    await expect(page.locator('#step2')).toBeHidden();

    // Valid email + short password blocked on step 1
    await page.fill('#email', 'jane-e2e@example.org');
    await page.fill('#password', 'short');
    await page.locator('#step1 button[type="button"]').click();
    await expect(page.locator('#step2')).toBeHidden();

    // Valid inputs advance to step 2; Back preserves step 1 values
    await page.fill('#password', 'StrongPass123!');
    await page.locator('#step1 button[type="button"]').click();
    await expect(page.locator('#step2')).toBeVisible();
    await page.locator('#step2 button:has-text("Back")').click();
    await expect(page.locator('#step1')).toBeVisible();
    await expect(page.locator('#name')).toHaveValue('Jane Beekeeper');
    await expect(page.locator('#email')).toHaveValue('jane-e2e@example.org');
  });

  test('club setup modal handles established hubs, new regions, short names, and duplicate errors', async ({
    page,
  }) => {
    await page.route('**/api/organizations/apply', async (route) => {
      await route.fulfill({
        status: 409,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'A club with that web address already exists.' }),
      });
    });

    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await page.locator('[data-bs-target="#applyOrgModal"]').first().click();
    const modal = page.locator('#applyOrgModal');
    await expect(modal).toBeVisible();

    // Country hosting summary matrix
    const matrix = [
      ['CA', /Canada/i],
      ['DE', /Belgium|EU|Europe/i],
      ['AU', /Singapore|Asia/i],
      ['ZA', /South Africa|Johannesburg|region/i],
      ['BR', /Brazil|Canada|region/i],
    ];
    for (const [code, rx] of matrix) {
      await modal.locator('#orgCountrySelect').selectOption(code);
      await expect(modal.locator('#orgHostingSummary')).toContainText(rx);
    }

    // OTHER custom country code
    await modal.locator('#orgCountrySelect').selectOption('OTHER');
    await expect(modal.locator('#orgCountryCustom')).toBeVisible();
    await modal.locator('#orgCountryCustom').fill('IE');

    // Short club name auto-reveals slug editor on invalid submit
    await modal.locator('#orgName').fill('UK');
    await modal.locator('#orgEmail').fill('club@irish-bees.ie');
    await modal.locator('#applyOrgSubmitBtn').click();
    await expect(modal.locator('#orgSlugEditRow')).toBeVisible();

    // Fix slug and trigger mocked 409 duplicate error -> clean error message + re-enabled button
    await modal.locator('#orgSlug').fill('irish-bees-dup');
    await modal.locator('#applyOrgSubmitBtn').click();
    await expect(modal.locator('#applyOrgStatus')).toContainText(/already exists/i);
    await expect(modal.locator('#applyOrgSubmitBtn')).toBeEnabled();
  });

  test('feedback modal shows friendly error on 503 and resets on 200 without stuck spinner', async ({
    page,
  }) => {
    const dialogs = [];
    page.on('dialog', async (d) => {
      dialogs.push(d.message());
      await d.accept();
    });

    await page.route('**/api/feedback', async (route) => {
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'Feedback service unavailable' }),
      });
    });

    await page.goto('/about', { waitUntil: 'domcontentloaded' });
    await page.locator('[data-bs-target="#feedbackModal"]').first().click();
    await expect(page.locator('#feedbackModal')).toBeVisible();
    await page.fill('#feedbackTitle', 'E2E 503 check');
    await page.fill('#feedbackDescription', 'Checking error recovery');
    await page.click('#submitFeedbackBtn');
    await expect.poll(() => dialogs.length, { timeout: 10000 }).toBe(1);
    expect(dialogs[0]).toMatch(/failed to submit feedback/i);
    await expect(page.locator('#submitFeedbackBtn')).toBeEnabled();

    // Now return 200
    await page.unroute('**/api/feedback');
    await page.route('**/api/feedback', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ status: 'ok' }),
      });
    });
    await page.click('#submitFeedbackBtn');
    await expect.poll(() => dialogs.length, { timeout: 10000 }).toBe(2);
    expect(dialogs[1]).toMatch(/received your feedback/i);
  });

  test('Turnstile rejection surfaces plain-English error without stuck submit button', async ({
    page,
  }) => {
    const dialogs = [];
    page.on('dialog', async (d) => {
      dialogs.push(d.message());
      await d.accept();
    });

    await page.route('**/confirm_swarm', async (route) => {
      await route.fulfill({
        status: 403,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'Human verification failed. Please try again.' }),
      });
    });

    await page.goto('/map', { waitUntil: 'domcontentloaded' });
    await page.click('#reportSwarmBtn');
    await expect(page.locator('#reportSwarmModal')).toBeVisible();
    await page.fill('#reporterName', 'Bot Check');
    await page.fill('#reporterPhone', '416-555-9090');
    await page.fill('#intersection', 'Dundas & Ossington');
    await page.fill('#description', 'Turnstile rejection check');
    await page.evaluate(() => {
      document.getElementById('latitude').value = '43.6498';
      document.getElementById('longitude').value = '-79.4201';
    });
    await page.click('button[form="reportSwarmForm"]');
    await expect.poll(() => dialogs.length, { timeout: 10000 }).toBe(1);
    expect(dialogs[0]).toContain('Human verification failed');
    expect(dialogs[0]).not.toContain('{"error"');
    await expect(
      page.locator('button[type="submit"][form="reportSwarmForm"]'),
    ).toBeEnabled();
  });

  test('reset-password rejects mismatched passwords client-side without leaving page', async ({
    page,
  }) => {
    const dialogs = [];
    page.on('dialog', async (d) => {
      dialogs.push(d.message());
      await d.accept();
    });

    await page.goto('/auth/reset-password?token=sample-token', {
      waitUntil: 'domcontentloaded',
    });
    await page.fill('input[name="password"]', 'ValidPass123!');
    const confirmInput = page.locator('input[name="confirm_password"], input[name="password_confirm"]');
    if (await confirmInput.count()) {
      await confirmInput.first().fill('DifferentPass123!');
      await page.click('button[type="submit"]');
      await expect.poll(() => dialogs.length, { timeout: 10000 }).toBe(1);
      expect(dialogs[0]).toMatch(/do not match/i);
      await expect(page).toHaveURL(/\/auth\/reset-password/);
    }
  });

  test('long translated-length labels never overflow on 390px mobile', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await loginAs(page, 'qa-collector-a@example.org');
    await page.goto('/dashboard', { waitUntil: 'domcontentloaded' });
    await page.evaluate(() => {
      document.querySelectorAll('main .btn').forEach((btn) => {
        btn.textContent = 'Schwarmmeldung jetzt bestätigen';
      });
    });
    await page.waitForTimeout(150);
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow, 'Long button labels overflowed 390px viewport').toBeLessThanOrEqual(1);
  });

  test('logout clears session so /dashboard and Back navigation redirect to /login', async ({
    page,
  }) => {
    await page.goto('/login', { waitUntil: 'domcontentloaded' });
    await page.fill('input[name="email"]', 'qa-collector-a@example.org');
    await page.fill('input[name="password"]', SEED_PASSWORD);
    await Promise.all([
      page.waitForURL(/\/dashboard/, { timeout: 15000 }),
      page.click('button[type="submit"]'),
    ]);
    await page.goto('/logout', { waitUntil: 'domcontentloaded' });
    await page.goto('/dashboard', { waitUntil: 'domcontentloaded' });
    await expect(page).toHaveURL(/\/login/);
  });

  test('unverified new applicant cannot sign in to /dashboard', async ({ page }) => {
    const email = `unverified-e2e-${Date.now()}@example.org`;
    await page.goto('/register', { waitUntil: 'domcontentloaded' });
    await page.fill('#name', 'Fresh Applicant');
    await page.fill('#email', email);
    await page.fill('#phone', '416-555-4242');
    await page.fill('#location', 'Toronto');
    await page.fill('#password', 'StrongPass123!');
    await page.locator('#step1 button[type="button"]').click();
    await expect(page.locator('#step2')).toBeVisible();
    await page.fill('#experience_years', '2');
    await page.fill('#equipment', 'Veil and box');
    await page.fill('#competency_notes', 'Two seasons helping club');
    await Promise.all([
      page.waitForLoadState('domcontentloaded'),
      page.locator('#step2 button[type="submit"]').click(),
    ]);
    await expect(page.locator('main')).toContainText(/submitted|verify/i);

    // Attempting login before email verification + approval must NOT reach /dashboard.
    await loginAs(page, email, 'StrongPass123!');
    await expect(page).not.toHaveURL(/\/dashboard/);
    await expect(page.locator('main')).toContainText(/not verified|pending|approval/i);
  });
});
