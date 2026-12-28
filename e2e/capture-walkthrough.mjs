// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
// Captures step-by-step desktop and mobile screenshots across public,
// collector, club admin, and site admin flows against a seeded emulator stack.
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from '@playwright/test';

const BASE_URL = process.env.WALKTHROUGH_BASE_URL || 'http://127.0.0.1:18085';
const OUT_DIR = path.resolve(
  process.env.WALKTHROUGH_OUT_DIR || 'e2e/walkthrough-screenshots',
);
const PASSWORD = process.env.E2E_SEED_PASSWORD || 'QaTestPassword123!';
const CHROME_PATH = process.env.PLAYWRIGHT_CHROME_PATH || undefined;
const FIXTURE_WASP = path.resolve('e2e/fixtures/wasp_nest.png');

fs.mkdirSync(OUT_DIR, { recursive: true });

async function settle(page, ms = 600) {
  await page.waitForTimeout(ms);
}

async function waitForModalOpen(page, selector) {
  await page.waitForSelector(`${selector}.show`, { timeout: 10000 });
  await settle(page, 400);
}

async function shot(page, name, fullPage = false) {
  const filePath = path.join(OUT_DIR, `${name}.png`);
  await page.screenshot({ path: filePath, fullPage });
  console.log(`captured ${name}.png`);
  return filePath;
}

async function login(page, email, password = PASSWORD) {
  await page.goto(`${BASE_URL}/login`, { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', password);
  await Promise.all([
    page.waitForURL(/\/dashboard/, { timeout: 15000 }),
    page.click('button[type="submit"]'),
  ]);
  await settle(page, 500);
}

async function main() {
  const browser = await chromium.launch({
    headless: true,
    executablePath: CHROME_PATH,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });

  try {
    // ------------------------------------------------------------------
    // Desktop (1280x800) public & onboarding flows
    // ------------------------------------------------------------------
    const desktopCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      geolocation: { latitude: 43.6532, longitude: -79.3832 },
      permissions: ['geolocation'],
    });
    const page = await desktopCtx.newPage();

    await page.goto(`${BASE_URL}/`, { waitUntil: 'domcontentloaded' });
    await settle(page, 700);
    await shot(page, '01-home-desktop');

    // Scroll to Hosted vs Self-hosted comparison table
    const tableHeading = page.locator('#self-hosting-heading');
    if ((await tableHeading.count()) > 0) {
      await tableHeading.scrollIntoViewIfNeeded();
      await settle(page, 400);
      await shot(page, '02-home-self-hosting-desktop');
    }

    // Club setup modal (country-first redesign)
    await page.evaluate(() => window.scrollTo(0, 0));
    await settle(page, 300);
    await page.locator('[data-bs-target="#applyOrgModal"]').first().click();
    await waitForModalOpen(page, '#applyOrgModal');
    const applyModal = page.locator('#applyOrgModal');
    await applyModal.locator('#orgName').fill('Cotswolds Beekeepers');
    await applyModal.locator('#orgCountrySelect').selectOption('GB');
    await applyModal.locator('#orgRequestLocalHosting').check();
    await applyModal.locator('#orgCitySearch').fill('Oxford');
    await applyModal.locator('.org-radius-preset[data-radius="30"]').click();
    await applyModal.locator('#orgEmail').fill('coord@cotswolds-bees.org');
    await applyModal.locator('#orgWebsite').fill('https://cotswolds-bees.org');
    await settle(page, 300);
    await shot(page, '03-club-setup-modal-desktop');

    // Edge case: reject unsafe website URL cleanly
    await applyModal.locator('#orgWebsite').fill('javascript:alert(1)');
    await page.route('**/api/organizations/apply', async (route) => {
      const body = JSON.parse(route.request().postData() || '{}');
      if (String(body.website || '').startsWith('javascript:')) {
        await route.fulfill({
          status: 400,
          contentType: 'application/json',
          body: JSON.stringify({
            error: 'Invalid website URL (must start with https:// or http://)',
          }),
        });
        return;
      }
      await route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({ slug: body.slug, status: 'pending' }),
      });
    });
    // Temporarily bypass browser url type check to show server error feedback
    await applyModal.locator('#orgWebsite').evaluate((el) => {
      el.type = 'text';
    });
    await applyModal.locator('#orgAdvancedCoords summary').click();
    await applyModal.locator('#orgLat').fill('51.7520');
    await applyModal.locator('#orgLng').fill('-1.2577');
    await applyModal.locator('#applyOrgSubmitBtn').click();
    await settle(page, 400);
    await shot(page, '04-club-setup-validation-error-desktop');

    // Happy-path club application confirmation
    await applyModal.locator('#orgWebsite').fill('https://cotswolds-bees.org');
    await applyModal.locator('#applyOrgSubmitBtn').click();
    await settle(page, 500);
    await shot(page, '05-club-setup-success-desktop');
    await page.unroute('**/api/organizations/apply');

    // Editorial About, Changelog, Privacy
    await page.goto(`${BASE_URL}/about`, { waitUntil: 'domcontentloaded' });
    await settle(page, 500);
    await shot(page, '06-about-desktop', true);

    await page.goto(`${BASE_URL}/changelog`, { waitUntil: 'domcontentloaded' });
    await settle(page, 500);
    await shot(page, '07-changelog-desktop', true);

    await page.goto(`${BASE_URL}/privacy`, { waitUntil: 'domcontentloaded' });
    await settle(page, 500);
    await shot(page, '08-privacy-desktop');

    // Live Map + Report modal + Wasp pre-submit warning
    await page.goto(`${BASE_URL}/map`, { waitUntil: 'domcontentloaded' });
    await settle(page, 1800);
    await shot(page, '09-map-desktop');

    await page.route('**/api/media/classify', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          enabled: true,
          skipped: false,
          category: 'wasp_or_hornet',
          confidence: 'high',
          warn: true,
          message:
            'This looks more like a wasp or hornet nest than a honeybee swarm. Volunteer beekeepers usually cannot remove wasps.',
        }),
      });
    });
    await page.locator('#reportSwarmBtn').click();
    await waitForModalOpen(page, '#reportSwarmModal');
    await page.fill('#reporterName', 'Jane Homeowner');
    await page.fill('#reporterPhone', '416-555-0199');
    await page.fill('#reporterEmail', 'jane@example.org');
    await page.fill('#intersection', 'Queen St E & Broadview Ave');
    await page.fill(
      '#description',
      'Grey papery nest under back porch eaves, about football-sized.',
    );
    await page.setInputFiles('#gallery-input', FIXTURE_WASP);
    await settle(page, 900);
    await shot(page, '10-report-wasp-warning-desktop');
    await page.unroute('**/api/media/classify');

    // Login & Register screens
    await page.goto(`${BASE_URL}/login`, { waitUntil: 'domcontentloaded' });
    await settle(page, 500);
    await shot(page, '11-login-desktop');

    await page.goto(`${BASE_URL}/register`, { waitUntil: 'domcontentloaded' });
    await settle(page, 500);
    await shot(page, '12-register-desktop');

    await desktopCtx.close();

    // ------------------------------------------------------------------
    // Mobile (iPhone 15: 390x844) key public screens
    // ------------------------------------------------------------------
    const mobileCtx = await browser.newContext({
      viewport: { width: 390, height: 844 },
      isMobile: true,
      hasTouch: true,
      geolocation: { latitude: 43.6532, longitude: -79.3832 },
      permissions: ['geolocation'],
    });
    const mPage = await mobileCtx.newPage();

    await mPage.goto(`${BASE_URL}/`, { waitUntil: 'domcontentloaded' });
    await settle(mPage, 600);
    await shot(mPage, '01-home-mobile');

    await mPage.locator('[data-bs-target="#applyOrgModal"]').first().click();
    await waitForModalOpen(mPage, '#applyOrgModal');
    await mPage.locator('#orgName').fill('Cotswolds Beekeepers');
    await mPage.locator('#orgCountrySelect').selectOption('GB');
    await settle(mPage, 400);
    await shot(mPage, '03-club-setup-modal-mobile');

    await mPage.goto(`${BASE_URL}/map`, { waitUntil: 'domcontentloaded' });
    await settle(mPage, 1600);
    await shot(mPage, '09-map-mobile');

    await mPage.locator('#reportSwarmBtn').click();
    await waitForModalOpen(mPage, '#reportSwarmModal');
    await settle(mPage, 400);
    await shot(mPage, '10-report-modal-mobile');

    await mPage.goto(`${BASE_URL}/login`, { waitUntil: 'domcontentloaded' });
    await settle(mPage, 500);
    await shot(mPage, '11-login-mobile');

    await mobileCtx.close();

    // ------------------------------------------------------------------
    // Authenticated role-based flows (unmocked emulator data)
    // ------------------------------------------------------------------
    // 1. Collector A (Toronto)
    const collACtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
    });
    const collA = await collACtx.newPage();
    await login(collA, 'qa-collector-a@example.org');
    await shot(collA, '13-collector-dashboard-desktop', true);

    await collA.goto(`${BASE_URL}/swarmlist`, {
      waitUntil: 'domcontentloaded',
    });
    await settle(collA, 500);
    await shot(collA, '14-collector-swarmlist-desktop', true);
    await collACtx.close();

    // 2. Club Admin A (Toronto) — dispatch & pending collector approvals
    const adminACtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
    });
    const adminA = await adminACtx.newPage();
    await login(adminA, 'qa-admin-a@example.org');
    await shot(adminA, '15-club-admin-dashboard-desktop', true);

    await adminA.goto(`${BASE_URL}/collector_admin`, {
      waitUntil: 'domcontentloaded',
    });
    await settle(adminA, 500);
    await shot(adminA, '16-club-admin-approvals-desktop', true);
    await adminACtx.close();

    // 3. Collector B (Cape Town) — tenant isolation proof
    const collBCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
    });
    const collB = await collBCtx.newPage();
    await login(collB, 'qa-collector-b@example.org');
    await shot(collB, '17-isolation-cape-town-desktop', true);
    await collBCtx.close();

    // 4. Site Admin — global overview
    const siteCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
    });
    const site = await siteCtx.newPage();
    await login(site, 'qa-site-admin@example.org');
    await site.goto(`${BASE_URL}/admin`, { waitUntil: 'domcontentloaded' });
    await settle(site, 600);
    await shot(site, '18-site-admin-desktop', true);
    await siteCtx.close();

    // 5. Security edge case: Collector B attempting /collector_admin -> 403
    const secCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
    });
    const secPage = await secCtx.newPage();
    await login(secPage, 'qa-collector-b@example.org');
    await secPage.goto(`${BASE_URL}/collector_admin`, {
      waitUntil: 'domcontentloaded',
    });
    await settle(secPage, 400);
    await shot(secPage, '19-role-guard-403-desktop');
    await secCtx.close();

    console.log(`All walkthrough screenshots saved to ${OUT_DIR}`);
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
