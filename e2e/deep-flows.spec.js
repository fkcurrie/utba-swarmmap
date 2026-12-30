// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const ENABLED = process.env.E2E_EMULATOR_FULL === 'true';
const PASSWORD = process.env.E2E_SEED_PASSWORD || 'QaTestPassword123!';
const NEW_PASSWORD = 'NewQaResetPass456!';
const FIRESTORE_URL =
  process.env.E2E_FIRESTORE_EMULATOR_URL || 'http://localhost:8081';
const GCS_URL = process.env.E2E_GCS_EMULATOR_URL || 'http://localhost:4443';
const PROJECT_ID = process.env.GCP_PROJECT_ID || 'utba-swarmmap';
const BUCKET_NAME = process.env.GCS_BUCKET_NAME || 'utba-swarmmap-media';

async function loginWithPassword(page, email, password = PASSWORD) {
  await page.goto('/login', { waitUntil: 'domcontentloaded' });
  await page.fill('input[name="email"]', email);
  await page.fill('input[name="password"]', password);
  await Promise.all([
    page.waitForURL(/\/dashboard/, { timeout: 15000 }),
    page.click('button[type="submit"]'),
  ]);
}

async function getFirestoreDoc(request, docPath) {
  const url = `${FIRESTORE_URL}/v1/projects/${PROJECT_ID}/databases/(default)/documents/${docPath}`;
  return request.get(url);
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

async function assertNoHorizontalOverflow(page, label) {
  const metrics = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  expect(
    metrics.scrollWidth,
    `${label} overflows horizontally (scrollWidth=${metrics.scrollWidth}, clientWidth=${metrics.clientWidth})`,
  ).toBeLessThanOrEqual(metrics.clientWidth + 1);
}

async function checkResponsiveA11y(page, routes) {
  const viewports = [
    { name: 'mobile-390', width: 390, height: 844 },
    { name: 'tablet-810', width: 810, height: 1080 },
  ];
  for (const vp of viewports) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    for (const route of routes) {
      const resp = await page.goto(route, { waitUntil: 'domcontentloaded' });
      expect(resp.status(), `${route} @ ${vp.name}`).toBe(200);
      await page.waitForTimeout(300);
      await assertNoHorizontalOverflow(page, `${route} @ ${vp.name}`);
      await assertNoSevereAxe(page, `${route} @ ${vp.name}`);
    }
  }
}

test.describe('Deep emulator flows', () => {
  test.describe.configure({ mode: 'serial' });
  test.skip(!ENABLED, 'Set E2E_EMULATOR_FULL=true against seeded emulators');

  let uploadedSwarmID = '';
  let uploadedMediaURL = '';
  let uploadedObjectKey = '';

  test('double-tap protection keeps /reportSwarmForm to one /prepare_swarm request', async ({
    page,
    context,
    baseURL,
  }) => {
    const origin = new URL(baseURL || 'http://localhost:8085').origin;
    await context.grantPermissions(['geolocation'], { origin });
    await context.setGeolocation({ latitude: 43.6532, longitude: -79.3832 });

    let prepareCalls = 0;
    const dialogHandler = async (dialog) => {
      await dialog.accept();
    };
    page.on('dialog', dialogHandler);

    await page.route('**/prepare_swarm', async (route) => {
      prepareCalls += 1;
      await new Promise((r) => setTimeout(r, 400));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          referenceID: '11111111-1111-4111-8111-111111111111',
          description: 'Double-tap test swarm',
          latitude: 43.6532,
          longitude: -79.3832,
          nearestIntersection: 'Yonge & Dundas',
          mediaURLs: [],
        }),
      });
    });
    await page.route('**/confirm_swarm', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ status: 'ok' }),
      });
    });

    await page.goto('/map', { waitUntil: 'domcontentloaded' });
    await page.locator('#reportSwarmBtn').click();
    const modal = page.locator('#reportSwarmModal');
    await expect(modal).toBeVisible();
    await modal.locator('#reporterName').fill('Double Tap Tester');
    await modal.locator('#reporterPhone').fill('4165552191');
    await modal.locator('#intersection').fill('Yonge & Dundas');
    await modal.locator('#description').fill('Rapid double submit test');

    const submitBtn = modal.locator('button[type="submit"]');
    await submitBtn.click();
    await expect(submitBtn).toBeDisabled();
    // Attempt a forced second click and direct submit event while in-flight.
    await submitBtn.click({ force: true }).catch(() => {});
    await modal.locator('#reportSwarmForm').evaluate((form) => {
      form.dispatchEvent(
        new Event('submit', { bubbles: true, cancelable: true }),
      );
    });
    await expect.poll(() => prepareCalls, { timeout: 10000 }).toBe(1);
    await page.waitForTimeout(600);
    expect(prepareCalls).toBe(1);

    page.off('dialog', dialogHandler);
    await page.unroute('**/prepare_swarm');
    await page.unroute('**/confirm_swarm');
  });

  test('unmocked photo upload persists PNG to GCS emulator', async ({
    page,
    context,
    request,
    baseURL,
  }) => {
    const origin = new URL(baseURL || 'http://localhost:8085').origin;
    await context.grantPermissions(['geolocation'], { origin });
    await context.setGeolocation({ latitude: 43.6532, longitude: -79.3832 });

    const dialogs = [];
    const dialogHandler = async (dialog) => {
      dialogs.push(dialog.message());
      await dialog.accept().catch(() => {});
    };
    page.on('dialog', dialogHandler);

    await page.goto('/map', { waitUntil: 'domcontentloaded' });
    await page.locator('#reportSwarmBtn').click();
    const modal = page.locator('#reportSwarmModal');
    await expect(modal).toBeVisible();

    const fixturePath = path.join(
      process.cwd(),
      'e2e',
      'fixtures',
      'honeybee_swarm.png',
    );
    await modal.locator('#gallery-input').setInputFiles(fixturePath);
    await expect(modal.locator('#fileManagementArea')).toBeVisible();
    await expect(modal.locator('#totalFileCount')).toContainText(
      '1 file(s) ready',
    );

    // Local blob preview renders inside the media viewer modal.
    await modal.locator('.preview-file-btn').click();
    const viewerModal = page.locator('#media-viewer-modal');
    await expect(viewerModal).toBeVisible();
    await expect
      .poll(
        () =>
          page.locator('#media-viewer').evaluate((el) => ({
            ready: el.complete && el.naturalWidth > 0,
            src: el.getAttribute('src') || '',
          })),
        { timeout: 10000 },
      )
      .toMatchObject({ ready: true });
    const previewSrc = await page
      .locator('#media-viewer')
      .evaluate((el) => el.src);
    expect(previewSrc.startsWith('blob:')).toBe(true);
    await viewerModal.locator('.btn-close').click();
    await expect(viewerModal).not.toBeVisible();

    await modal.locator('#reporterName').fill('Photo Upload Tester');
    await modal.locator('#reporterPhone').fill('4165552192');
    await modal.locator('#intersection').fill('High Park & Bloor');
    await modal.locator('#description').fill('Unmocked GCS photo upload test');
    await modal.evaluate(() => {
      const lat = document.getElementById('latitude');
      const lng = document.getElementById('longitude');
      if (lat && !lat.value) lat.value = '43.6532';
      if (lng && !lng.value) lng.value = '-79.3832';
    });

    // Read prepareResp.json() before awaiting confirmResp so Chromium never blocks
    // Network.getResponseBody behind the post-confirm alert() dialog.
    const prepareRespPromise = page.waitForResponse((r) =>
      r.url().includes('/prepare_swarm'),
    );
    const confirmRespPromise = page.waitForResponse((r) =>
      r.url().includes('/confirm_swarm'),
    );
    await modal.locator('button[type="submit"]').click();
    const prepareResp = await prepareRespPromise;
    expect(prepareResp.status()).toBe(200);
    const prepareData = await prepareResp.json();
    const confirmResp = await confirmRespPromise;
    expect(confirmResp.status()).toBe(200);
    expect(Array.isArray(prepareData.mediaURLs)).toBe(true);
    expect(prepareData.mediaURLs).toHaveLength(1);
    uploadedMediaURL = prepareData.mediaURLs[0];
    expect(uploadedMediaURL).toMatch(
      new RegExp(
        `^https://storage\\.googleapis\\.com/${BUCKET_NAME}/[0-9a-f-]+/[0-9a-f-]+\\.png$`,
      ),
    );
    uploadedObjectKey = uploadedMediaURL.replace(
      `https://storage.googleapis.com/${BUCKET_NAME}/`,
      '',
    );

    uploadedSwarmID = prepareData.referenceID;

    await expect
      .poll(() => dialogs.some((d) => /submitted successfully/i.test(d)), {
        timeout: 10000,
      })
      .toBe(true);
    page.off('dialog', dialogHandler);

    const savedSwarmResp = await getFirestoreDoc(
      request,
      `swarms/${uploadedSwarmID}`,
    );
    expect(savedSwarmResp.status()).toBe(200);
    const savedSwarm = await savedSwarmResp.json();
    expect(savedSwarm.fields.nearestIntersection.stringValue).toBe(
      'High Park & Bloor',
    );
    expect(
      savedSwarm.fields.reportedMediaURLs.arrayValue.values[0].stringValue,
    ).toBe(uploadedMediaURL);

    // Fetch raw bytes straight back from fake-gcs-server.
    const gcsResp = await request.get(
      `${GCS_URL}/storage/v1/b/${BUCKET_NAME}/o/${encodeURIComponent(uploadedObjectKey)}?alt=media`,
    );
    expect(gcsResp.status()).toBe(200);
    expect(gcsResp.headers()['content-type'] || '').toContain('image/png');
    const body = await gcsResp.body();
    expect(
      body.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47])),
    ).toBe(true);
    expect(body.equals(fs.readFileSync(fixturePath))).toBe(true);
  });

  test('collector self-claims, updates status via JSON with notes, guards double-claim, and unclaims', async ({
    browser,
    request,
  }) => {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await loginWithPassword(page, 'qa-collector-a@example.org');

    await page.goto('/swarmlist', { waitUntil: 'domcontentloaded' });
    const claimForm = page.locator('form[action="/claim_swarm"]').filter({
      has: page.locator('input[name="swarmID"][value="qa-swarm-a-claim"]'),
    });
    await expect(claimForm).toBeVisible();
    await Promise.all([
      page.waitForURL(/\/swarmlist/),
      claimForm.locator('button[type="submit"]').click(),
    ]);

    const unclaimForm = page.locator('form[action="/unclaim_swarm"]').filter({
      has: page.locator('input[name="swarmID"][value="qa-swarm-a-claim"]'),
    });
    await expect(unclaimForm).toBeVisible();
    const csrf = await unclaimForm
      .locator('input[name="csrf_token"]')
      .inputValue();

    // Missing CSRF token must be rejected.
    const noCsrfResp = await page.request.post('/update_swarm_status', {
      data: {
        id: 'qa-swarm-a-claim',
        status: 'Verified',
        beekeeperNotes: 'Should fail without CSRF',
      },
    });
    expect(noCsrfResp.status()).toBe(403);

    // Invalid status must be rejected with 400.
    const badStatusResp = await page.request.post('/update_swarm_status', {
      headers: { 'X-CSRF-Token': csrf },
      data: {
        id: 'qa-swarm-a-claim',
        status: 'Flying',
        beekeeperNotes: 'Invalid status',
      },
    });
    expect(badStatusResp.status()).toBe(400);

    // Valid JSON update persists status + beekeeperNotes in Firestore.
    const okResp = await page.request.post('/update_swarm_status', {
      headers: { 'X-CSRF-Token': csrf },
      data: {
        id: 'qa-swarm-a-claim',
        status: 'Verified',
        beekeeperNotes: 'Calm cluster, queen spotted',
      },
    });
    expect(okResp.status()).toBe(200);

    const docResp = await getFirestoreDoc(request, 'swarms/qa-swarm-a-claim');
    expect(docResp.status()).toBe(200);
    const doc = await docResp.json();
    expect(doc.fields.status.stringValue).toBe('Verified');
    expect(doc.fields.beekeeperNotes.stringValue).toBe(
      'Calm cluster, queen spotted',
    );

    // Unclaim returns swarm to Reported with no assignee.
    await Promise.all([
      page.waitForURL(/\/swarmlist/),
      unclaimForm.locator('button[type="submit"]').click(),
    ]);
    await expect(claimForm).toBeVisible();

    // Concurrent claim race across two distinct collectors must yield [303, 409]
    // and leave exactly one owner in Firestore.
    const ctxB = await browser.newContext();
    try {
      const pageB = await ctxB.newPage();
      await loginWithPassword(pageB, 'qa-user-promote@example.org');
      await pageB.goto('/swarmlist', { waitUntil: 'domcontentloaded' });
      const csrfB = await pageB
        .locator('form[action="/claim_swarm"]')
        .filter({
          has: pageB.locator('input[name="swarmID"][value="qa-swarm-a-claim"]'),
        })
        .locator('input[name="csrf_token"]')
        .inputValue();

      const [raceA, raceB] = await Promise.all([
        page.request.post('/claim_swarm', {
          form: { csrf_token: csrf, swarmID: 'qa-swarm-a-claim' },
          maxRedirects: 0,
        }),
        pageB.request.post('/claim_swarm', {
          form: { csrf_token: csrfB, swarmID: 'qa-swarm-a-claim' },
          maxRedirects: 0,
        }),
      ]);
      expect([raceA.status(), raceB.status()].sort((a, b) => a - b)).toEqual([
        303, 409,
      ]);
      const afterRace = await (
        await getFirestoreDoc(request, 'swarms/qa-swarm-a-claim')
      ).json();
      const winner = afterRace.fields.assignedCollectorID.stringValue;
      expect(['qa-collector-a', 'qa-user-promote']).toContain(winner);

      const unclaimReq =
        winner === 'qa-collector-a' ? page.request : pageB.request;
      const unclaimCsrf = winner === 'qa-collector-a' ? csrf : csrfB;
      const unclaimResp = await unclaimReq.post('/unclaim_swarm', {
        form: { csrf_token: unclaimCsrf, swarmID: 'qa-swarm-a-claim' },
        maxRedirects: 0,
      });
      expect(unclaimResp.status()).toBe(303);
    } finally {
      await ctxB.close();
    }
    await ctx.close();
  });

  test('club admin rejects pending user and passes mobile/tablet a11y + overflow checks', async ({
    browser,
    request,
  }) => {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await loginWithPassword(page, 'qa-admin-a@example.org');

    await page.goto('/collector_admin', { waitUntil: 'domcontentloaded' });
    const rejectForm = page
      .locator('form[action="/admin/reject_user"]')
      .filter({
        has: page.locator('input[name="userID"][value="qa-pending-reject"]'),
      });
    await expect(rejectForm).toBeVisible();
    page.once('dialog', async (d) => d.accept());
    await Promise.all([
      page.waitForURL(/\/collector_admin/),
      rejectForm.locator('button[type="submit"]').click(),
    ]);
    await expect(rejectForm).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText(
      'qa-pending-reject@example.org',
    );

    const rejectedDoc = await getFirestoreDoc(
      request,
      'users/qa-pending-reject',
    );
    expect(rejectedDoc.status()).toBe(404);

    await checkResponsiveA11y(page, [
      '/dashboard',
      '/swarmlist',
      '/collectorsmap',
      '/collector_admin',
    ]);
    await ctx.close();
  });

  test('site admin renders GCS media, promotes user, deletes swarm, and passes mobile/tablet a11y', async ({
    browser,
    request,
  }) => {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    await loginWithPassword(page, 'qa-site-admin@example.org');

    // Render the real uploaded PNG bytes from fake-gcs-server in #media-viewer-modal.
    expect(uploadedMediaURL).not.toBe('');
    const gcsFetchResp = await request.get(
      `${GCS_URL}/storage/v1/b/${BUCKET_NAME}/o/${encodeURIComponent(uploadedObjectKey)}?alt=media`,
    );
    expect(gcsFetchResp.status()).toBe(200);
    const gcsBytes = await gcsFetchResp.body();
    await page.route(uploadedMediaURL, async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'image/png',
        body: gcsBytes,
      });
    });

    await page.goto('/swarmlist', { waitUntil: 'domcontentloaded' });
    const uploadedRow = page.locator('tr', { hasText: uploadedSwarmID });
    await expect(uploadedRow).toBeVisible();
    await uploadedRow.locator('.view-media-btn').click();
    const viewerModal = page.locator('#media-viewer-modal');
    await expect(viewerModal).toBeVisible();
    await expect
      .poll(
        () =>
          page.locator('#media-viewer').evaluate((el) => ({
            ready: el.complete && el.naturalWidth > 0,
            src: el.getAttribute('src') || '',
          })),
        { timeout: 10000 },
      )
      .toEqual({
        ready: true,
        src: uploadedMediaURL,
      });
    await viewerModal.locator('.btn-close').click();
    await expect(viewerModal).not.toBeVisible();
    await page.unroute(uploadedMediaURL);

    // Promote qa-user-promote from collector -> collector_admin.
    await page.goto('/admin', { waitUntil: 'domcontentloaded' });
    const promoteForm = page
      .locator('form[action="/admin/promote_user"]')
      .filter({
        has: page.locator('input[name="userID"][value="qa-user-promote"]'),
      });
    await expect(promoteForm).toBeVisible();
    await promoteForm
      .locator('select[name="role"]')
      .selectOption('collector_admin');
    await Promise.all([
      page.waitForURL(/\/admin/),
      promoteForm.locator('button[type="submit"]').click(),
    ]);
    const promotedRow = page.locator('tr', {
      hasText: 'qa-user-promote@example.org',
    });
    await expect(promotedRow).toContainText('Collector Admin');
    const promotedDoc = await (
      await getFirestoreDoc(request, 'users/qa-user-promote')
    ).json();
    expect(promotedDoc.fields.role.stringValue).toBe('collector_admin');
    expect(
      Number(promotedDoc.fields.token_version.integerValue),
    ).toBeGreaterThanOrEqual(1);

    // Delete qa-swarm-a-delete via confirm() dialog.
    const deleteDialog = async (dialog) => {
      await dialog.accept();
    };
    page.on('dialog', deleteDialog);
    const deleteForm = page
      .locator('form[action="/admin/delete_swarm"]')
      .filter({
        has: page.locator('input[name="swarmID"][value="qa-swarm-a-delete"]'),
      });
    await expect(deleteForm).toBeVisible();
    await Promise.all([
      page.waitForURL(/\/admin/),
      deleteForm.locator('button[type="submit"]').click(),
    ]);
    page.off('dialog', deleteDialog);
    await expect(deleteForm).toHaveCount(0);
    expect(
      (await getFirestoreDoc(request, 'swarms/qa-swarm-a-delete')).status(),
    ).toBe(404);

    // Clean up the uploaded swarm document too.
    const cleanupForm = page
      .locator('form[action="/admin/delete_swarm"]')
      .filter({
        has: page.locator(`input[name="swarmID"][value="${uploadedSwarmID}"]`),
      });
    if ((await cleanupForm.count()) > 0) {
      const csrf = await cleanupForm
        .locator('input[name="csrf_token"]')
        .inputValue();
      await page.request.post('/admin/delete_swarm', {
        form: { csrf_token: csrf, swarmID: uploadedSwarmID },
        maxRedirects: 0,
      });
    }

    await checkResponsiveA11y(page, ['/admin']);
    await ctx.close();
  });

  test('password reset invalidates old session cookie on mutations and rotates password', async ({
    browser,
    request,
  }) => {
    // 1. User logs in and keeps the pre-reset session cookie in ctxOld.
    const ctxOld = await browser.newContext();
    const pageOld = await ctxOld.newPage();
    await loginWithPassword(pageOld, 'qa-user-reset@example.org', PASSWORD);
    const oldCsrf = await pageOld
      .locator('input[name="csrf_token"]')
      .first()
      .inputValue();

    // 2. Request password reset and read the token from the Firestore emulator.
    const ctxReset = await browser.newContext();
    const pageReset = await ctxReset.newPage();
    await pageReset.goto('/auth/forgot-password', {
      waitUntil: 'domcontentloaded',
    });
    await pageReset.fill('#email', 'qa-user-reset@example.org');
    await pageReset.click(
      'form[action="/auth/forgot-password"] button[type="submit"]',
    );
    await expect(pageReset.locator('body')).toContainText(
      /if an account exists/i,
    );

    const userDocResp = await getFirestoreDoc(request, 'users/qa-user-reset');
    expect(userDocResp.status()).toBe(200);
    const userDoc = await userDocResp.json();
    const resetToken = userDoc.fields.reset_token.stringValue;
    expect(resetToken).toBeTruthy();

    // 3. Reset form passes axe-core, rejects short password, then succeeds.
    await pageReset.goto(`/auth/reset-password?token=${resetToken}`, {
      waitUntil: 'domcontentloaded',
    });
    await assertNoSevereAxe(pageReset, '/auth/reset-password');
    await pageReset.fill('#password', 'short');
    await pageReset.fill('#confirm_password', 'short');
    const isClientValid = await pageReset
      .locator('#password')
      .evaluate((el) => el.checkValidity());
    expect(isClientValid).toBe(false);
    // Bypass HTML5 minlength to also verify server-side enforcement.
    await pageReset
      .locator('main form')
      .evaluate((f) => f.setAttribute('novalidate', 'novalidate'));
    await pageReset.click('button[type="submit"]');
    await expect(pageReset.locator('.alert-danger')).toContainText(
      /at least 8 characters/i,
    );

    await pageReset.fill('#password', NEW_PASSWORD);
    await pageReset.fill('#confirm_password', NEW_PASSWORD);
    await pageReset.click('button[type="submit"]');
    await expect(pageReset.locator('body')).toContainText(
      /Password Reset Successful/i,
    );

    // 4. Reusing the same reset token must fail with 400.
    const reuseResp = await pageReset.request.post(
      `/auth/reset-password?token=${resetToken}`,
      { form: { password: 'AnotherPassword789!' } },
    );
    expect(reuseResp.status()).toBe(400);
    await ctxReset.close();

    // 5. Pre-reset session cookie must be rejected with 401 on mutations.
    const staleResp = await pageOld.request.post('/claim_swarm', {
      form: { csrf_token: oldCsrf, swarmID: 'qa-swarm-a-claim' },
      maxRedirects: 0,
    });
    expect(staleResp.status()).toBe(401);
    expect(await staleResp.text()).toMatch(/Session revoked/i);
    await ctxOld.close();

    // 6. Old password fails; new password logs in cleanly.
    const ctxVerify = await browser.newContext();
    const pageVerify = await ctxVerify.newPage();
    await pageVerify.goto('/login', { waitUntil: 'domcontentloaded' });
    await pageVerify.fill('input[name="email"]', 'qa-user-reset@example.org');
    await pageVerify.fill('input[name="password"]', PASSWORD);
    await pageVerify.click('button[type="submit"]');
    await expect(pageVerify.locator('body')).toContainText(
      /Invalid email or password/i,
    );

    await loginWithPassword(
      pageVerify,
      'qa-user-reset@example.org',
      NEW_PASSWORD,
    );
    await ctxVerify.close();
  });
});
