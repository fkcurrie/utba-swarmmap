// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

test('deployment validation - basic elements and assets', async ({
  page,
  context,
}, testInfo) => {
  const failedRequests = [];
  const consoleErrors = [];
  const pageErrors = [];
  const serverErrors = [];

  const baseURL = testInfo.project.use.baseURL || 'default';
  console.log(`Validating deployment at: ${baseURL}`);
  const origin = baseURL !== 'default' ? new URL(baseURL).origin : '';

  page.on('pageerror', (err) => {
    const msg = err && err.message ? err.message : String(err);
    // WebKit emits a pageerror when page reload or navigation cancels an in-flight CORS
    // fetch to external map tiles or fonts (openfreemap.org sends Access-Control-Allow-Origin: *).
    if (
      /due to access control checks/i.test(msg) &&
      /(openfreemap\.org|mapbox\.com)/i.test(msg)
    ) {
      console.log(`Ignoring WebKit cancelled external map fetch: ${msg}`);
      return;
    }
    pageErrors.push(msg);
  });

  // Grant geolocation permissions to prevent browser prompts and ensure main.js logic can proceed
  if (baseURL !== 'default') {
    try {
      const origin = new URL(baseURL).origin;
      await context.grantPermissions(['geolocation'], { origin });
      await context.setGeolocation({ latitude: 43.6532, longitude: -79.3832 });
      console.log(`Granted geolocation permissions for ${origin}`);
    } catch (e) {
      console.warn('Failed to grant geolocation permissions:', e.message);
    }
  }

  // Track failed requests
  let reportSubmitConfirmed = false;
  page.on('requestfailed', (request) => {
    const url = request.url();
    const errorText = request.failure().errorText;

    // Ignore background tracking requests aborted when navigating away (5xx is caught by response listener)
    if (url.includes('/api/track_visit') && errorText === 'net::ERR_ABORTED') {
      console.log(`Ignoring aborted tracking request: ${url}`);
      return;
    }

    // window.location.reload() immediately follows confirm_swarm 200 and can abort Playwright's mocked stream teardown
    if (
      reportSubmitConfirmed &&
      url.includes('/confirm_swarm') &&
      errorText === 'net::ERR_ABORTED'
    ) {
      return;
    }

    // Ignore optional map/external assets that might fail in CI
    if (
      url.includes('mapbox.com') ||
      url.includes('events.mapbox.com') ||
      url.includes('openfreemap.org') ||
      url.includes('unpkg.com') ||
      url.includes('geoapify.com') ||
      url.includes('nominatim.openstreetmap.org') ||
      url.includes('fonts.googleapis.com') ||
      url.includes('fonts.gstatic.com') ||
      url.includes('favicon.ico') ||
      (url.includes('/api/track_event') &&
        /cancel|abort/i.test(String(errorText)))
    ) {
      console.log(
        `Ignoring failed non-critical request: ${url} (${errorText})`,
      );
      return;
    }

    failedRequests.push(`${url}: ${errorText}`);
  });

  // Track HTTP errors (4xx, 5xx) — fail immediately on internal 5xx (including /api/track_visit)
  page.on('response', (response) => {
    const status = response.status();
    const url = response.url();
    if (status >= 400) {
      if (
        url.includes('mapbox.com') ||
        url.includes('events.mapbox.com') ||
        url.includes('openfreemap.org') ||
        url.includes('unpkg.com') ||
        url.includes('geoapify.com') ||
        url.includes('nominatim.openstreetmap.org') ||
        url.includes('fonts.googleapis.com') ||
        url.includes('fonts.gstatic.com') ||
        url.includes('favicon.ico')
      ) {
        return;
      }
      console.log(`HTTP ${status} for ${url}`);
      if (status >= 500 && (!origin || url.startsWith(origin))) {
        serverErrors.push(`HTTP ${status} for ${url}`);
      }
    }
  });

  // Track console errors
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      // Ignore various Mapbox-related errors that are either expected in some CI environments
      // or handled gracefully by the UI with fallbacks/alerts.
      if (text.includes('Mapbox token is missing')) return;
      if (text.includes('Mapbox library failed to load')) return;
      if (text.includes('MapLibre GL JS is not loaded')) return;
      if (text.includes('Map initialization error')) return;
      if (text.includes('tiles.openfreemap.org')) return;
      if (
        text.includes('TypeError: Failed to fetch') &&
        text.includes('maplibre-gl')
      )
        return;
      if (
        text.includes('track_visit') ||
        text.includes('Failed to track visit')
      )
        return;
      if (text.includes('net::ERR_EMPTY_RESPONSE')) return;
      if (text.includes('net::ERR_ABORTED')) return;
      if (text.includes('net::ERR_CONNECTION_CLOSED')) return;
      if (text.includes('net::ERR_CONNECTION_RESET')) return;
      if (text.includes('favicon.ico')) return;
      if (text.includes('getLayer')) return; // Ignore Mapbox internal layer cleanup issues
      // WebKit headless emits MapLibre tile/sprite decode errors when external tiles are unreachable
      if (
        text.includes('createImageBitmap') ||
        (text === 'Error' &&
          (msg.location()?.url?.includes('maplibre') ||
            testInfo.project.name === 'iphone-15'))
      ) {
        return;
      }

      // Ignore generic resource load failures as they are often flaky in CI for non-critical assets
      // (like tracking pixels, optional fonts, etc.) and we track HTTP 4xx/5xx separately.
      if (text.includes('Failed to load resource')) {
        console.log(`Ignoring console error: ${text}`);
        return;
      }

      consoleErrors.push(text);
    }
  });

  // Increase reliability by waiting for various load states
  await page.goto('/', { waitUntil: 'load', timeout: 30000 });
  await page.waitForLoadState('domcontentloaded');
  // Network idle can be flaky if there are long-running background requests, so we wrap it with a short timeout
  await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {
    console.log(
      'Timed out waiting for network idle, proceeding with validation',
    );
  });

  // 1. Verify platform landing page (/) has no city-specific map, legend, test clubs, or raw GCP region IDs
  await expect(page).toHaveTitle(/SwarmMap|UTBA Swarm Map/i);
  await expect(page.locator('#findHubBtn')).toBeVisible({ timeout: 30000 });
  await expect(
    page.locator('a[href="/map"]').locator('visible=true').first(),
  ).toBeVisible();
  await expect(page.locator('#map')).toHaveCount(0);
  await expect(page.locator('#legendTitle')).toHaveCount(0);
  const landingText = await page.locator('body').innerText();
  expect(landingText).toMatch(/Where your data lives/i);
  expect(landingText).not.toMatch(
    /toronto-test-club|london-test-club|sydney-test-club|northamerica-northeast2|europe-west1|asia-southeast1/,
  );

  // 1a. Verify landing page has no horizontal overflow on mobile (390x844)
  const originalViewport = page.viewportSize() || { width: 1280, height: 720 };
  await page.setViewportSize({ width: 390, height: 844 });
  const landingOverflow = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  expect(
    landingOverflow.scrollWidth,
    `Landing page overflows horizontally on 390x844 (scrollWidth=${landingOverflow.scrollWidth}, clientWidth=${landingOverflow.clientWidth})`,
  ).toBeLessThanOrEqual(landingOverflow.clientWidth + 1);
  await page.setViewportSize(originalViewport);

  // 1b. Exercise Set up your club modal submission (intercepted so Firestore stays clean)
  let capturedApplyPayload = null;
  await page.route('**/api/organizations/apply', async (route) => {
    capturedApplyPayload = JSON.parse(route.request().postData() || '{}');
    await route.fulfill({
      status: 201,
      contentType: 'application/json',
      body: JSON.stringify({
        slug: capturedApplyPayload.slug,
        status: 'pending',
      }),
    });
  });
  await page
    .getByRole('button', { name: /Set up your club/i })
    .first()
    .click();
  const applyModal = page.locator('#applyOrgModal');
  await expect(applyModal).toBeVisible({ timeout: 15000 });
  await applyModal.locator('#orgName').fill('Smoke Test Apiaries');
  await expect(applyModal.locator('#orgSlugPreview')).toContainText(
    'beeswarmmap.org/c/smoke-test-apiaries',
  );
  await applyModal.locator('#orgCountrySelect').selectOption('GB');
  await expect(applyModal.locator('#orgHostingSummary')).toContainText(
    /Belgium/i,
  );
  await expect(applyModal.locator('#orgRequestLocalHosting')).toBeVisible();
  await applyModal.locator('#orgRequestLocalHosting').check();
  await applyModal.locator('#orgDisableGlobalAI').check();
  await applyModal.locator('#orgEmail').fill('smoke@example.org');
  await applyModal.locator('#orgWebsite').fill('https://smoke-bees.org');
  await applyModal.locator('.org-radius-preset[data-radius="30"]').click();
  await applyModal.locator('#orgAdvancedCoords summary').click();
  await applyModal.locator('#orgLat').fill('51.5074');
  await applyModal.locator('#orgLng').fill('-0.1278');
  await applyModal.locator('#applyOrgSubmitBtn').click();
  await expect(applyModal.locator('#applyOrgStatus')).toContainText(
    /waiting for review/i,
    { timeout: 10000 },
  );
  expect(capturedApplyPayload).toMatchObject({
    slug: 'smoke-test-apiaries',
    dataRegion: 'eur',
    preferredCountry: 'GB',
    requestLocalHosting: true,
    website: 'https://smoke-bees.org',
    disableGlobalAI: true,
    radiusKm: 30,
  });
  await page.unroute('**/api/organizations/apply');
  await applyModal.locator('.btn-close').click();
  await expect(applyModal).not.toBeVisible({ timeout: 10000 });

  // Navigate to /map for live swarm map, legend, and report modal checks
  await page.goto('/map', { waitUntil: 'load', timeout: 30000 });
  await page.waitForLoadState('domcontentloaded');
  await page.waitForLoadState('networkidle', { timeout: 10000 }).catch(() => {
    console.log(
      'Timed out waiting for network idle on /map, proceeding with validation',
    );
  });

  // 2. Verify key UI elements on /map are present
  console.log('Verifying key UI elements...');
  const reportBtn = page.locator('#reportSwarmBtn');
  try {
    await expect(reportBtn).toBeVisible({ timeout: 30000 });
  } catch (error) {
    console.error('Report button visibility failure details:', {
      text: await reportBtn.innerText().catch(() => 'could not get innerText'),
      html: await reportBtn.innerHTML().catch(() => 'could not get innerHTML'),
      classes: await reportBtn
        .getAttribute('class')
        .catch(() => 'could not get class'),
    });
    throw error;
  }
  await expect(reportBtn).toHaveClass(/btn-primary/);
  // Using an even more flexible regex to handle potential rendering differences,
  // whitespace, or flaky text updates during geolocation.
  // We also log the actual text if it fails to help debugging.
  const actualReportBtnText = await reportBtn
    .innerText()
    .catch(() => 'unknown');
  try {
    await expect(reportBtn).toHaveText(/Report (a Swarm )?at Your Location/i);
  } catch (error) {
    console.error(
      `Report button text mismatch. Expected regex: /Report (a Swarm )?at Your Location/i, Actual text: "${actualReportBtnText}"`,
    );
    throw error;
  }
  await expect(reportBtn).toHaveAttribute(
    'aria-label',
    /Report a Bee Swarm at your current location/i,
  );
  await expect(reportBtn.locator('i.fa-location-dot')).toBeAttached();

  const map = page.locator('#map');

  // If visibility check fails, we want to know why (e.g. is height 0?)
  try {
    await expect(map).toBeVisible({ timeout: 30000 });
  } catch (error) {
    const box = await map.boundingBox();
    const styles = await map.evaluate((el) => {
      const s = window.getComputedStyle(el);
      return {
        display: s.display,
        visibility: s.visibility,
        height: s.height,
        width: s.width,
        opacity: s.opacity,
      };
    });
    console.error('Map visibility failure details:', {
      boundingBox: box,
      computedStyles: styles,
      html: await map.innerHTML().catch(() => 'could not get innerHTML'),
    });
    throw error;
  }

  // Check if CSS is applied (map should be bounded between 280px and 540px to prevent scroll traps)
  const mapHeightPx = parseInt(
    await map.evaluate((el) => window.getComputedStyle(el).height),
    10,
  );
  expect(
    mapHeightPx,
    `Map height should be at least 280px, but got ${mapHeightPx}px`,
  ).toBeGreaterThanOrEqual(280);
  expect(
    mapHeightPx,
    `Map height should be at most 540px to avoid trapping page scroll, but got ${mapHeightPx}px`,
  ).toBeLessThanOrEqual(540);

  // Verify /map has no horizontal overflow on mobile (390x844)
  await page.setViewportSize({ width: 390, height: 844 });
  const mapOverflow = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  expect(
    mapOverflow.scrollWidth,
    `Map page overflows horizontally on 390x844 (scrollWidth=${mapOverflow.scrollWidth}, clientWidth=${mapOverflow.clientWidth})`,
  ).toBeLessThanOrEqual(mapOverflow.clientWidth + 1);
  await page.setViewportSize(originalViewport);

  const legend = page.locator('#legendTitle');
  await expect(legend).toBeVisible({ timeout: 15000 });
  await expect(legend).toHaveText(/Map Legend/i);
  await expect(legend.locator('i.fa-circle-info')).toBeAttached();

  // Check legend items specifically within the aside area for robustness
  console.log('Verifying legend items...');
  const legendItems = page.locator('aside .legend-item');
  await expect(legendItems).toHaveCount(6);

  // Verify specific legend text and colors for robustness
  const expectedLegend = [
    { text: /Reported/i, color: 'rgb(232, 65, 24)' }, // #e84118
    { text: /Verified/i, color: 'rgb(251, 197, 49)' }, // #fbc531
    { text: /Claimed/i, color: 'rgb(255, 140, 0)' }, // #ff8c00
    { text: /Captured/i, color: 'rgb(76, 209, 55)' }, // #4cd137
    { text: /Archived/i, color: 'rgb(72, 126, 176)' }, // #487eb0
  ];

  for (let i = 0; i < expectedLegend.length; i++) {
    const item = legendItems.nth(i);
    await expect(item).toContainText(expectedLegend[i].text);
    const colorSpan = item.locator('.legend-color');
    await expect(colorSpan).toBeVisible();

    // Use normalized color comparison to handle browser spacing differences in rgb strings
    const actualColor = await colorSpan.evaluate(
      (el) => window.getComputedStyle(el).backgroundColor,
    );
    const normalize = (c) => {
      if (!c) return '';
      // Remove spaces and lowercase
      let n = c.replace(/\s+/g, '').toLowerCase();
      // Handle rgba(r,g,b,1) -> rgb(r,g,b)
      return n.replace(/rgba\((\d+,\d+,\d+),1\)/, 'rgb($1)');
    };
    expect(
      normalize(actualColor),
      `Legend item ${i} (${expectedLegend[i].text}) has wrong color (Actual: ${actualColor})`,
    ).toBe(normalize(expectedLegend[i].color));
  }

  const footer = page.locator('footer');
  await expect(footer).toBeVisible();
  await expect(footer).toContainText(/Contact|contact us/i);
  await expect(footer).toContainText(/Terms/i);
  await expect(footer).toContainText(/Privacy/i);

  // Verify footer contact link
  const footerLink = footer.getByRole('link', { name: /Contact|contact us/i });
  await expect(footerLink).toHaveAttribute('href', /^mailto:/);
  await expect(footerLink).toBeVisible();

  // Verify Feedback button is present (expand mobile navbar menu if collapsed)
  const navToggle = page.locator('.navbar-toggler');
  const navMenu = page.locator('#navbarNav');
  const toggleVisible = await navToggle.isVisible();
  if (toggleVisible) {
    await navToggle.click();
    await expect(navMenu).toHaveClass(/show/);
  }
  const feedbackBtn = page.getByRole('button', { name: /Feedback/i });
  await expect(feedbackBtn.first()).toBeVisible();
  if (toggleVisible) {
    await navToggle.click();
    await expect(navMenu).not.toHaveClass(/show|collapsing/);
  }

  // 3. Verify Report Modal functionality
  console.log('Verifying Report Modal...');
  await reportBtn.evaluate((el) => el.scrollIntoView({ block: 'center' }));
  await reportBtn.click();
  const modal = page.locator('#reportSwarmModal');
  await expect(modal).toBeVisible({ timeout: 30000 });
  await expect(modal.locator('.modal-title')).toContainText(
    /Report Bee Swarm/i,
  );
  await expect(modal.locator('i.fa-bug')).toBeAttached();

  const submitBtn = modal.locator('button[type="submit"]');
  await expect(submitBtn).toBeVisible();
  await expect(submitBtn).toHaveText(/Submit Report/i);

  // Reporter email must be optional (placeholder says optional, must not block submit)
  await expect(modal.locator('#reporterEmail')).not.toHaveAttribute(
    'required',
    /.*/,
  );

  const cameraBtn = modal.locator('button:has-text("Camera")');
  await expect(cameraBtn).toBeVisible();

  const videoBtn = modal.locator('button:has-text("Video")');
  await expect(videoBtn).toBeVisible();

  // Actually fill & submit Report a Swarm with email left blank (mocked endpoints so Firestore stays clean)
  let prepareCalled = false;
  let confirmCalled = false;
  const dialogs = [];
  const dialogHandler = async (dialog) => {
    dialogs.push(dialog.message());
    await dialog.accept();
  };
  page.on('dialog', dialogHandler);
  await page.route('**/prepare_swarm', async (route) => {
    prepareCalled = true;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        referenceID: 'ref-e2e-smoke',
        description: 'Smoke test swarm',
        latitude: '43.6532',
        longitude: '-79.3832',
        nearestIntersection: 'Queen St & Yonge St',
        mediaURLs: [],
      }),
    });
  });
  await page.route('**/confirm_swarm', async (route) => {
    confirmCalled = true;
    reportSubmitConfirmed = true;
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ status: 'ok' }),
    });
  });

  await expect(modal).toHaveClass(/show/);
  await modal.locator('#reporterName').fill('Smoke Reporter');
  await modal.locator('#reporterPhone').fill('4165552199');
  await modal.locator('#intersection').fill('Queen St & Yonge St');
  await modal.locator('#description').fill('Football-sized cluster');
  await expect(modal.locator('#reporterPhone')).toHaveValue('4165552199');
  await submitBtn.scrollIntoViewIfNeeded();
  await expect(submitBtn).toBeEnabled();
  await submitBtn.click();
  await expect.poll(() => prepareCalled, { timeout: 15000 }).toBe(true);
  await expect.poll(() => confirmCalled, { timeout: 15000 }).toBe(true);
  await expect
    .poll(() => dialogs.some((d) => /submitted successfully/i.test(d)), {
      timeout: 10000,
    })
    .toBe(true);
  page.off('dialog', dialogHandler);
  await page.unroute('**/prepare_swarm');
  await page.unroute('**/confirm_swarm');
  await page.waitForLoadState('load', { timeout: 30000 }).catch(() => {});

  // 4. Verify map is initialized or a fallback alert is present
  console.log('Verifying map state...');
  const mapViewElement = page.locator(
    '#map.maplibregl-map, #map .maplibregl-canvas, #map.mapboxgl-map, #map .alert',
  );
  await expect(mapViewElement.first()).toBeVisible({ timeout: 30000 });

  // 5. Verify no critical assets failed to load
  if (failedRequests.length > 0) {
    console.error('Failed requests:', failedRequests);
  }
  expect(
    failedRequests,
    `Found ${failedRequests.length} failed requests: ${failedRequests.join(', ')}`,
  ).toHaveLength(0);

  // 6. Verify no console errors, uncaught JS exceptions, or internal 5xx responses
  if (consoleErrors.length > 0) {
    console.error('Console errors:', consoleErrors);
  }
  expect(
    consoleErrors,
    `Found ${consoleErrors.length} console errors: ${consoleErrors.join(', ')}`,
  ).toHaveLength(0);

  expect(
    pageErrors,
    `Found ${pageErrors.length} uncaught JS errors: ${pageErrors.join(', ')}`,
  ).toHaveLength(0);

  expect(
    serverErrors,
    `Found ${serverErrors.length} internal 5xx responses: ${serverErrors.join(', ')}`,
  ).toHaveLength(0);

  // 7. Verify map is rendered (if initialized)
  if ((await page.locator('.maplibregl-map, .mapboxgl-map').count()) > 0) {
    // Wait for at least the map canvas to be visible. Increased timeout for CI robustness.
    await expect(
      page.locator('.maplibregl-canvas, .mapboxgl-canvas').first(),
    ).toBeVisible({
      timeout: 30000,
    });
  }

  // 8. Verify visible images are rendered (non-zero size)
  const images = page.locator('img:visible');
  const imageCount = await images.count();
  for (let i = 0; i < imageCount; i++) {
    const img = images.nth(i);
    const src = (await img.getAttribute('src')) || '';
    const alt = (await img.getAttribute('alt')) || 'no alt';
    // Skip Mapbox images and data URIs as they can have transitional 0-size states
    // or be used for tracking/spacers
    if (src.includes('mapbox.com') || src.startsWith('data:')) continue;

    const box = await img.boundingBox();
    // If it's visible but has no box, or very small, it might be a tracking pixel or still loading
    if (!box || (box.width <= 1 && box.height <= 1)) {
      console.log(
        `Skipping potential tracking pixel or small image: ${src} (alt: ${alt})`,
      );
      continue;
    }

    expect(
      box.width,
      `Visible image ${i} (${src}, alt: ${alt}) has zero width`,
    ).toBeGreaterThan(1);
    expect(
      box.height,
      `Visible image ${i} (${src}, alt: ${alt}) has zero height`,
    ).toBeGreaterThan(1);
  }

  // 9. Visual check - attach a screenshot to the test report
  await testInfo.attach('deployment-screenshot', {
    body: await page.screenshot({ fullPage: true }),
    contentType: 'image/png',
  });
});
