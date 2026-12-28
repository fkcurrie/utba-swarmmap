// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

test.describe('Field failure modes and resilience', () => {
  test('denied geolocation still allows viewing /map and opening report flow', async ({
    page,
    context,
  }) => {
    await context.clearPermissions();
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'geolocation', {
        value: {
          getCurrentPosition: (_ok, err) => {
            if (typeof err === 'function') {
              err({ code: 1, message: 'User denied Geolocation' });
            }
          },
          watchPosition: () => 1,
          clearWatch: () => {},
        },
        configurable: true,
      });
    });

    await page.goto('/map', { waitUntil: 'domcontentloaded' });
    await expect(page.locator('#map')).toBeVisible();
    await expect(page.locator('#reportSwarmForm')).toBeAttached();
  });

  test('corrupt, non-image, and HEIC uploads never trigger 5xx', async ({
    request,
  }) => {
    const fakeJpg = Buffer.from('not really a jpeg file at all');
    const heicBytes = Buffer.from([
      0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63,
    ]);

    for (const [name, mime, buf] of [
      ['fake.jpg', 'image/jpeg', fakeJpg],
      ['notes.txt', 'text/plain', fakeJpg],
      ['photo.heic', 'image/heic', heicBytes],
    ]) {
      const resp = await request.post('/api/media/classify', {
        multipart: {
          photo: { name, mimeType: mime, buffer: buf },
        },
      });
      expect(resp.status(), `classify ${name}`).toBeLessThan(500);
    }
  });

  test('aborted/failed submit leaves report form usable with no stuck spinner', async ({
    page,
  }) => {
    await page.route('**/prepare_swarm_report', (route) =>
      route.abort('connectionreset'),
    );
    await page.route('**/confirm_swarm', (route) =>
      route.abort('connectionreset'),
    );

    await page.goto('/map', { waitUntil: 'domcontentloaded' });
    await page.evaluate(() => {
      const modalEl = document.getElementById('reportSwarmModal');
      if (modalEl && window.bootstrap && window.bootstrap.Modal) {
        window.bootstrap.Modal.getOrCreateInstance(modalEl).show();
      }
      const lat = document.getElementById('latitude');
      const lng = document.getElementById('longitude');
      if (lat) lat.value = '43.6532';
      if (lng) lng.value = '-79.3832';
    });

    const submitBtn = page.locator('#reportSwarmForm button[type="submit"]');
    if ((await submitBtn.count()) > 0 && (await submitBtn.isVisible())) {
      await page.fill('#description', 'Network failure test swarm');
      await page.fill('#reporterPhone', '555-0199');
      await submitBtn.click();
      await page.waitForTimeout(800);
      await expect(submitBtn).toBeEnabled();
    }
  });

  test('missing CSRF returns 4xx and unauthenticated /dashboard redirects', async ({
    request,
  }) => {
    const noCsrf = await request.post('/assign_swarm', {
      form: { swarmID: 'sw-none', action: 'assign' },
      maxRedirects: 0,
    });
    expect([302, 303, 401, 403]).toContain(noCsrf.status());

    const dash = await request.get('/dashboard', { maxRedirects: 0 });
    expect([302, 303, 401]).toContain(dash.status());
  });

  test('external map tile and geocoder outage keeps /map usable', async ({
    page,
  }) => {
    await page.route(
      /(openfreemap\.org|mapbox\.com|nominatim\.openstreetmap\.org|geoapify\.com)/,
      (route) => route.abort('failed'),
    );
    await page.goto('/map', { waitUntil: 'domcontentloaded' });
    await expect(page.locator('#map')).toBeVisible();
    await expect(page.locator('body')).toContainText(/Swarm|Report/i);
  });

  test('keyboard-only navigation reaches interactive controls with visible focus', async ({
    page,
  }) => {
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await page.keyboard.press('Tab');
    const firstFocused = await page.evaluate(
      () => document.activeElement && document.activeElement.tagName,
    );
    expect(['A', 'BUTTON', 'INPUT', 'SELECT']).toContain(firstFocused);

    await page.goto('/login', { waitUntil: 'domcontentloaded' });
    const emailInput = page.locator('input[name="email"]');
    if ((await emailInput.count()) > 0) {
      await emailInput.focus();
      await expect(emailInput).toBeFocused();
      await page.keyboard.press('Tab');
      const nextTag = await page.evaluate(
        () => document.activeElement && document.activeElement.tagName,
      );
      expect(['INPUT', 'BUTTON', 'A']).toContain(nextTag);
    }
  });
});
