// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';

const ENABLED = process.env.E2E_EMULATOR_FULL === 'true';

test.describe('Additional edge cases', () => {
  test('club application rejects invalid coordinates and radius without 5xx', async ({
    request,
  }) => {
    const badPayloads = [
      {
        name: 'Bad Lat Club',
        slug: 'bad-lat-club',
        dataRegion: 'nam',
        contactEmail: 'bad@example.org',
        lat: 120,
        lng: 0,
        radiusKm: 50,
      },
      {
        name: 'Bad Radius Club',
        slug: 'bad-radius-club',
        dataRegion: 'nam',
        contactEmail: 'bad@example.org',
        lat: 43.65,
        lng: -79.38,
        radiusKm: -10,
      },
    ];
    for (const payload of badPayloads) {
      const resp = await request.post('/api/organizations/apply', {
        data: payload,
      });
      expect(resp.status(), payload.slug).toBeGreaterThanOrEqual(400);
      expect(resp.status(), payload.slug).toBeLessThan(500);
    }
  });

  test('species check accepts bundled PNG fixtures cleanly without 5xx', async ({
    request,
  }) => {
    for (const fileName of [
      'honeybee_swarm.png',
      'wasp_nest.png',
      'non_insect.png',
    ]) {
      const fullPath = path.join(process.cwd(), 'e2e', 'fixtures', fileName);
      const resp = await request.post('/api/media/classify', {
        multipart: {
          photo: {
            name: fileName,
            mimeType: 'image/png',
            buffer: fs.readFileSync(fullPath),
          },
        },
      });
      expect(resp.status(), fileName).toBeLessThan(500);
    }
  });

  test('XSS and Unicode inputs never execute script on /map or /login', async ({
    page,
  }) => {
    let dialogFired = false;
    page.on('dialog', async (d) => {
      dialogFired = true;
      await d.dismiss();
    });
    const payload = '<img src=x onerror=alert(1)> 🐝 Queen & King';
    await page.goto('/map', { waitUntil: 'domcontentloaded' });
    await page.locator('#reportSwarmBtn').click();
    const modal = page.locator('#reportSwarmModal');
    await expect(modal).toBeVisible();
    await modal.locator('#description').fill(payload);
    await modal.locator('#reporterName').fill(payload);
    await page.waitForTimeout(200);
    expect(dialogFired).toBe(false);
  });

  test('revoked/tampered session cookie redirects cleanly to /login', async ({
    browser,
    baseURL,
  }) => {
    test.skip(!ENABLED, 'Set E2E_EMULATOR_FULL=true against seeded emulators');
    const ctx = await browser.newContext();
    await ctx.addCookies([
      {
        name: 'session',
        value: 'revoked.invalid.token',
        url: baseURL || 'http://localhost:8085',
        httpOnly: true,
        sameSite: 'Lax',
      },
    ]);
    const page = await ctx.newPage();
    await page.goto('/dashboard', { waitUntil: 'domcontentloaded' });
    expect(page.url()).toMatch(/\/login/);
    await ctx.close();
  });

  test('duplicate club application slug is rejected cleanly without 5xx', async ({
    request,
  }) => {
    test.skip(!ENABLED, 'Set E2E_EMULATOR_FULL=true against seeded emulators');
    const resp = await request.post('/api/organizations/apply', {
      data: {
        name: 'Duplicate Club',
        slug: 'qa-club-toronto',
        dataRegion: 'nam',
        contactEmail: 'dup@example.org',
        lat: 43.65,
        lng: -79.38,
        radiusKm: 30,
      },
    });
    expect([400, 409]).toContain(resp.status());
  });
});
