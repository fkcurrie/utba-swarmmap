// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

const ENABLED = process.env.VISUAL_DIFF === 'true';

test.describe('Visual regression baselines (Linux CI only)', () => {
  test.skip(!ENABLED, 'Set VISUAL_DIFF=true after pinning Linux baselines');

  for (const [name, path] of [
    ['landing', '/'],
    ['login', '/login'],
    ['privacy', '/privacy'],
  ]) {
    test(`${name} matches baseline screenshot`, async ({ page }) => {
      await page.goto(path, { waitUntil: 'networkidle' });
      await expect(page).toHaveScreenshot(`${name}.png`, {
        fullPage: true,
        maxDiffPixelRatio: 0.01,
        mask: [page.locator('footer small')],
      });
    });
  }
});
