// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
// @ts-check
import { defineConfig, devices } from '@playwright/test';

const fullMatrix = process.env.FULL_DEVICE_MATRIX === 'true';
const includeEdge = process.env.INCLUDE_EDGE === 'true';

const projects = [
  {
    name: 'desktop-chrome',
    use: {
      ...devices['Desktop Chrome'],
      viewport: { width: 1280, height: 800 },
    },
  },
  {
    name: 'desktop-firefox',
    use: {
      ...devices['Desktop Firefox'],
      viewport: { width: 1280, height: 800 },
    },
    testMatch: /validate-deployment\.spec\.js|accessibility\.spec\.js/,
  },
  {
    name: 'desktop-safari',
    use: {
      ...devices['Desktop Safari'],
      viewport: { width: 1280, height: 800 },
    },
    testMatch: /validate-deployment\.spec\.js|accessibility\.spec\.js/,
  },
  {
    name: 'iphone-15',
    use: { ...devices['iPhone 15'] },
    testMatch: /validate-deployment\.spec\.js|accessibility\.spec\.js/,
  },
  {
    name: 'pixel-7',
    use: { ...devices['Pixel 7'] },
    testMatch: /validate-deployment\.spec\.js|accessibility\.spec\.js/,
  },
];

if (includeEdge) {
  projects.push({
    name: 'desktop-edge',
    use: {
      ...devices['Desktop Edge'],
      channel: 'msedge',
      viewport: { width: 1280, height: 800 },
    },
    testMatch: /validate-deployment\.spec\.js|accessibility\.spec\.js/,
  });
}

if (fullMatrix) {
  projects.push(
    {
      name: 'iphone-se',
      use: { ...devices['iPhone SE'] },
      testMatch: /validate-deployment\.spec\.js|accessibility\.spec\.js/,
    },
    {
      name: 'ipad-gen7',
      use: { ...devices['iPad (gen 7)'] },
      testMatch: /validate-deployment\.spec\.js|accessibility\.spec\.js/,
    },
  );
}

/**
 * @see https://playwright.dev/docs/test-configuration
 */
export default defineConfig({
  testDir: './',
  timeout: 90000,
  expect: {
    timeout: 15000,
  },
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  // Strict zero-flake policy: at most 1 retry; flaky-reporter flags retries.
  retries: process.env.CI ? 1 : 0,
  workers: process.env.CI ? 1 : undefined,
  reporter: [['list'], ['html', { open: 'never' }], ['./flake-reporter.js']],
  use: {
    baseURL:
      process.env.DEPLOYED_URL ||
      process.env.BASE_URL ||
      (process.env.CI ? undefined : 'http://localhost:8085'),
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
  },
  projects,
});
