// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const PUBLIC_ROUTES = [
  '/',
  '/map',
  '/login',
  '/register',
  '/auth/forgot-password',
  '/auth/reset-password?token=sample-token',
  '/privacy',
  '/terms',
  '/about',
  '/changelog',
];

test.describe('Accessibility (WCAG 2.1 AA) and CSP checks', () => {
  for (const route of PUBLIC_ROUTES) {
    test(`${route} has no critical/serious axe violations or CSP errors`, async ({
      page,
    }) => {
      const cspViolations = [];
      page.on('console', (msg) => {
        if (
          msg.type() === 'error' &&
          /content security policy|refused to (load|execute|connect)/i.test(
            msg.text(),
          )
        ) {
          cspViolations.push(msg.text());
        }
      });

      await page.goto(route, { waitUntil: 'domcontentloaded' });
      // Allow map/font settle briefly without blocking on external tiles.
      await page.waitForTimeout(500);

      // Assert page CSP violations BEFORE axe-core injects its stylesheet fetch probes.
      expect(cspViolations, `CSP violations on ${route}`).toEqual([]);

      const results = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
        .analyze();

      const severe = results.violations.filter(
        (v) => v.impact === 'critical' || v.impact === 'serious',
      );
      if (severe.length > 0) {
        const summary = severe
          .map(
            (v) =>
              `[${v.impact}] ${v.id}: ${v.help} (${v.nodes
                .slice(0, 3)
                .map((n) => n.target.join(' '))
                .join(', ')})`,
          )
          .join('\n');
        console.error(`Axe violations on ${route}:\n${summary}`);
      }
      expect(severe, `Severe a11y violations on ${route}`).toEqual([]);
    });
  }
});
