// Copyright (c) 2026 Frank Currie (frank@sfle.ca)
import { test, expect } from '@playwright/test';

test.describe('Contact validation and trust checks', () => {
  test('POST /confirm_swarm rejects fictional phones, repeating digits, and disposable emails', async ({
    request,
  }) => {
    const base = {
      referenceID: '11111111-2222-4333-8444-555555555555',
      description: 'Cluster on fence post',
      latitude: '43.6532',
      longitude: '-79.3832',
      intersection: 'King & Bay',
    };

    const fictionalPhone = await request.post('/confirm_swarm', {
      form: { ...base, reporterPhone: '416-555-0199' },
    });
    expect(fictionalPhone.status()).toBe(400);

    const repeatingPhone = await request.post('/confirm_swarm', {
      form: { ...base, reporterPhone: '111-111-1111' },
    });
    expect(repeatingPhone.status()).toBe(400);

    const disposableEmail = await request.post('/confirm_swarm', {
      form: {
        ...base,
        reporterPhone: '416-555-2199',
        reporterEmail: 'prank@mailinator.com',
      },
    });
    expect(disposableEmail.status()).toBe(400);
    expect(await disposableEmail.text()).toMatch(/disposable/i);

    const invalidToken = await request.get(
      '/swarm/verify-email?token=nonexistent-token-check',
    );
    expect(invalidToken.status()).toBe(400);

    const smsUnconfigured = await request.post('/api/verify/sms/send', {
      data: { phone: '416-555-2199' },
    });
    expect([400, 503]).toContain(smsUnconfigured.status());
  });
});
