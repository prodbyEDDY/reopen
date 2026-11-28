import test from 'node:test';
import assert from 'node:assert/strict';
import { createStatsServer, StatsStore, loadAllowedStrategyIds } from './index.mjs';

test('anonymous stats server validates strategies, enforces confirmation threshold, and rate limits', async () => {
  process.env.REOPEN_ALLOW_TEST_REPORTER = '1';
  const allowed = loadAllowedStrategyIds();
  assert.ok(allowed.has('tls-t0-multisplit-midsld'));

  const store = new StatsStore({
    allowedStrategies: allowed,
    minConfirmations: 3,
    maxReportsPerWindow: 4,
  });
  const server = createStatsServer(store);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Rejects poisoned/unknown strategyId
    const badRes = await fetch(`${base}/v1/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-reporter': 'r-poison' },
      body: JSON.stringify({
        asn: 45899,
        region: 'VN',
        serviceId: 'steam',
        strategyId: 'evil-injected-strategy',
        success: true,
        appVersion: '0.1.0',
        catalogVersion: '2026-11-28',
      }),
    });
    assert.equal(badRes.status, 400);

    // 2. Requires >= 3 independent confirmations before returning in /v1/top
    for (const rep of ['user-1', 'user-2']) {
      const r = await fetch(`${base}/v1/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-test-reporter': rep },
        body: JSON.stringify({
          asn: 45899,
          region: 'VN',
          serviceId: 'steam',
          strategyId: 'tls-t0-multisplit-midsld',
          success: true,
          appVersion: '0.1.0',
          catalogVersion: '2026-11-28',
        }),
      });
      assert.equal(r.status, 202);
    }

    let top = await (await fetch(`${base}/v1/top?asn=45899&service=steam`)).json();
    assert.equal(top.strategies.length, 0, 'must not expose strategy below confirmation threshold');

    // 3rd independent confirmation unlocks /v1/top
    const r3 = await fetch(`${base}/v1/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-reporter': 'user-3' },
      body: JSON.stringify({
        asn: 45899,
        region: 'VN',
        serviceId: 'steam',
        strategyId: 'tls-t0-multisplit-midsld',
        success: true,
        appVersion: '0.1.0',
        catalogVersion: '2026-11-28',
      }),
    });
    assert.equal(r3.status, 202);

    top = await (await fetch(`${base}/v1/top?asn=45899&service=steam`)).json();
    assert.equal(top.strategies.length, 1);
    assert.equal(top.strategies[0].strategyId, 'tls-t0-multisplit-midsld');
    assert.equal(top.strategies[0].confirmations, 3);

    // 3. Rate limit triggers 429 on noisy client
    for (let i = 0; i < 4; i++) {
      await fetch(`${base}/v1/report`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-test-reporter': 'spammer' },
        body: JSON.stringify({
          asn: 45899,
          region: 'VN',
          serviceId: 'steam',
          strategyId: 'tls-t0-multisplit-midsld',
          success: true,
          appVersion: '0.1.0',
          catalogVersion: '2026-11-28',
        }),
      });
    }
    const rlRes = await fetch(`${base}/v1/report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-reporter': 'spammer' },
      body: JSON.stringify({
        asn: 45899,
        region: 'VN',
        serviceId: 'steam',
        strategyId: 'tls-t0-multisplit-midsld',
        success: true,
        appVersion: '0.1.0',
        catalogVersion: '2026-11-28',
      }),
    });
    assert.equal(rlRes.status, 429);
  } finally {
    server.close();
  }
});
