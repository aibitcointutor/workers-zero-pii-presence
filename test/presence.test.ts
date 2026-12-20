import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  EphemeralPresenceRegistry,
  generateEphemeralTabNonce,
  handlePresenceFetch,
} from '../src/index.ts';

describe('workers-zero-pii-presence', () => {
  it('tracks live concurrent tabs strictly in volatile RAM, evicts stale nonces after TTL, and honors owner exclusion', async () => {
    const registry = new EphemeralPresenceRegistry({
      sections: ['home', 'docs', 'labs', 'other'] as const,
      defaultSection: 'other',
      ttlMs: 95_000,
      maxTrackedTabs: 100,
    });

    const tab1 = generateEphemeralTabNonce();
    const tab2 = generateEphemeralTabNonce();
    const t0 = 1_700_000_000_000;

    assert.deepEqual(registry.ping(tab1, 'home', t0), { ok: true, onlineNow: 1 });
    assert.deepEqual(registry.ping(tab2, 'labs', t0 + 10_000), { ok: true, onlineNow: 2 });
    assert.deepEqual(registry.ping('too-short', 'home', t0 + 10_000), { ok: false, onlineNow: 2 });

    const snap1 = registry.snapshot(t0 + 20_000);
    assert.equal(snap1.onlineNow, 2);
    assert.equal(snap1.bySection.home, 1);
    assert.equal(snap1.bySection.labs, 1);

    // After 96s without heartbeat from tab1, tab1 auto-evicts while tab2 remains active
    const snap2 = registry.snapshot(t0 + 96_000);
    assert.equal(snap2.onlineNow, 1);
    assert.equal(snap2.bySection.home, 0);
    assert.equal(snap2.bySection.labs, 1);

    // Fetch handler test (cross-site rejected, owner cookie excluded, valid ping accepted)
    const crossSiteRes = await handlePresenceFetch(
      new Request('https://example.com/api/presence/ping', {
        method: 'POST',
        headers: { 'sec-fetch-site': 'cross-site', 'content-type': 'application/json' },
        body: JSON.stringify({ tabId: generateEphemeralTabNonce(), section: 'docs' }),
      }),
      registry,
    );
    assert.equal(crossSiteRes.status, 403);

    const ownerExcludedRes = await handlePresenceFetch(
      new Request('https://example.com/api/presence/ping', {
        method: 'POST',
        headers: {
          'sec-fetch-site': 'same-origin',
          cookie: 'aibt_op=1',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ tabId: generateEphemeralTabNonce(), section: 'docs' }),
      }),
      registry,
      { excludeOwnerCookieName: 'aibt_op' },
    );
    assert.equal(ownerExcludedRes.status, 200);
    const ownerJson = (await ownerExcludedRes.json()) as { excluded?: boolean };
    assert.equal(ownerJson.excluded, true);
  });
});
