import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ALL_TUNNEL_STATES,
  DEFAULT_BACKOFF_CONFIG,
  SECURE_DEFAULT_POLICY,
  SecurityEngine,
  TunnelState,
  cidrContainsCidr,
  cidrContainsIp,
  cidrsOverlap,
  computeBackoffDelayMs,
  parseCidr,
  parseIp,
} from '../../core';

function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (1664525 * state + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

test('Property: SecurityEngine NEVER allows ordinary traffic when tunnel != CONNECTED (all 9 states)', () => {
  const sec = new SecurityEngine(SECURE_DEFAULT_POLICY);
  for (const state of ALL_TUNNEL_STATES) {
    if (state === TunnelState.CONNECTED) continue;
    const d = sec.evaluatePacket(
      { destinationIp: '198.51.100.12', protocol: 'TCP' },
      {
        tunnelState: state,
        tunInterfaceUp: true,
        dnsHealthy: true,
        network: 'WIFI',
        networkLifecycle: 'ACTIVE',
        configTampered: false,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: true,
      }
    );
    assert.equal(d.verdict, 'DROP', `Non-connected state ${state} must DROP`);
    assert.equal(d.ruleId, 'SEC-010-KILL-SWITCH', `Kill Switch rule must fire for state ${state}`);
  }
});

test('Property: SecurityEngine NEVER allows traffic during UNAVAILABLE, TRANSITIONING, or REVALIDATING', () => {
  const sec = new SecurityEngine(SECURE_DEFAULT_POLICY);
  for (const lifecycle of ['UNAVAILABLE', 'TRANSITIONING', 'REVALIDATING'] as const) {
    const d = sec.evaluatePacket(
      { destinationIp: '203.0.113.9', protocol: 'UDP' },
      {
        tunnelState: TunnelState.CONNECTED,
        tunInterfaceUp: true,
        dnsHealthy: true,
        network: 'WIFI',
        networkLifecycle: lifecycle,
        configTampered: false,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: true,
      }
    );
    assert.equal(d.verdict, 'DROP');
  }
});

test('Property: CIDR overlap symmetry and containment invariants (200 seeded samples)', () => {
  const rng = createRng(0xc1f34c0);
  for (let i = 0; i < 200; i += 1) {
    const ipA = `${Math.floor(rng() * 223) + 1}.${Math.floor(rng() * 256)}.${Math.floor(rng() * 256)}.${Math.floor(rng() * 256)}`;
    const pA = Math.floor(rng() * 33);
    const ipB = `${Math.floor(rng() * 223) + 1}.${Math.floor(rng() * 256)}.${Math.floor(rng() * 256)}.${Math.floor(rng() * 256)}`;
    const pB = Math.floor(rng() * 33);

    const a = parseCidr(`${ipA}/${pA}`);
    const b = parseCidr(`${ipB}/${pB}`);
    const ip = parseIp(ipA);
    assert.equal(a.ok, true);
    assert.equal(b.ok, true);
    assert.equal(ip.ok, true);
    if (!a.ok || !b.ok || !ip.ok) continue;

    assert.equal(cidrsOverlap(a.value, b.value), cidrsOverlap(b.value, a.value));
    assert.equal(cidrContainsCidr(a.value, a.value), true);
    assert.equal(cidrContainsIp(a.value, ip.value), true);
  }
});

test('Property: computeBackoffDelayMs stays strictly within [0, maxDelayMs]', () => {
  const rng = createRng(42);
  for (let attempt = 1; attempt <= 25; attempt += 1) {
    for (let j = 0; j < 10; j += 1) {
      const delay = computeBackoffDelayMs(attempt, DEFAULT_BACKOFF_CONFIG, rng());
      assert.ok(delay >= 0 && delay <= DEFAULT_BACKOFF_CONFIG.maxDelayMs);
    }
  }
});
