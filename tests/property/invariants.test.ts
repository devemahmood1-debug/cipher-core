import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ALL_TUNNEL_STATES,
  DEFAULT_BACKOFF_CONFIG,
  LEGAL_TRANSITIONS,
  SecurityEngine,
  TunnelEngine,
  TunnelState,
  cidrContainsCidr,
  cidrsOverlap,
  computeBackoffDelayMs,
  parseCidr,
} from '../../core';

// Deterministic PRNG (Mulberry32) strictly for repeatable property-based tests (never crypto!)
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('Property: 500 random IPv4 CIDR pairs obey symmetry and containment invariants', () => {
  const rand = mulberry32(42198);
  for (let i = 0; i < 500; i += 1) {
    const ipA = `${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}/${Math.floor(rand() * 33)}`;
    const ipB = `${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}.${Math.floor(rand() * 256)}/${Math.floor(rand() * 33)}`;

    const a = parseCidr(ipA);
    const b = parseCidr(ipB);
    assert.equal(a.ok, true);
    assert.equal(b.ok, true);
    assert.equal(cidrsOverlap(a.value, b.value), cidrsOverlap(b.value, a.value));
    assert.ok(a.value.network <= a.value.broadcast);
    if (cidrContainsCidr(a.value, b.value)) {
      assert.equal(cidrsOverlap(a.value, b.value), true);
    }
  }
});

test('Property: 1000 random FSM transition attempts never violate LEGAL_TRANSITIONS', () => {
  const rand = mulberry32(9901);
  const engine = new TunnelEngine();

  for (let i = 0; i < 1000; i += 1) {
    const prev = engine.getState();
    const target = ALL_TUNNEL_STATES[Math.floor(rand() * ALL_TUNNEL_STATES.length)];
    const expectedLegal = LEGAL_TRANSITIONS[prev].includes(target);
    const res = engine.transition(target, `prop-${i}`);
    assert.equal(res.ok, expectedLegal);
    assert.equal(engine.getState(), expectedLegal ? target : prev);
  }
});

test('Property: Fail-closed holds across 200 random unhealthy environment states', () => {
  const rand = mulberry32(7731);
  const sec = new SecurityEngine();
  const networks = ['NONE', 'WIFI', 'CELLULAR', 'ETHERNET', 'TRANSITIONING'] as const;

  for (let i = 0; i < 200; i += 1) {
    const tunnelState = ALL_TUNNEL_STATES[Math.floor(rand() * ALL_TUNNEL_STATES.length)];
    const tunInterfaceUp = rand() > 0.3;
    const dnsHealthy = rand() > 0.3;
    const network = networks[Math.floor(rand() * networks.length)];
    const configTampered = rand() > 0.7;
    const ipv4RouteHealthy = rand() > 0.3;
    const ipv6RouteHealthy = rand() > 0.3;

    const isUnhealthy =
      tunnelState !== TunnelState.CONNECTED ||
      !tunInterfaceUp ||
      network === 'NONE' ||
      network === 'TRANSITIONING' ||
      configTampered ||
      !ipv4RouteHealthy;

    if (!isUnhealthy) continue;

    const d = sec.evaluatePacket(
      { destinationIp: '203.0.113.10', protocol: 'TCP' },
      {
        tunnelState,
        tunInterfaceUp,
        dnsHealthy,
        network,
        configTampered,
        ipv4RouteHealthy,
        ipv6RouteHealthy,
      }
    );
    assert.equal(d.verdict, 'DROP', `Expected DROP for unhealthy state ${JSON.stringify({ tunnelState, tunInterfaceUp, network, configTampered, ipv4RouteHealthy })}`);
  }
});

test('Property: Backoff delay never exceeds maxDelayMs or turns negative/NaN', () => {
  const rand = mulberry32(1337);
  for (let i = 0; i < 300; i += 1) {
    const attempt = Math.floor(rand() * 30);
    const unit = rand();
    const d = computeBackoffDelayMs(attempt, DEFAULT_BACKOFF_CONFIG, unit);
    assert.ok(Number.isFinite(d));
    assert.ok(d >= 0 && d <= DEFAULT_BACKOFF_CONFIG.maxDelayMs);
  }
});
