import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_DNS_CONFIG,
  DnsEngine,
  RoutingEngine,
  SECURE_DEFAULT_POLICY,
  SecurityEngine,
  TunnelState,
  parseCidr,
  validatePolicy,
  validatePublicKey,
} from '../../core';

test('Regression: leading zeros in IPv4 octets must be rejected (avoid octal ambiguity)', () => {
  assert.equal(parseCidr('010.0.0.1/24').ok, false);
  assert.equal(parseCidr('192.168.01.1/24').ok, false);
});

test('Regression: trailing or leading whitespace in WireGuard public key must be rejected', () => {
  assert.equal(validatePublicKey(' c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE=').ok, false);
  assert.equal(validatePublicKey('c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE=\n').ok, false);
});

test('Regression: FULL_TUNNEL with excluded CIDRs must be rejected', () => {
  const routing = new RoutingEngine();
  const res = routing.buildPlan({
    mode: 'FULL_TUNNEL',
    ipStackMode: 'DUAL_STACK',
    allowedCidrs: ['0.0.0.0/0', '::/0'],
    excludedCidrs: ['192.168.1.0/24'],
    excludedApps: [],
    allowLanBypass: false,
  });
  assert.equal(res.ok, false);
});

test('Regression: empty allowedCidrs must be rejected fail-closed', () => {
  const routing = new RoutingEngine();
  const res = routing.buildPlan({
    mode: 'SPLIT_TUNNEL',
    ipStackMode: 'IPV4_ONLY',
    allowedCidrs: [],
    excludedCidrs: [],
    excludedApps: [],
    allowLanBypass: false,
  });
  assert.equal(res.ok, false);
});

test('Regression: IPV4_ONLY policy blackholes IPv6 egress packets in SecurityEngine', () => {
  const policyRes = validatePolicy({
    ...SECURE_DEFAULT_POLICY,
    ipStackMode: 'IPV4_ONLY',
  });
  assert.equal(policyRes.ok, true);
  const sec = new SecurityEngine(policyRes.value);
  const decision = sec.evaluatePacket(
    { destinationIp: '2001:db8::1', protocol: 'TCP' },
    {
      tunnelState: TunnelState.CONNECTED,
      tunInterfaceUp: true,
      dnsHealthy: true,
      network: 'WIFI',
      configTampered: false,
      ipv4RouteHealthy: true,
      ipv6RouteHealthy: true,
    }
  );
  assert.equal(decision.verdict, 'DROP');
  assert.equal(decision.ruleId, 'SEC-016-IPV6-BLACKHOLE');
});

test('Regression: duplicate DNS resolvers are rejected', () => {
  const dns = new DnsEngine();
  const res = dns.validateConfig({
    ...DEFAULT_DNS_CONFIG,
    resolvers: ['10.64.0.1', '10.64.0.1'],
  });
  assert.equal(res.ok, false);
});

test('Regression: disconnect() immediately following queued connect() cancels the queued connect', async () => {
  const { ResourceManager, TunnelEngine } = await import('../../core');
  const resources = new ResourceManager();
  const engine = new TunnelEngine({ resources });

  const c1 = engine.connect({ onConnect: async () => new Promise((r) => setTimeout(r, 10)) });
  const d1 = engine.disconnect();
  await Promise.allSettled([c1, d1]);

  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
  resources.assertNoLeaks();
});

test('Regression: redactString scrubs standalone WireGuard base64 keys at end of string without prefix', async () => {
  const { redactString } = await import('../../core');
  const key = 'ZGVhZGJlZWZkZWFkYmVlZmRlYWRiZWVmZGVhZGJlZXY=';
  assert.equal(redactString(key), '[REDACTED]');
  assert.equal(redactString(`leaked ${key} here`), 'leaked [REDACTED] here');
  assert.equal(redactString(`trailing ${key}`), 'trailing [REDACTED]');
});


