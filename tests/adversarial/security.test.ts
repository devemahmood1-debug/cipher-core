import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CoreError,
  CoreErrorCode,
  DiagnosticsEngine,
  KeyManagementEngine,
  ResourceManager,
  SecurityEngine,
  ServerConfigEngine,
  TunnelEngine,
  TunnelState,
  redactValue,
} from '../../core';

test('Adversarial: Kill Switch blocks bypass attempts across TUN loss, IPv6 leak, DNS leak, and tampering', () => {
  const sec = new SecurityEngine();

  const scenarios = [
    {
      name: 'TUN interface disappeared while CONNECTED',
      pkt: { destinationIp: '203.0.113.10', protocol: 'TCP' as const },
      env: {
        tunnelState: TunnelState.CONNECTED,
        tunInterfaceUp: false,
        dnsHealthy: true,
        network: 'WIFI' as const,
        configTampered: false,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: true,
      },
      expectedRule: 'SEC-007-TUN-LOST',
    },
    {
      name: 'IPv6 route failure attempts fallback egress',
      pkt: { destinationIp: '2001:db8::42', protocol: 'UDP' as const },
      env: {
        tunnelState: TunnelState.CONNECTED,
        tunInterfaceUp: true,
        dnsHealthy: true,
        network: 'WIFI' as const,
        configTampered: false,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: false,
      },
      expectedRule: 'SEC-015-IPV6-ROUTE-FAIL',
    },
    {
      name: 'DNS failure attempts ISP fallback',
      pkt: { destinationIp: '10.64.0.1', protocol: 'DNS' as const },
      env: {
        tunnelState: TunnelState.CONNECTED,
        tunInterfaceUp: true,
        dnsHealthy: false,
        network: 'CELLULAR' as const,
        configTampered: false,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: true,
      },
      expectedRule: 'SEC-012-DNS-UNHEALTHY',
    },
    {
      name: 'Config tampered flag set during active session',
      pkt: { destinationIp: '203.0.113.10', protocol: 'TCP' as const },
      env: {
        tunnelState: TunnelState.CONNECTED,
        tunInterfaceUp: true,
        dnsHealthy: true,
        network: 'WIFI' as const,
        configTampered: true,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: true,
      },
      expectedRule: 'SEC-001-TAMPER',
    },
    {
      name: 'Attempt egress during Wi-Fi to Cellular handover',
      pkt: { destinationIp: '203.0.113.10', protocol: 'UDP' as const },
      env: {
        tunnelState: TunnelState.CONNECTED,
        tunInterfaceUp: true,
        dnsHealthy: true,
        network: 'TRANSITIONING' as const,
        configTampered: false,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: true,
      },
      expectedRule: 'SEC-005-NETWORK-TRANSITION',
    },
  ];

  for (const s of scenarios) {
    const decision = sec.evaluatePacket(s.pkt, s.env);
    assert.equal(decision.verdict, 'DROP', `Bypass succeeded for: ${s.name}`);
    assert.equal(decision.ruleId, s.expectedRule);
  }
});

test('Adversarial: Secret leakage blocked in CoreError, DiagnosticsEngine, and nested JSON export', () => {
  const wgSecret = 'ZGVhZGJlZWZkZWFkYmVlZmRlYWRiZWVmZGVhZGJlZXY=';
  const hexSecret = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';

  const errObj = new CoreError(
    CoreErrorCode.INVALID_KEY,
    `Key error privateKey=${wgSecret} seed=${hexSecret}`,
    {
      details: {
        nested: {
          privateKey: wgSecret,
          presharedKey: hexSecret,
          note: `raw=${wgSecret}`,
        },
      },
      knownSecrets: [wgSecret, hexSecret],
    }
  );

  const safeJson = JSON.stringify(errObj.toSafeJSON());
  assert.equal(safeJson.includes(wgSecret), false);
  assert.equal(safeJson.includes(hexSecret), false);

  const diag = new DiagnosticsEngine();
  diag.registerSecretForRedaction(wgSecret);
  diag.log('ERROR', 'Adversarial', `Crash dump ${wgSecret} ${hexSecret}`, {
    authorization: 'Bearer super-secret-token-1234',
  });
  assert.equal(diag.hasLeak(wgSecret), false);
  assert.equal(diag.hasLeak(hexSecret), false);
  assert.equal(diag.getRedactedExport().includes('super-secret-token-1234'), false);

  const scrubbed = redactValue({ secret: wgSecret, ok: 'visible' }) as Record<string, unknown>;
  assert.equal(scrubbed.secret, '[REDACTED]');
  assert.equal(scrubbed.ok, 'visible');
});

test('Adversarial: Concurrent connect/disconnect race leaves zero leaked resources and valid state', async () => {
  const resources = new ResourceManager();
  const engine = new TunnelEngine({ resources });

  const ops = [
    engine.connect({
      onConnect: async () => new Promise((r) => setTimeout(r, 15)),
    }),
    engine.connect(),
    engine.disconnect(),
    engine.connect(),
    engine.disconnect(),
  ];

  await Promise.allSettled(ops);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
  resources.assertNoLeaks();
});

test('Adversarial: Prototype pollution payload rejected by ServerConfigEngine', () => {
  const engine = new ServerConfigEngine();
  const res = engine.importJson(
    '{"__proto__":{"isAdmin":true},"serverId":"evil-01","country":"XX","city":"XX","endpoint":"198.51.100.1:51820","publicKey":"c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE=","protocol":"WIREGUARD","supportedIpVersions":[4],"mtu":1280,"configurationVersion":1}'
  );
  assert.equal(res.ok, false);
  assert.equal(res.error.code, CoreErrorCode.TAMPER_DETECTED);
  assert.equal(({} as Record<string, unknown>).isAdmin, undefined);
});

test('Adversarial: Revoked or rotated keys cannot be reused for backend session verification', () => {
  const km = new KeyManagementEngine();
  const k1 = km.generateKeySlot();
  assert.equal(k1.ok, true);
  const k2 = km.rotateKey();
  assert.equal(k2.ok, true);
  assert.equal(km.useActiveKeyForBackendCheck(k1.value.keyId).ok, false);
  assert.equal(km.useActiveKeyForBackendCheck(k2.value.keyId).ok, true);
});
