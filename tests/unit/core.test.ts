import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ALL_TUNNEL_STATES,
  CoreError,
  CoreErrorCode,
  DEFAULT_BACKOFF_CONFIG,
  DEFAULT_DNS_CONFIG,
  DiagnosticsEngine,
  DnsEngine,
  KeyManagementEngine,
  LEGAL_TRANSITIONS,
  ResourceManager,
  RoutingEngine,
  SECURE_DEFAULT_POLICY,
  SecurityEngine,
  ServerConfigEngine,
  TunnelEngine,
  TunnelState,
  computeBackoffDelayMs,
  computeServerFingerprint,
  parseCidr,
  parseEndpoint,
  parseIp,
  redactString,
  signDnsConfig,
  validatePolicy,
  validatePublicKey,
} from '../../core';
import { WireGuardProtocolAdapter, validatePacketMtu } from '../../protocol';

const VALID_TEST_PUBKEY = 'c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE='; // 32 bytes base64, non-zero
const VALID_TEST_PUBKEY_2 = 'c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDI=';

// 1. Tunnel Engine FSM — exhaustively verify ALL 64 (from, to) state pairs!
test('TunnelEngine FSM allows all legal transitions and rejects every illegal transition', () => {
  for (const from of ALL_TUNNEL_STATES) {
    for (const to of ALL_TUNNEL_STATES) {
      const engine = new TunnelEngine();
      // Drive cleanly into `from` via internal test helper sequence
      const pathMap: Record<TunnelState, TunnelState[]> = {
        [TunnelState.DISCONNECTED]: [],
        [TunnelState.INITIALIZING]: [TunnelState.INITIALIZING],
        [TunnelState.CONNECTING]: [TunnelState.INITIALIZING, TunnelState.CONNECTING],
        [TunnelState.CONNECTED]: [
          TunnelState.INITIALIZING,
          TunnelState.CONNECTING,
          TunnelState.CONNECTED,
        ],
        [TunnelState.DEGRADED]: [
          TunnelState.INITIALIZING,
          TunnelState.CONNECTING,
          TunnelState.DEGRADED,
        ],
        [TunnelState.RECONNECTING]: [
          TunnelState.INITIALIZING,
          TunnelState.CONNECTING,
          TunnelState.RECONNECTING,
        ],
        [TunnelState.STOPPING]: [TunnelState.INITIALIZING, TunnelState.STOPPING],
        [TunnelState.FAILED]: [TunnelState.INITIALIZING, TunnelState.FAILED],
      };

      for (const step of pathMap[from]) {
        const res = engine.transition(step, 'setup');
        assert.equal(res.ok, true, `Setup path failed at ${step}`);
      }
      assert.equal(engine.getState(), from);

      const expectedLegal = LEGAL_TRANSITIONS[from].includes(to);
      const actual = engine.transition(to, 'matrix-check');
      assert.equal(
        actual.ok,
        expectedLegal,
        `Mismatch for ${from} -> ${to}: expected ${expectedLegal}`
      );
      if (!expectedLegal) {
        assert.equal(actual.ok, false);
        if (!actual.ok) {
          assert.equal(actual.error.code, CoreErrorCode.INVALID_STATE_TRANSITION);
        }
        assert.equal(engine.getState(), from);
      } else {
        assert.equal(actual.ok, true);
        assert.equal(engine.getState(), to);
      }
    }
  }
});

test('TunnelEngine connect/disconnect are idempotent and cancel-safe during CONNECTING', async () => {
  const resources = new ResourceManager();
  const engine = new TunnelEngine({ resources });

  const c1 = await engine.connect();
  assert.equal(c1.ok, true);
  assert.equal(engine.getState(), TunnelState.CONNECTED);

  const countBeforeDup = resources.snapshot().activeCount;
  const c2 = await engine.connect();
  assert.equal(c2.ok, true);
  assert.equal(resources.snapshot().activeCount, countBeforeDup);

  const d1 = await engine.disconnect();
  assert.equal(d1.ok, true);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
  resources.assertNoLeaks();

  const d2 = await engine.disconnect();
  assert.equal(d2.ok, true);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);

  // Cancel while CONNECTING
  let enteredConnect = false;
  const pendingConnect = engine.connect({
    onConnect: async (signal) => {
      enteredConnect = true;
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, 500);
        signal.addEventListener('abort', () => {
          clearTimeout(t);
          reject(new CoreError(CoreErrorCode.OPERATION_CANCELLED, 'aborted'));
        });
      });
    },
  });

  await new Promise((r) => setTimeout(r, 20));
  assert.equal(enteredConnect, true);
  const cancelRes = await engine.disconnect();
  assert.equal(cancelRes.ok, true);
  const connectOutcome = await pendingConnect;
  assert.equal(connectOutcome.ok, false);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
  resources.assertNoLeaks();
});

test('TunnelEngine cleans up resources when component crashes during connect', async () => {
  const resources = new ResourceManager();
  const engine = new TunnelEngine({ resources });

  const res = await engine.connect({
    onConnect: async () => {
      throw new Error('simulated native crash');
    },
  });
  assert.equal(res.ok, false);
  assert.equal(res.error.code, CoreErrorCode.COMPONENT_CRASH);
  assert.equal(engine.getState(), TunnelState.FAILED);
  resources.assertNoLeaks();
});

// 2. Policy Engine
test('PolicyEngine validates secure defaults and rejects unsafe configurations', () => {
  const def = validatePolicy(SECURE_DEFAULT_POLICY);
  assert.equal(def.ok, true);

  const noFailClosed = validatePolicy({ ...SECURE_DEFAULT_POLICY, failClosedOnError: false });
  assert.equal(noFailClosed.ok, false);
  assert.equal(noFailClosed.error.code, CoreErrorCode.POLICY_VIOLATION);

  const dnsBypass = validatePolicy({ ...SECURE_DEFAULT_POLICY, dnsThroughTunnel: false });
  assert.equal(dnsBypass.ok, false);

  const fullTunnelExcluded = validatePolicy({
    ...SECURE_DEFAULT_POLICY,
    tunnelMode: 'FULL_TUNNEL',
    excludedApps: ['com.example.app'],
  });
  assert.equal(fullTunnelExcluded.ok, false);

  const dupApps = validatePolicy({
    ...SECURE_DEFAULT_POLICY,
    tunnelMode: 'SPLIT_TUNNEL',
    excludedApps: ['com.example.app', 'com.example.app'],
  });
  assert.equal(dupApps.ok, false);

  const badMtu = validatePolicy({ ...SECURE_DEFAULT_POLICY, mtu: 1200 });
  assert.equal(badMtu.ok, false);
});

// 3. Routing Engine
test('RoutingEngine validates IPv4/IPv6 CIDR, detects overlaps, loops, and stack mismatches', () => {
  const routing = new RoutingEngine();

  // Valid Dual-Stack Full Tunnel
  const okPlan = routing.buildPlan({
    mode: 'FULL_TUNNEL',
    ipStackMode: 'DUAL_STACK',
    allowedCidrs: ['0.0.0.0/0', '::/0'],
    excludedCidrs: [],
    excludedApps: [],
    allowLanBypass: false,
  });
  assert.equal(okPlan.ok, true);
  assert.equal(okPlan.value.isFullTunnelEnforced, true);

  // Overlapping CIDRs rejected
  const overlap = routing.buildPlan({
    mode: 'SPLIT_TUNNEL',
    ipStackMode: 'IPV4_ONLY',
    allowedCidrs: ['10.0.0.0/8', '10.1.0.0/16'],
    excludedCidrs: [],
    excludedApps: [],
    allowLanBypass: false,
  });
  assert.equal(overlap.ok, false);
  assert.equal(overlap.error.code, CoreErrorCode.ROUTE_CONFLICT);

  // IPv4-only auto-blackholes IPv6 default route
  const v4Only = routing.buildPlan({
    mode: 'FULL_TUNNEL',
    ipStackMode: 'IPV4_ONLY',
    allowedCidrs: ['0.0.0.0/0'],
    excludedCidrs: [],
    excludedApps: [],
    allowLanBypass: false,
  });
  assert.equal(v4Only.ok, true);
  assert.equal(
    v4Only.value.routes.some((r) => r.target === 'BLACKHOLE' && r.cidr.normalized === '0:0:0:0:0:0:0:0/0'),
    true
  );

  // Excluding 0.0.0.0/0 rejected
  const bypassAttempt = routing.buildPlan({
    mode: 'SPLIT_TUNNEL',
    ipStackMode: 'DUAL_STACK',
    allowedCidrs: ['0.0.0.0/0', '::/0'],
    excludedCidrs: ['0.0.0.0/0'],
    excludedApps: [],
    allowLanBypass: false,
  });
  assert.equal(bypassAttempt.ok, false);

  // Loopback endpoint rejected as routing loop
  const loopAttempt = routing.buildPlan({
    mode: 'FULL_TUNNEL',
    ipStackMode: 'DUAL_STACK',
    allowedCidrs: ['0.0.0.0/0', '::/0'],
    excludedCidrs: [],
    excludedApps: [],
    allowLanBypass: false,
    serverEndpointIp: '127.0.0.1',
  });
  assert.equal(loopAttempt.ok, false);
  assert.equal(loopAttempt.error.code, CoreErrorCode.ROUTING_LOOP);

  // Malformed CIDRs rejected
  assert.equal(parseCidr('999.0.0.1/24').ok, false);
  assert.equal(parseCidr('10.0.0.0/33').ok, false);
  assert.equal(parseCidr('2001:db8::/129').ok, false);
  assert.equal(parseCidr('10.0.0.1').ok, false);
  assert.equal(parseIp('fe80::1%wlan0').ok, false);
});

// 4. DNS Engine
test('DnsEngine enforces fail-closed on timeout, corruption, tamper, and network transition', () => {
  const dns = new DnsEngine();
  const signed = signDnsConfig(DEFAULT_DNS_CONFIG);

  assert.equal(dns.evaluateQuery(signed, TunnelState.CONNECTED, 'NORMAL').allowed, true);
  assert.equal(dns.evaluateQuery(signed, TunnelState.CONNECTED, 'TIMEOUT').allowed, false);
  assert.equal(dns.evaluateQuery(signed, TunnelState.CONNECTED, 'CORRUPT_RESPONSE').cacheCleared, true);
  assert.equal(dns.evaluateQuery(signed, TunnelState.CONNECTED, 'UNREACHABLE').allowed, false);
  assert.equal(dns.evaluateQuery(signed, TunnelState.CONNECTED, 'NETWORK_SWITCH').allowed, false);
  assert.equal(dns.evaluateQuery(signed, TunnelState.RECONNECTING, 'NORMAL').allowed, false);
  assert.equal(dns.evaluateQuery(signed, TunnelState.STOPPING, 'NORMAL').allowed, false);

  // Tampered fingerprint
  const tampered = { ...signed, resolvers: ['8.8.8.8'] };
  const tamperRes = dns.validateConfig(tampered);
  assert.equal(tamperRes.ok, false);
  assert.equal(tamperRes.error.code, CoreErrorCode.TAMPER_DETECTED);

  // Invalid resolver
  assert.equal(dns.validateConfig({ ...DEFAULT_DNS_CONFIG, resolvers: ['not-an-ip'] }).ok, false);
  assert.equal(dns.validateConfig({ ...DEFAULT_DNS_CONFIG, resolvers: ['0.0.0.0'] }).ok, false);
});

// 5. Key Management & Redaction
test('KeyManagementEngine isolates private keys, rotates, revokes, and leaks zero secrets', () => {
  const diag = new DiagnosticsEngine();
  const keys = new KeyManagementEngine({ diagnostics: diag });

  const gen = keys.generateKeySlot();
  assert.equal(gen.ok, true);
  assert.equal(gen.value.version, 1);
  assert.equal('privateKey' in gen.value, false);

  const exportAttempt = keys.attemptExportPrivateKey('ui-layer');
  assert.equal(exportAttempt.ok, false);
  assert.equal(exportAttempt.error.code, CoreErrorCode.KEY_ACCESS_DENIED);

  const rot = keys.rotateKey();
  assert.equal(rot.ok, true);
  assert.equal(rot.value.version, 2);
  assert.equal(keys.useActiveKeyForBackendCheck(gen.value.keyId).ok, false);
  assert.equal(keys.useActiveKeyForBackendCheck(rot.value.keyId).ok, true);

  const rev = keys.revokeKey(rot.value.keyId);
  assert.equal(rev.ok, true);
  assert.equal(rev.value.status, 'REVOKED');
  assert.equal(keys.useActiveKeyForBackendCheck(rot.value.keyId).ok, false);

  // Simulated storage failure
  keys.setSimulateStorageFailure(true);
  assert.equal(keys.generateKeySlot().ok, false);
  keys.setSimulateStorageFailure(false);

  // Degenerate public keys rejected
  assert.equal(validatePublicKey('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=').ok, false);
  assert.equal(validatePublicKey('bad-key').ok, false);

  // Redaction scrubbing
  const sampleSecret = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ=';
  diag.registerSecretForRedaction(sampleSecret);
  diag.log('ERROR', 'Test', `Failed with privateKey=${sampleSecret}`, { privateKey: sampleSecret });
  assert.equal(diag.hasLeak(sampleSecret), false);
  assert.equal(redactString(`token=${sampleSecret}`).includes(sampleSecret), false);
});

// 6. Backoff & Protocol & Server Validation
test('ConnectionManager backoff stays strictly bounded within [0, maxDelayMs]', () => {
  for (let attempt = 1; attempt <= 20; attempt += 1) {
    const min = computeBackoffDelayMs(attempt, DEFAULT_BACKOFF_CONFIG, 0);
    const max = computeBackoffDelayMs(attempt, DEFAULT_BACKOFF_CONFIG, 1);
    assert.ok(min >= 0 && min <= DEFAULT_BACKOFF_CONFIG.maxDelayMs);
    assert.ok(max >= 0 && max <= DEFAULT_BACKOFF_CONFIG.maxDelayMs);
    assert.ok(min <= max);
  }
});

test('WireGuardProtocolAdapter validates endpoints, rejects raw private keys, and checks MTU overhead', () => {
  const wg = new WireGuardProtocolAdapter();

  const rawKeyMistake = wg.validateConfig({
    privateKeyHandleId: VALID_TEST_PUBKEY,
    addresses: ['10.8.0.2/32'],
    dnsServers: ['10.64.0.1'],
    mtu: 1280,
    peer: {
      publicKey: VALID_TEST_PUBKEY_2,
      endpoint: '198.51.100.10:51820',
      allowedIps: ['0.0.0.0/0', '::/0'],
      persistentKeepaliveSeconds: 25,
    },
  });
  assert.equal(rawKeyMistake.ok, false);
  assert.equal(rawKeyMistake.error.code, CoreErrorCode.POLICY_VIOLATION);

  const valid = wg.validateConfig({
    privateKeyHandleId: 'key-v1',
    addresses: ['10.8.0.2/32', 'fd00::2/128'],
    dnsServers: ['10.64.0.1'],
    mtu: 1420,
    peer: {
      publicKey: VALID_TEST_PUBKEY,
      endpoint: '[2001:db8::1]:51820',
      allowedIps: ['0.0.0.0/0', '::/0'],
      persistentKeepaliveSeconds: 25,
    },
  });
  assert.equal(valid.ok, true);

  assert.equal(parseEndpoint('198.51.100.10:0').ok, false);
  assert.equal(parseEndpoint('198.51.100.10:70000').ok, false);
  assert.equal(parseEndpoint('[2001:db8::1]:51820').ok, true);

  const mtu4 = validatePacketMtu({ sizeBytes: 1500, mtu: 1420, ipFamily: 4 });
  assert.equal(mtu4.ok, true);
  assert.equal(mtu4.value.requiresFragmentation, true);
  assert.equal(mtu4.value.effectivePayloadBytes, 1360);
});

test('ServerConfigEngine detects duplicates, tampered fingerprints, and invalid schemas', () => {
  const engine = new ServerConfigEngine();
  const base = {
    serverId: 'test-node-offline-01',
    country: 'Test',
    city: 'Sandbox',
    endpoint: '198.51.100.20:51820',
    publicKey: VALID_TEST_PUBKEY,
    protocol: 'WIREGUARD' as const,
    supportedIpVersions: [4, 6] as const,
    mtu: 1420,
    healthState: 'UNVERIFIED_OFFLINE' as const,
    lastVerifiedTimestamp: null,
    configurationVersion: 1,
  };
  const fp = computeServerFingerprint(base);
  const res1 = engine.importJson(JSON.stringify({ ...base, integrityFingerprint: fp }));
  assert.equal(res1.ok, true);

  // Duplicate
  const dup = engine.importJson(JSON.stringify({ ...base, integrityFingerprint: fp }));
  assert.equal(dup.ok, false);
  assert.equal(dup.error.code, CoreErrorCode.SERVER_DUPLICATE);

  // Tampered
  const tampered = engine.importJson(
    JSON.stringify({ ...base, serverId: 'test-node-offline-02', endpoint: '198.51.100.21:51820', publicKey: VALID_TEST_PUBKEY_2, integrityFingerprint: fp })
  );
  assert.equal(tampered.ok, false);
  assert.equal(tampered.error.code, CoreErrorCode.TAMPER_DETECTED);

  // Ensure SecurityEngine default blocks traffic when disconnected
  const sec = new SecurityEngine();
  const decision = sec.evaluatePacket(
    { destinationIp: '1.1.1.1', protocol: 'TCP' },
    {
      tunnelState: TunnelState.DISCONNECTED,
      tunInterfaceUp: false,
      dnsHealthy: true,
      network: 'WIFI',
      configTampered: false,
      ipv4RouteHealthy: true,
      ipv6RouteHealthy: true,
    }
  );
  assert.equal(decision.verdict, 'DROP');
});
