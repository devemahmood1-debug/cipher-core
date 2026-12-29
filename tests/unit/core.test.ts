import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ALL_TUNNEL_STATES,
  CoreError,
  CoreErrorCode,
  DEFAULT_DNS_CONFIG,
  DiagnosticsEngine,
  DnsEngine,
  KeyManagementEngine,
  LEGAL_TRANSITIONS,
  NetworkStateEngine,
  ResourceManager,
  RoutingEngine,
  SECURE_DEFAULT_POLICY,
  SecurityEngine,
  ServerConfigEngine,
  TrustRootStore,
  TunnelEngine,
  TunnelState,
  attachDnsSha256Digest,
  generateEd25519TestKeyPair,
  parseCidr,
  redactString,
  signEd25519Payload,
  validatePolicy,
  validatePublicKey,
  extractCanonicalServerPayload,
} from '../../core';
import { OfflinePlatformAdapter, createSimulatedOfflineBackend } from '../../platform';
import { WireGuardProtocolAdapter, validatePacketMtu } from '../../protocol';

const VALID_WG_PUBKEY = 'c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE=';

const SAMPLE_SERVER_PAYLOAD = {
  serverId: 'ch-zrh-01',
  country: 'Switzerland',
  city: 'Zurich',
  endpoint: '203.0.113.10:51820',
  publicKey: VALID_WG_PUBKEY,
  protocol: 'WIREGUARD' as const,
  supportedIpVersions: [4, 6] as const,
  mtu: 1420,
  configurationVersion: 1 as const,
};

test('FSM: complete 9x9 transition matrix matches LEGAL_TRANSITIONS strictly', () => {
  for (const from of ALL_TUNNEL_STATES) {
    for (const to of ALL_TUNNEL_STATES) {
      const engine = new TunnelEngine({ allowSimulatedBackend: true });
      const expected = LEGAL_TRANSITIONS[from].includes(to);
      assert.equal(
        engine.canTransition(from, to),
        expected,
        `Mismatch for ${from} -> ${to}`
      );
    }
  }
});

test('FSM: rejects connect() with no backend driver (BACKEND_NOT_IMPLEMENTED)', async () => {
  const engine = new TunnelEngine();
  const res = await engine.connect();
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.error.code, CoreErrorCode.BACKEND_NOT_IMPLEMENTED);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
});

test('FSM: rejects SIMULATED_OFFLINE backend by default (SIMULATION_REJECTED)', async () => {
  const engine = new TunnelEngine();
  const backend = createSimulatedOfflineBackend();
  const res = await engine.connect(backend);
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.error.code, CoreErrorCode.SIMULATION_REJECTED);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
});

test('FSM: direct transition(CONNECTED) is rejected without internal auth gate', () => {
  const engine = new TunnelEngine({ allowSimulatedBackend: true });
  assert.equal(engine.transition(TunnelState.PREPARING, 'p').ok, true);
  assert.equal(engine.transition(TunnelState.CONNECTING, 'c').ok, true);
  assert.equal(engine.transition(TunnelState.HANDSHAKING, 'h').ok, true);
  const unsafeTransition = engine.transition as unknown as (
    to: TunnelState,
    reason: string,
    forgedOptions: unknown
  ) => ReturnType<TunnelEngine['transition']>;
  const res = unsafeTransition.call(engine, TunnelState.CONNECTED, 'bypass attempt', {
    internalAuthGate: true,
    evidence: {
      authenticated: true,
      backendKind: 'REAL',
      peerKeyFingerprint: 'FAKE-FINGERPRINT',
      verifiedAtMs: Date.now(),
      evidenceType: 'CRYPTOGRAPHIC_NOISE_IK',
    },
  });
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.error.code, CoreErrorCode.HANDSHAKE_UNVERIFIED);
  assert.equal(engine.getState(), TunnelState.HANDSHAKING);
});

test('TunnelEngine: caller-supplied REAL backend is rejected until native attestation exists', async () => {
  const engine = new TunnelEngine();
  const fakeRealBackend = {
    backendId: 'caller-forged-real-driver',
    kind: 'REAL' as const,
    prepare: async () => ({ ok: true as const, value: undefined }),
    connect: async () => ({ ok: true as const, value: undefined }),
    verifyHandshake: async () => ({
      ok: true as const,
      value: {
        authenticated: true,
        backendKind: 'REAL' as const,
        peerKeyFingerprint: 'FORGED-FINGERPRINT-1234',
        verifiedAtMs: Date.now(),
        evidenceType: 'CRYPTOGRAPHIC_NOISE_IK' as const,
      },
    }),
    teardown: async () => {},
  };

  const result = await engine.connect(fakeRealBackend);
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.error.code, CoreErrorCode.BACKEND_NOT_IMPLEMENTED);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
  assert.equal(engine.isAuthenticatedRealTunnel(), false);
});

test('FSM: explicit SIMULATED_OFFLINE backend connects only with opt-in and never claims real tunnel', async () => {
  const resources = new ResourceManager();
  const engine = new TunnelEngine({ resources, allowSimulatedBackend: true });
  const backend = createSimulatedOfflineBackend({ backendId: 'sim-unit-1' });
  const res = await engine.connect(backend);
  assert.equal(res.ok, true);
  assert.equal(engine.getState(), TunnelState.CONNECTED);
  assert.equal(engine.getConnectionMode(), 'SIMULATED_OFFLINE');
  assert.equal(engine.isAuthenticatedRealTunnel(), false);

  const disc = await engine.disconnect();
  assert.equal(disc.ok, true);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
  resources.assertNoLeaks();
});

test('SecurityEngine: constructor throws on invalid policy', () => {
  assert.throws(
    () =>
      new SecurityEngine({
        ...SECURE_DEFAULT_POLICY,
        tunnelMode: 'FULL_TUNNEL',
        excludedApps: ['com.example.leak'],
      }),
    CoreError
  );
});

test('SecurityEngine: public API rejects downgrades even when caller supplies forged authorization', () => {
  const diagnostics = new DiagnosticsEngine();
  const sec = new SecurityEngine(SECURE_DEFAULT_POLICY, { diagnostics });

  const denied = sec.updatePolicy({ ...SECURE_DEFAULT_POLICY, killSwitchEnabled: false });
  assert.equal(denied.ok, false);
  if (!denied.ok) assert.equal(denied.error.code, CoreErrorCode.POLICY_DOWNGRADE_DENIED);
  assert.equal(sec.getPolicy().killSwitchEnabled, true);

  const unsafeUpdate = sec.updatePolicy as unknown as (
    next: unknown,
    forgedAuthorization: unknown
  ) => ReturnType<SecurityEngine['updatePolicy']>;
  const forged = unsafeUpdate.call(
    sec,
    { ...SECURE_DEFAULT_POLICY, killSwitchEnabled: false },
    { authorizedDowngrade: true, reason: 'forged by caller' }
  );
  assert.equal(forged.ok, false);
  assert.equal(sec.getPolicy().killSwitchEnabled, true);
  assert.ok(diagnostics.getEntries('SECURITY').length >= 2);
});

test('SecurityEngine: adding an excluded app to an existing SPLIT_TUNNEL policy is a downgrade', () => {
  const splitPolicy = {
    ...SECURE_DEFAULT_POLICY,
    tunnelMode: 'SPLIT_TUNNEL' as const,
    excludedApps: [] as readonly string[],
  };
  const sec = new SecurityEngine(splitPolicy);
  const added = sec.updatePolicy({ ...splitPolicy, excludedApps: ['com.example.bypass'] });
  assert.equal(added.ok, false);
  if (!added.ok) assert.equal(added.error.code, CoreErrorCode.POLICY_DOWNGRADE_DENIED);
  assert.deepEqual(sec.getPolicy().excludedApps, []);
});

test('SecurityEngine: weakening strict DNS failure mode is rejected', () => {
  const sec = new SecurityEngine(SECURE_DEFAULT_POLICY);
  const weakened = sec.updatePolicy({
    ...SECURE_DEFAULT_POLICY,
    dnsLeakMode: 'BLOCK_NON_TUNNEL',
  });
  assert.equal(weakened.ok, false);
  if (!weakened.ok) assert.equal(weakened.error.code, CoreErrorCode.POLICY_DOWNGRADE_DENIED);
});
 
test('SecurityEngine: enabling DUAL_STACK from a single-stack policy is rejected as a downgrade', () => {
  const sec = new SecurityEngine({
    ...SECURE_DEFAULT_POLICY,
    ipStackMode: 'IPV4_ONLY',
  });
  const widened = sec.updatePolicy({
    ...sec.getPolicy(),
    ipStackMode: 'DUAL_STACK',
  });
  assert.equal(widened.ok, false);
  if (!widened.ok) assert.equal(widened.error.code, CoreErrorCode.POLICY_DOWNGRADE_DENIED);
  assert.equal(sec.getPolicy().ipStackMode, 'IPV4_ONLY');
});

test('SecurityEngine: blocks packet flow while network is TRANSITIONING or REVALIDATING', () => {
  const sec = new SecurityEngine(SECURE_DEFAULT_POLICY);
  for (const networkLifecycle of ['TRANSITIONING', 'REVALIDATING'] as const) {
    const decision = sec.evaluatePacket(
      { destinationIp: '203.0.113.50', protocol: 'TCP' },
      {
        tunnelState: TunnelState.CONNECTED,
        tunInterfaceUp: true,
        dnsHealthy: true,
        network: 'WIFI',
        networkLifecycle,
        configTampered: false,
        ipv4RouteHealthy: true,
        ipv6RouteHealthy: true,
      }
    );
    assert.equal(decision.verdict, 'DROP');
    assert.equal(decision.ruleId, 'SEC-007-NETWORK-TRANSITION');
  }
});

test('SecurityEngine: no public API can mint a control-plane Kill Switch exemption', () => {
  const sec = new SecurityEngine(SECURE_DEFAULT_POLICY);
  assert.equal('issueControlEndpointToken' in sec, false);

  const injectedPacket = {
    destinationIp: '203.0.113.10',
    destinationPort: 51820,
    protocol: 'UDP',
    controlToken: {
      endpointIp: '203.0.113.10',
      port: 51820,
      expiresAtMs: Date.now() + 60_000,
      __cipherControlTokenId: 'caller-forged',
    },
  };
  const decision = sec.evaluatePacket(injectedPacket, {
    tunnelState: TunnelState.DISCONNECTED,
    tunInterfaceUp: true,
    dnsHealthy: true,
    network: 'WIFI',
    configTampered: false,
    ipv4RouteHealthy: true,
    ipv6RouteHealthy: true,
  });
  assert.equal(decision.verdict, 'DROP');
  assert.equal(decision.ruleId, 'SEC-010-KILL-SWITCH');
});

test('SecurityEngine: fails closed on missing context, unsupported protocol, and network lifecycle states', () => {
  const sec = new SecurityEngine();
  assert.equal(sec.evaluatePacket(null, null).ruleId, 'SEC-000-MISSING-CONTEXT');

  const env = {
    tunnelState: TunnelState.CONNECTED,
    tunInterfaceUp: true,
    dnsHealthy: true,
    network: 'WIFI' as const,
    networkLifecycle: 'ACTIVE' as const,
    configTampered: false,
    ipv4RouteHealthy: true,
    ipv6RouteHealthy: true,
  };

  assert.equal(
    sec.evaluatePacket({ destinationIp: '1.1.1.1', protocol: 'GRE' }, env).ruleId,
    'SEC-003-UNSUPPORTED-PROTO'
  );
  assert.equal(
    sec.evaluatePacket(
      { destinationIp: '1.1.1.1', protocol: 'TCP' },
      { ...env, networkLifecycle: 'REVALIDATING' }
    ).verdict,
    'DROP'
  );
});

test('NetworkStateEngine: never promotes a network to ACTIVE without native attestation API', () => {
  const net = new NetworkStateEngine();
  assert.equal(net.isTrafficBlocked(), true);
  assert.equal('confirmBackendRevalidation' in net, false);

  const wifi = net.onNetworkAvailable({
    networkId: 'net-wifi-1',
    interfaceName: 'wlan0',
    transport: 'WIFI',
    osValidated: true,
    callbackSeq: 1,
  });
  assert.equal(wifi.ok, true);
  assert.equal(net.getSnapshot().state, 'TRANSITIONING');
  assert.equal(net.isTrafficBlocked(), true);

  const stale = net.onNetworkAvailable({
    networkId: 'net-old',
    interfaceName: 'rmnet0',
    transport: 'CELLULAR',
    osValidated: true,
    callbackSeq: 1,
  });
  assert.equal(stale.ok, false);
  if (!stale.ok) assert.equal(stale.error.code, CoreErrorCode.STALE_CALLBACK);
  assert.equal(net.beginRevalidation('net-wifi-1').ok, true);
  assert.equal(net.getSnapshot().state, 'REVALIDATING');
  assert.equal(net.isTrafficBlocked(), true);

  const snapshot = net.onNetworkAvailable({
    networkId: 'net-wifi-1',
    interfaceName: 'wlan0',
    transport: 'WIFI',
    osValidated: true,
    callbackSeq: 2,
  });
  assert.equal(snapshot.ok, true);
  assert.notEqual(net.getSnapshot().state, 'ACTIVE');
  assert.equal(net.isTrafficBlocked(), true);
});

test('KeyManagementEngine: production key fails closed and dev slot never fakes a public key', () => {
  const keys = new KeyManagementEngine();
  const prod = keys.generateProductionKey();
  assert.equal(prod.ok, false);
  if (!prod.ok) assert.equal(prod.error.code, CoreErrorCode.CRYPTO_UNAVAILABLE);

  const dev = keys.generateDevKeySlot();
  assert.equal(dev.ok, true);
  if (!dev.ok) return;
  assert.equal(dev.value.environment, 'DEVELOPMENT_SIMULATED');
  assert.equal(dev.value.publicKeyBase64, null);
  assert.equal(dev.value.publicKeyDerivationStatus, 'NOT_IMPLEMENTED_REQUIRES_NATIVE_X25519');
  assert.equal(dev.value.zeroizationGuarantee, 'BEST_EFFORT_JS_MEMORY');

  const exportAttempt = keys.attemptExportPrivateKey('ui');
  assert.equal(exportAttempt.ok, false);
  if (!exportAttempt.ok) assert.equal(exportAttempt.error.code, CoreErrorCode.KEY_ACCESS_DENIED);

  const rotated = keys.rotateDevKey();
  assert.equal(rotated.ok, true);
  assert.equal(keys.verifyUsableHandle(dev.value.keyId).ok, false);
});

test('ServerConfigEngine: requires TrustRootStore + valid Ed25519 signature by default', async () => {
  const store = new TrustRootStore();
  const engine = new ServerConfigEngine(store);

  // 1. No trust root configured
  const noRoot = await engine.importJson(JSON.stringify(SAMPLE_SERVER_PAYLOAD));
  assert.equal(noRoot.ok, false);
  if (!noRoot.ok) assert.equal(noRoot.error.code, CoreErrorCode.TRUST_ROOT_MISSING);

  // 2. Generate real Ed25519 key pair via WebCrypto
  const kpRes = await generateEd25519TestKeyPair();
  if (!kpRes.ok && kpRes.error.code === CoreErrorCode.CRYPTO_UNAVAILABLE) {
    // Environment does not support WebCrypto Ed25519; fail-closed verified
    return;
  }
  assert.equal(kpRes.ok, true);
  if (!kpRes.ok) return;

  store.addTrustedKey({
    keyId: 'test-ed25519-k1',
    algorithm: 'Ed25519',
    publicKeySpkiBase64: kpRes.value.publicKeySpkiBase64,
  });

  // 3. Unsigned payload rejected
  const unsigned = await engine.importJson(JSON.stringify(SAMPLE_SERVER_PAYLOAD));
  assert.equal(unsigned.ok, false);
  if (!unsigned.ok) assert.equal(unsigned.error.code, CoreErrorCode.SIGNATURE_REQUIRED);

  // 4. Signed payload accepted, self-asserted healthState: 'VERIFIED' overridden to UNVERIFIED_OFFLINE
  const canonical = extractCanonicalServerPayload(SAMPLE_SERVER_PAYLOAD);
  const sigRes = await signEd25519Payload(canonical, kpRes.value.privateKey);
  assert.equal(sigRes.ok, true);
  if (!sigRes.ok) return;

  const signedJson = JSON.stringify({
    ...SAMPLE_SERVER_PAYLOAD,
    healthState: 'VERIFIED',
    signature: {
      keyId: 'test-ed25519-k1',
      algorithm: 'Ed25519',
      signatureBase64: sigRes.value,
    },
  });

  const imported = await engine.importJson(signedJson);
  assert.equal(imported.ok, true);
  if (!imported.ok) return;
  assert.equal(imported.value.healthState, 'UNVERIFIED_OFFLINE');
  assert.equal(imported.value.authenticityStatus, 'AUTHENTICATED_ED25519');
  assert.equal(imported.value.signedByKeyId, 'test-ed25519-k1');
  assert.ok(imported.value.sha256Digest && imported.value.sha256Digest.length === 64);

  // 5. Revoked key rejected on a new server payload
  store.revokeKey('test-ed25519-k1');
  const secondPayload = {
    ...SAMPLE_SERVER_PAYLOAD,
    serverId: 'de-fra-02',
    endpoint: '203.0.113.20:51820',
    publicKey: 'YW5vdGhlci10ZXN0LXB1YmxpYy1rZXktZm9yLXRlc3Q=',
  };
  const sig2 = await signEd25519Payload(extractCanonicalServerPayload(secondPayload), kpRes.value.privateKey);
  assert.equal(sig2.ok, true);
  if (!sig2.ok) return;
  const revokedRes = await engine.importJson(
    JSON.stringify({
      ...secondPayload,
      signature: { keyId: 'test-ed25519-k1', algorithm: 'Ed25519', signatureBase64: sig2.value },
    })
  );
  assert.equal(revokedRes.ok, false);
  if (!revokedRes.ok) assert.equal(revokedRes.error.code, CoreErrorCode.KEY_REVOKED);
});

test('DnsEngine: SHA-256 digest detects tampering and rejects malformed resolvers', async () => {
  const dns = new DnsEngine();
  const withDigest = await attachDnsSha256Digest(DEFAULT_DNS_CONFIG);
  assert.equal(withDigest.ok, true);
  if (!withDigest.ok) return;

  assert.equal((await dns.verifyDigest(withDigest.value)).ok, true);
  const tampered = await dns.verifyDigest({ ...withDigest.value, resolvers: ['8.8.8.8'] });
  assert.equal(tampered.ok, false);
  if (!tampered.ok) assert.equal(tampered.error.code, CoreErrorCode.TAMPER_DETECTED);
});

test('RoutingEngine: rejects IPv6 leak in IPV4_ONLY by blackholing ::/0 and checks duplicates', () => {
  const routing = new RoutingEngine();
  const plan = routing.buildPlan({
    mode: 'FULL_TUNNEL',
    ipStackMode: 'IPV4_ONLY',
    allowedCidrs: ['0.0.0.0/0'],
    excludedCidrs: [],
    excludedApps: [],
    allowLanBypass: false,
  });
  assert.equal(plan.ok, true);
  if (!plan.ok) return;
  assert.ok(plan.value.routes.some((r) => r.target === 'BLACKHOLE' && r.cidr.normalized === '0:0:0:0:0:0:0:0/0'));
  assert.equal(validatePolicy(SECURE_DEFAULT_POLICY).ok, true);
  assert.equal(parseCidr('10.0.0.0/8').ok, true);
  assert.equal(validatePublicKey(VALID_WG_PUBKEY).ok, true);
});

test('ResourceManager: bounded released history, disposal guard, and captured cleanup errors', async () => {
  const mgr = new ResourceManager(10, 16);
  for (let i = 0; i < 6; i += 1) {
    const h = mgr.acquire('TIMER', `t-${i}`, () => {});
    await mgr.release(h.id);
  }
  assert.equal(mgr.snapshot().totalReleased, 6);
  assert.equal(mgr.snapshot().activeCount, 0);

  mgr.acquire('TUN_INTERFACE', 'broken-tun', () => {
    throw new Error('close failed with secret=ZGVhZGJlZWZkZWFkYmVlZmRlYWRiZWVmZGVhZGJlZXY=');
  });
  const summary = await mgr.releaseAll();
  assert.equal(summary.failures, 1);
  assert.equal(mgr.snapshot().recentFailures.length, 1);
  assert.equal(
    mgr.snapshot().recentFailures[0].message.includes('ZGVhZGJlZWZkZWFkYmVlZmRlYWRiZWVmZGVhZGJlZXY='),
    false
  );

  await mgr.dispose();
  assert.equal(mgr.isDisposed(), true);
  assert.throws(() => mgr.resetCounters(), CoreError);
  assert.throws(() => mgr.acquire('FOREGROUND_SERVICE', 'after-dispose', () => {}), CoreError);
});

test('DiagnosticsEngine: bounds knownSecrets and redacts PEM keys, Bearer tokens, and WG keys', () => {
  const diag = new DiagnosticsEngine({ maxKnownSecrets: 16 });
  for (let i = 0; i < 24; i += 1) {
    diag.registerSecretForRedaction(`secret-token-value-${i}`);
  }
  const latestSecret = 'secret-token-value-23';
  const entry = diag.log('INFO', 'Test', `leaked ${latestSecret}`);
  assert.equal(entry.message.includes(latestSecret), false);

  const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw\n-----END PRIVATE KEY-----';
  assert.equal(redactString(pem).includes('MIIEvgIBADAN'), false);
  assert.equal(redactString('Authorization: Bearer supersecrettoken123456').includes('supersecrettoken123456'), false);
  diag.clearRegisteredSecrets();
  const afterClear = diag.log('INFO', 'Test', `note ${latestSecret}`);
  assert.equal(afterClear.message.includes(latestSecret), true);
});

test('WireGuardProtocolAdapter: validates configs offline and returns BACKEND_NOT_IMPLEMENTED for execution', async () => {
  const adapter = new WireGuardProtocolAdapter();
  const validConfig = {
    privateKeyHandleId: 'dev-key-v1',
    addresses: ['10.64.0.2/32'],
    dnsServers: ['10.64.0.1'],
    mtu: 1420,
    peer: {
      publicKey: VALID_WG_PUBKEY,
      endpoint: '203.0.113.10:51820',
      allowedIps: ['0.0.0.0/0', '::/0'],
      persistentKeepaliveSeconds: 25,
    },
  };
  assert.equal(adapter.validateConfig(validConfig).ok, true);
  assert.equal(validatePacketMtu({ sizeBytes: 1200, mtu: 1420, ipFamily: 4 }).ok, true);

  const sess = await adapter.prepareSession(validConfig);
  assert.equal(sess.ok, false);
  if (!sess.ok) assert.equal(sess.error.code, CoreErrorCode.BACKEND_NOT_IMPLEMENTED);

  const controller = new AbortController();
  assert.equal((await adapter.prepare(controller.signal)).ok, false);
  assert.equal((await adapter.connect(controller.signal)).ok, false);
  assert.equal((await adapter.verifyHandshake(controller.signal)).ok, false);
  assert.equal(adapter.getHandshakeState('any').implementationStatus, 'NOT_IMPLEMENTED');

  const pal = new OfflinePlatformAdapter();
  assert.equal(await pal.hasVpnPermission(), true);
});
