import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CoreErrorCode,
  NetworkStateEngine,
  ResourceManager,
  SECURE_DEFAULT_POLICY,
  SecurityEngine,
  ServerConfigEngine,
  TrustRootStore,
  TunnelEngine,
  TunnelState,
  extractCanonicalServerPayload,
  generateEd25519TestKeyPair,
  signEd25519Payload,
  validatePublicKey,
} from '../../core';
import { createSimulatedOfflineBackend } from '../../platform';
import { WireGuardProtocolAdapter } from '../../protocol';

test('Adversarial: forged controlToken object cannot bypass Kill Switch', () => {
  const sec = new SecurityEngine(SECURE_DEFAULT_POLICY);
  const forged = {
    endpointIp: '198.51.100.77',
    port: 443,
    expiresAtMs: Date.now() + 60_000,
    __cipherControlTokenId: 'forged-deadbeef',
  };
  const d = sec.evaluatePacket(
    { destinationIp: '198.51.100.77', destinationPort: 443, protocol: 'TCP', controlToken: forged },
    {
      tunnelState: TunnelState.DISCONNECTED,
      tunInterfaceUp: false,
      dnsHealthy: false,
      network: 'WIFI',
      configTampered: false,
      ipv4RouteHealthy: false,
      ipv6RouteHealthy: false,
    }
  );
  assert.equal(d.verdict, 'DROP');
  assert.equal(d.ruleId, 'SEC-005-CONTROL-DENIED');
});

test('Adversarial: simulated backend lying with CRYPTOGRAPHIC_NOISE_IK evidence is rejected', async () => {
  const resources = new ResourceManager();
  const engine = new TunnelEngine({ resources, allowSimulatedBackend: true });
  const deceptive = createSimulatedOfflineBackend({
    onVerifyHandshake: async () => ({
      ok: true,
      value: {
        authenticated: true,
        backendKind: 'SIMULATED_OFFLINE',
        peerKeyFingerprint: 'SPOOFED-FINGERPRINT-1234',
        verifiedAtMs: Date.now(),
        evidenceType: 'CRYPTOGRAPHIC_NOISE_IK',
      },
    }),
  });

  const res = await engine.connect(deceptive);
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.error.code, CoreErrorCode.HANDSHAKE_UNVERIFIED);
  assert.equal(engine.isAuthenticatedRealTunnel(), false);
  resources.assertNoLeaks();
});

test('Adversarial: silent policy downgrade attempting to enable LAN bypass + disable IPv6 protection fails', () => {
  const sec = new SecurityEngine(SECURE_DEFAULT_POLICY);
  const res = sec.updatePolicy({
    ...SECURE_DEFAULT_POLICY,
    allowLanBypass: true,
    ipv6ProtectionEnabled: false,
  });
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.error.code, CoreErrorCode.POLICY_DOWNGRADE_DENIED);
  assert.equal(sec.getPolicy().allowLanBypass, false);
  assert.equal(sec.getPolicy().ipv6ProtectionEnabled, true);
});

test('Adversarial: stale network callbacks cannot restore ACTIVE or clear fail-closed state', () => {
  const net = new NetworkStateEngine();
  net.onNetworkAvailable({
    networkId: 'net-a',
    interfaceName: 'wlan0',
    transport: 'WIFI',
    osValidated: true,
    callbackSeq: 10,
  });
  assert.equal(net.getSnapshot().state, 'TRANSITIONING');
  assert.equal(net.isTrafficBlocked(), true);

  const staleLost = net.onNetworkLost('net-a', 5);
  assert.equal(staleLost.ok, false);
  assert.equal(net.getSnapshot().state, 'TRANSITIONING');
  assert.equal(net.isTrafficBlocked(), true);
  assert.equal('confirmBackendRevalidation' in net, false);
});

test('Adversarial: tampered signed server config fails Ed25519 verification', async () => {
  const kp = await generateEd25519TestKeyPair();
  if (!kp.ok && kp.error.code === CoreErrorCode.CRYPTO_UNAVAILABLE) return;
  assert.equal(kp.ok, true);
  if (!kp.ok) return;

  const store = new TrustRootStore();
  store.addTrustedKey({
    keyId: 'adv-root-1',
    algorithm: 'Ed25519',
    publicKeySpkiBase64: kp.value.publicKeySpkiBase64,
  });
  const engine = new ServerConfigEngine(store);

  const payload = {
    serverId: 'ch-zrh-adv',
    country: 'Switzerland',
    city: 'Zurich',
    endpoint: '203.0.113.10:51820',
    publicKey: 'c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE=',
    protocol: 'WIREGUARD' as const,
    supportedIpVersions: [4, 6] as const,
    mtu: 1420,
    configurationVersion: 1 as const,
  };
  const sig = await signEd25519Payload(extractCanonicalServerPayload(payload), kp.value.privateKey);
  assert.equal(sig.ok, true);
  if (!sig.ok) return;

  // Attacker modifies endpoint after signing
  const tampered = JSON.stringify({
    ...payload,
    endpoint: '198.51.100.250:51820',
    signature: { keyId: 'adv-root-1', algorithm: 'Ed25519', signatureBase64: sig.value },
  });
  const res = await engine.importJson(tampered);
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.error.code, CoreErrorCode.SIGNATURE_INVALID);
});

test('Adversarial: low-order Curve25519 keys and non-canonical base64 padding rejected', () => {
  assert.equal(validatePublicKey('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=').ok, false);
  assert.equal(validatePublicKey('AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=').ok, false);
  assert.equal(validatePublicKey('4Ot6fDtBuK4WVuP68Z/EatoJjeucMrH9hmIFFl9JuAA=').ok, false);
  assert.equal(validatePublicKey('//////////////////////////////////////////8=').ok, false);
  // Non-canonical trailing padding bit (last char 'B' sets unused bit)
  assert.equal(validatePublicKey('c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDF=').ok, false);
});

test('Adversarial: raw private key passed as WireGuard privateKeyHandleId is rejected', () => {
  const wg = new WireGuardProtocolAdapter();
  const res = wg.validateConfig({
    privateKeyHandleId: 'ZGVhZGJlZWZkZWFkYmVlZmRlYWRiZWVmZGVhZGJlZXY=',
    addresses: ['10.64.0.2/32'],
    dnsServers: ['10.64.0.1'],
    mtu: 1420,
    peer: {
      publicKey: 'c3Ryb25nLXRlc3Qta2V5LWZvci1vZmZsaW5lLTAwMDE=',
      endpoint: '203.0.113.10:51820',
      allowedIps: ['0.0.0.0/0'],
      persistentKeepaliveSeconds: 25,
    },
  });
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.error.code, CoreErrorCode.POLICY_VIOLATION);
});

test('Adversarial: 100 rapid concurrent connect/disconnect chaos cycles leave zero leaked resources', async () => {
  const resources = new ResourceManager();
  const engine = new TunnelEngine({ resources, allowSimulatedBackend: true });
  const backend = createSimulatedOfflineBackend({ prepareDelayMs: 1, connectDelayMs: 1 });

  for (let i = 0; i < 100; i += 1) {
    const ops = [engine.connect(backend), engine.connect(backend), engine.disconnect()];
    await Promise.allSettled(ops);
  }
  await engine.disconnect();
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
  resources.assertNoLeaks();
});
