import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ConnectionManager,
  CoreError,
  CoreErrorCode,
  DEFAULT_DNS_CONFIG,
  DiagnosticsEngine,
  DnsEngine,
  KeyManagementEngine,
  ResourceManager,
  RoutingEngine,
  SECURE_DEFAULT_POLICY,
  SecurityEngine,
  TunnelEngine,
  TunnelState,
  err,
  ok,
  signDnsConfig,
} from '../../core';
import { OfflinePlatformAdapter } from '../../platform';
import { WireGuardProtocolAdapter } from '../../protocol';

test('Integration: full offline connect -> network switch -> degrade -> bounded reconnect -> clean stop', async () => {
  const diag = new DiagnosticsEngine();
  const resources = new ResourceManager();
  const tunnel = new TunnelEngine({ diagnostics: diag, resources });
  const security = new SecurityEngine(SECURE_DEFAULT_POLICY);
  const routing = new RoutingEngine();
  const dns = new DnsEngine();
  const keys = new KeyManagementEngine({ diagnostics: diag });
  const platform = new OfflinePlatformAdapter();
  const wg = new WireGuardProtocolAdapter();

  const keyRes = keys.generateKeySlot();
  assert.equal(keyRes.ok, true);

  const planRes = routing.buildPlan({
    mode: 'FULL_TUNNEL',
    ipStackMode: 'DUAL_STACK',
    allowedCidrs: ['0.0.0.0/0', '::/0'],
    excludedCidrs: [],
    excludedApps: [],
    allowLanBypass: false,
  });
  assert.equal(planRes.ok, true);

  const dnsCfg = signDnsConfig(DEFAULT_DNS_CONFIG);
  assert.equal(dns.validateConfig(dnsCfg).ok, true);

  const wgRes = await wg.prepareSession({
    privateKeyHandleId: keyRes.value.keyId,
    addresses: ['10.8.0.2/32', 'fd00::2/128'],
    dnsServers: dnsCfg.resolvers,
    mtu: SECURE_DEFAULT_POLICY.mtu,
    peer: {
      publicKey: keyRes.value.publicKeyBase64,
      endpoint: '198.51.100.10:51820',
      allowedIps: ['0.0.0.0/0', '::/0'],
      persistentKeepaliveSeconds: 25,
    },
  });
  assert.equal(wgRes.ok, true);

  let tunDescriptor = '';
  const connRes = await tunnel.connect({
    onInitialize: async () => {
      const open = await platform.tun.open({
        mtu: SECURE_DEFAULT_POLICY.mtu,
        addresses: ['10.8.0.2/32'],
        dnsResolvers: dnsCfg.resolvers,
        routingPlan: planRes.value,
        blockingMode: true,
      });
      if (!open.ok) throw open.error;
      tunDescriptor = open.value.descriptorId;
    },
  });
  assert.equal(connRes.ok, true);
  assert.equal(tunnel.getState(), TunnelState.CONNECTED);

  // Healthy packet passes strictly via tunnel
  const healthyPacket = security.evaluatePacket(
    { destinationIp: '203.0.113.5', protocol: 'TCP' },
    {
      tunnelState: tunnel.getState(),
      tunInterfaceUp: platform.tun.isOpen(),
      dnsHealthy: true,
      network: 'WIFI',
      configTampered: false,
      ipv4RouteHealthy: true,
      ipv6RouteHealthy: true,
    }
  );
  assert.equal(healthyPacket.verdict, 'ALLOW_TUNNEL');

  // Switch Wi-Fi -> Cellular: fail-closed during transition
  const switchPacket = security.evaluatePacket(
    { destinationIp: '203.0.113.5', protocol: 'TCP' },
    {
      tunnelState: tunnel.getState(),
      tunInterfaceUp: platform.tun.isOpen(),
      dnsHealthy: true,
      network: 'TRANSITIONING',
      configTampered: false,
      ipv4RouteHealthy: true,
      ipv6RouteHealthy: true,
    }
  );
  assert.equal(switchPacket.verdict, 'DROP');
  assert.equal(switchPacket.ruleId, 'SEC-005-NETWORK-TRANSITION');

  // Network loss triggers DEGRADED via ConnectionManager
  const cm = new ConnectionManager(tunnel, {
    baseDelayMs: 1,
    maxDelayMs: 4,
    maxAttempts: 3,
    jitterRatio: 0.1,
  });
  cm.onNetworkChanged(false);
  assert.equal(tunnel.getState(), TunnelState.DEGRADED);

  // Bounded reconnect succeeds on attempt 2
  const retryRes = await cm.reconnectWithBackoff({
    sleep: async () => undefined,
    attemptConnect: async (attempt) => {
      if (attempt < 2) {
        return err(new CoreError(CoreErrorCode.OPERATION_TIMEOUT, 'handshake timeout'));
      }
      const next = tunnel.transition(TunnelState.CONNECTED, 'handshake restored');
      return next.ok ? ok(next.value) : next;
    },
  });
  assert.equal(retryRes.ok, true);
  assert.equal(retryRes.value.length, 2);
  assert.equal(tunnel.getState(), TunnelState.CONNECTED);

  // Clean teardown releases TUN, WG session, and core resources
  await tunnel.disconnect({
    onStop: async () => {
      await platform.tun.close(tunDescriptor);
      await wg.destroySession(wgRes.value.sessionId);
    },
  });
  assert.equal(tunnel.getState(), TunnelState.DISCONNECTED);
  assert.equal(platform.tun.isOpen(), false);
  assert.equal(wg.activeSessionCount(), 0);
  resources.assertNoLeaks();
});

test('Integration: bounded retry exhaustion leaves tunnel in FAILED fail-closed (no infinite loop)', async () => {
  const tunnel = new TunnelEngine();
  tunnel.transition(TunnelState.INITIALIZING, 'init');
  tunnel.transition(TunnelState.FAILED, 'initial outage');

  const cm = new ConnectionManager(tunnel, {
    baseDelayMs: 1,
    maxDelayMs: 8,
    maxAttempts: 4,
    jitterRatio: 0.2,
  });

  let calls = 0;
  const res = await cm.reconnectWithBackoff({
    sleep: async () => undefined,
    attemptConnect: async () => {
      calls += 1;
      return err(new CoreError(CoreErrorCode.OPERATION_TIMEOUT, 'server unreachable'));
    },
  });

  assert.equal(res.ok, false);
  assert.equal(res.error.code, CoreErrorCode.RETRY_EXHAUSTED);
  assert.equal(calls, 4);
  assert.equal(tunnel.getState(), TunnelState.FAILED);
});
