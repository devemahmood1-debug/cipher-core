import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ConnectionManager,
  CoreError,
  CoreErrorCode,
  DEFAULT_BACKOFF_CONFIG,
  DiagnosticsEngine,
  NetworkStateEngine,
  ResourceManager,
  SecurityEngine,
  TunnelEngine,
  TunnelState,
  err,
} from '../../core';
import { OfflinePlatformAdapter, createSimulatedOfflineBackend } from '../../platform';

test('Integration: full simulated lifecycle with explicit opt-in and clean resource teardown', async () => {
  const diagnostics = new DiagnosticsEngine();
  const resources = new ResourceManager();
  const pal = new OfflinePlatformAdapter();
  const engine = new TunnelEngine({ diagnostics, resources, allowSimulatedBackend: true });

  const backend = createSimulatedOfflineBackend({
    backendId: 'sim-integration-1',
    onPrepare: async () => {
      const svc = await pal.service.start('CIPHER-CORE Offline');
      return svc;
    },
    onTeardown: async () => {
      await pal.service.stop();
    },
  });

  const conn = await engine.connect(backend);
  assert.equal(conn.ok, true);
  assert.equal(engine.getState(), TunnelState.CONNECTED);
  assert.equal(pal.service.isRunning(), true);
  assert.equal(engine.isAuthenticatedRealTunnel(), false);

  const disc = await engine.disconnect();
  assert.equal(disc.ok, true);
  assert.equal(engine.getState(), TunnelState.DISCONNECTED);
  assert.equal(pal.service.isRunning(), false);
  resources.assertNoLeaks();
});

test('Integration: timeout propagates AbortSignal into hung backend stage and cleans up', async () => {
  let abortObserved = false;
  const resources = new ResourceManager();
  const engine = new TunnelEngine({
    resources,
    allowSimulatedBackend: true,
    connectTimeoutMs: 40,
  });

  const backend = createSimulatedOfflineBackend({
    onPrepare: (signal) =>
      new Promise((resolve) => {
        signal.addEventListener(
          'abort',
          () => {
            abortObserved = true;
            resolve(err(new CoreError(CoreErrorCode.OPERATION_CANCELLED, 'aborted')));
          },
          { once: true }
        );
      }),
  });

  const res = await engine.connect(backend);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.ok(
      res.error.code === CoreErrorCode.OPERATION_TIMEOUT ||
        res.error.code === CoreErrorCode.OPERATION_CANCELLED
    );
  }
  assert.equal(abortObserved, true);
  resources.assertNoLeaks();
});

test('Integration: network changes remain fail-closed without native handshake attestation', async () => {
  const network = new NetworkStateEngine();
  const resources = new ResourceManager();
  const tunnel = new TunnelEngine({ resources, allowSimulatedBackend: true });
  const sec = new SecurityEngine();

  const backend = createSimulatedOfflineBackend();
  const connected = await tunnel.connect(backend);
  assert.equal(connected.ok, true);

  const wifi = network.onNetworkAvailable({
    networkId: 'wifi-1',
    interfaceName: 'wlan0',
    transport: 'WIFI',
    osValidated: true,
    callbackSeq: 1,
  });
  assert.equal(wifi.ok, true);
  assert.equal(network.getSnapshot().state, 'TRANSITIONING');
  assert.equal(network.isTrafficBlocked(), true);

  const cell = network.onNetworkAvailable({
    networkId: 'cell-2',
    interfaceName: 'rmnet0',
    transport: 'CELLULAR',
    osValidated: true,
    callbackSeq: 2,
  });
  assert.equal(cell.ok, true);
  assert.equal(network.getSnapshot().state, 'TRANSITIONING');
  assert.equal(network.isTrafficBlocked(), true);

  assert.equal(network.beginRevalidation('cell-2').ok, true);
  await tunnel.disconnect();
  const reconnected = await tunnel.connect(backend);
  assert.equal(reconnected.ok, true);

  // The simulated backend cannot attest to a real native handshake. Reconnect
  // therefore does not promote the underlying network to ACTIVE.
  assert.equal(network.getSnapshot().state, 'REVALIDATING');
  assert.equal(network.isTrafficBlocked(), true);

  const afterReconnect = sec.evaluatePacket(
    { destinationIp: '203.0.113.50', protocol: 'TCP' },
    {
      tunnelState: tunnel.getState(),
      tunInterfaceUp: true,
      dnsHealthy: true,
      network: 'CELLULAR',
      networkLifecycle: network.getSnapshot().state,
      configTampered: false,
      ipv4RouteHealthy: true,
      ipv6RouteHealthy: true,
    }
  );
  assert.equal(afterReconnect.verdict, 'DROP');

  await tunnel.disconnect();
  resources.assertNoLeaks();
});
test('Integration: bounded backoff exhausts cleanly and leaves tunnel FAILED / fail-closed', async () => {
  const resources = new ResourceManager();
  const tunnel = new TunnelEngine({ resources, allowSimulatedBackend: true });
  const mgr = new ConnectionManager(tunnel, {
    baseDelayMs: 5,
    maxDelayMs: 20,
    maxAttempts: 3,
    jitterRatio: 0,
  });
  const failing = createSimulatedOfflineBackend({ failStage: 'connect' });

  const res = await mgr.reconnectWithBackoff({
    attemptConnect: () => tunnel.connect(failing),
    sleep: async () => {},
  });
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.error.code, CoreErrorCode.RETRY_EXHAUSTED);
  assert.equal(mgr.getAttemptCount(), 3);
  assert.equal(tunnel.getState(), TunnelState.FAILED);
  resources.assertNoLeaks();
});
