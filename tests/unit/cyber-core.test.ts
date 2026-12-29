import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CyberCore,
  CoreError,
  CoreErrorCode,
  SECURE_DEFAULT_POLICY,
  TunnelState,
} from '../../core';

const protocol = {
  id: 'wireguard-test',
  version: '1.0.0',
  kind: 'PROTOCOL' as const,
  protocol: 'WIREGUARD' as const,
  status: 'IMPLEMENTED_AND_TESTED' as const,
  supportedTransports: ['UDP'] as const,
};

const udpTransport = {
  id: 'udp-test',
  version: '1.0.0',
  kind: 'TRANSPORT' as const,
  transport: 'UDP' as const,
  mode: 'DATAGRAM' as const,
  status: 'IMPLEMENTED_AND_TESTED' as const,
  compatibleProtocols: ['WIREGUARD'] as const,
};

test('CyberCore: composes the platform-neutral engines with secure defaults', () => {
  const core = new CyberCore();

  assert.equal(core.getState(), TunnelState.DISCONNECTED);
  assert.deepEqual(core.getPolicy(), SECURE_DEFAULT_POLICY);
  assert.equal(core.getNetworkSnapshot().state, 'UNAVAILABLE');
  assert.equal(core.isDisposed(), false);
});

test('CyberCore: adapter compatibility never becomes executable from metadata', () => {
  const core = new CyberCore();
  core.registerProtocol(protocol);
  core.registerTransport(udpTransport);

  assert.deepEqual(core.resolveAdapter('WIREGUARD', 'UDP'), {
    compatible: true,
    executable: false,
    reason: 'COMPATIBLE_BUT_NOT_ATTESTED',
  });
});

test('CyberCore: models WireGuard UDP inside a separate WSTunnel TCP underlay', () => {
  const core = new CyberCore();
  core.registerProtocol(protocol);
  core.registerTransport(udpTransport);
  core.registerTransport({
    id: 'tcp-underlay',
    version: '1.0.0',
    kind: 'TRANSPORT',
    transport: 'TCP',
    mode: 'STREAM',
    status: 'ARCHITECTURE_ONLY',
    compatibleProtocols: ['WIREGUARD'],
  });
  core.registerEncapsulation({
    id: 'wstunnel',
    version: '1.0.0',
    kind: 'ENCAPSULATION',
    encapsulation: 'WSTUNNEL',
    status: 'ARCHITECTURE_ONLY',
    compatibleProtocols: ['WIREGUARD'],
    underlyingTransports: ['TCP'],
  });

  assert.deepEqual(core.resolveAdapter('WIREGUARD', 'UDP', 'WSTUNNEL', 'TCP'), {
    compatible: true,
    executable: false,
    reason: 'COMPATIBLE_BUT_NOT_ATTESTED',
  });
  assert.equal(core.listAdapters().length, 4);
});

test('CyberCore: missing backend fails closed and cannot mark CONNECTED', async () => {
  const core = new CyberCore();
  const result = await core.connect();

  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.error.code, CoreErrorCode.BACKEND_NOT_IMPLEMENTED);
  }
  assert.notEqual(core.getState(), TunnelState.CONNECTED);
  await core.dispose();
});

test('CyberCore: terminal disposal detaches registered state listeners', async () => {
  const core = new CyberCore();
  let notifications = 0;
  const unsubscribe = core.subscribe(() => {
    notifications += 1;
  });

  await core.dispose();
  assert.equal(notifications, 0);
  assert.doesNotThrow(unsubscribe);
  assert.doesNotThrow(unsubscribe);
});

test('CyberCore: disposal is idempotent, terminal, and releases owned resources', async () => {
  const core = new CyberCore();
  const [first, concurrent] = await Promise.all([core.dispose(), core.dispose()]);

  assert.deepEqual(first, concurrent);
  assert.equal(core.isDisposed(), true);
  assert.equal(core.getResourceSnapshot().disposed, true);
  assert.equal(core.getNetworkSnapshot().state, 'UNAVAILABLE');
  assert.equal(core.getState(), TunnelState.DISCONNECTED);
  assert.deepEqual(core.listAdapters(), []);
  assert.equal(core.resolveAdapter('WIREGUARD', 'UDP').reason, 'UNKNOWN_PROTOCOL');
  assert.deepEqual(await core.disconnect(), first.tunnel);
  assert.throws(() => core.registerProtocol(protocol), /disposed/);
  assert.throws(() => core.connect(), /disposed/);
});


test('CyberCore: protocol adapter context receives fresh session IDs and monotonic epochs', async () => {
  const core = new CyberCore();
  const contexts: Array<{ sessionId: string; sessionEpoch: number; networkGeneration: number }> = [];
  core.registerProtocolAdapter({
    descriptor: protocol,
    validateConfig: (input) => ({ ok: true as const, value: input }),
    createBackendDriver: (_config, context) => {
      contexts.push(context);
      return {
        ok: false as const,
        error: new CoreError(CoreErrorCode.BACKEND_NOT_IMPLEMENTED, 'Test intentionally stops before backend creation.'),
      };
    },
  });
  core.registerTransport(udpTransport);

  const first = await core.connectWithProtocol('WIREGUARD', 'UDP', {});
  const second = await core.connectWithProtocol('WIREGUARD', 'UDP', {});

  assert.equal(first.ok, false);
  assert.equal(second.ok, false);
  assert.equal(contexts.length, 2);
  assert.match(contexts[0].sessionId, /^[A-Za-z0-9_-]{43}$/);
  assert.match(contexts[1].sessionId, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(contexts[0].sessionId, contexts[1].sessionId);
  assert.equal(contexts[0].sessionEpoch, 1);
  assert.equal(contexts[1].sessionEpoch, 2);
  assert.equal(contexts[0].networkGeneration, 0);
  await core.dispose();
});
