import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CyberCore,
  CoreError,
  CoreErrorCode,
  err,
  ok,
  type ProtocolAdapterPlugin,
  type TunnelBackendDriver,
  TunnelState,
} from '../../core';

const udp = {
  id: 'plugin-udp',
  version: '1.0.0',
  kind: 'TRANSPORT' as const,
  transport: 'UDP' as const,
  mode: 'DATAGRAM' as const,
  status: 'IMPLEMENTED_AND_TESTED' as const,
  compatibleProtocols: ['WIREGUARD'] as const,
};

function realDriver(backendId: string, counters: { prepared: number; connected: number }): TunnelBackendDriver {
  return {
    backendId,
    kind: 'REAL',
    async prepare() {
      counters.prepared += 1;
      return ok(undefined);
    },
    async connect() {
      counters.connected += 1;
      return ok(undefined);
    },
    async verifyHandshake() {
      return err(new CoreError(CoreErrorCode.HANDSHAKE_UNVERIFIED, 'Test driver has no trusted native attestation.'));
    },
    async teardown() {},
  };
}

test('Protocol plugin: registered descriptor is snapshotted against later mutation', () => {
  const core = new CyberCore();
  const descriptor = {
    id: 'stable-plugin-id',
    version: '1.0.0',
    kind: 'PROTOCOL' as const,
    protocol: 'WIREGUARD' as const,
    status: 'CONFIG_VALIDATION_ONLY' as const,
    supportedTransports: ['UDP' as const],
  };
  const plugin: ProtocolAdapterPlugin<{ endpoint: string }> = {
    descriptor,
    validateConfig(input) {
      return ok(input as { endpoint: string });
    },
    createBackendDriver() {
      return err(new CoreError(CoreErrorCode.BACKEND_NOT_IMPLEMENTED, 'No driver.'));
    },
  };

  core.registerProtocolAdapter(plugin);
  (descriptor as unknown as { id: string }).id = 'mutated-plugin-id';
  (descriptor.supportedTransports as unknown as string[]).push('TCP');

  const registered = core.listAdapters().find((item) => item.kind === 'PROTOCOL');
  assert.equal(registered?.id, 'stable-plugin-id');
  if (registered?.kind === 'PROTOCOL') {
    assert.deepEqual(registered.supportedTransports, ['UDP']);
  }
});

test('Protocol plugin: configuration validation is available without claiming live support', async () => {
  const core = new CyberCore();
  let driverFactoryCalls = 0;
  const plugin: ProtocolAdapterPlugin<{ endpoint: string }> = {
    descriptor: {
      id: 'wireguard-config-only',
      version: '0.1.0',
      kind: 'PROTOCOL',
      protocol: 'WIREGUARD',
      status: 'CONFIG_VALIDATION_ONLY',
      supportedTransports: ['UDP'],
    },
    validateConfig(input) {
      if (!input || typeof input !== 'object' || !('endpoint' in input) ||
          typeof input.endpoint !== 'string' || input.endpoint.length === 0) {
        return err(new CoreError(CoreErrorCode.INVALID_CONFIG, 'WireGuard endpoint is invalid.'));
      }
      return ok({ endpoint: input.endpoint });
    },
    createBackendDriver() {
      driverFactoryCalls += 1;
      return err(new CoreError(CoreErrorCode.BACKEND_NOT_IMPLEMENTED, 'No native backend.'));
    },
  };

  core.registerProtocolAdapter(plugin);
  assert.deepEqual(core.validateProtocolConfig('WIREGUARD', { endpoint: 'vpn.example:51820' }), {
    ok: true,
    value: { endpoint: 'vpn.example:51820' },
  });

  core.registerTransport(udp);
  const connectResult = await core.connectWithProtocol('WIREGUARD', 'UDP', {
    endpoint: 'vpn.example:51820',
  });
  assert.equal(connectResult.ok, false);
  if (!connectResult.ok) assert.equal(connectResult.error.code, CoreErrorCode.BACKEND_NOT_IMPLEMENTED);
  assert.equal(driverFactoryCalls, 0);
  await core.dispose();
});

test('Protocol plugin: caller-supplied REAL driver cannot bypass native attestation gate', async () => {
  const core = new CyberCore();
  const counters = { prepared: 0, connected: 0 };
  const plugin: ProtocolAdapterPlugin<{ endpoint: string }> = {
    descriptor: {
      id: 'wireguard-plugin',
      version: '1.0.0',
      kind: 'PROTOCOL',
      protocol: 'WIREGUARD',
      status: 'IMPLEMENTED_AND_TESTED',
      supportedTransports: ['UDP'],
    },
    validateConfig(input) {
      return input && typeof input === 'object' && 'endpoint' in input &&
        typeof input.endpoint === 'string'
        ? ok({ endpoint: input.endpoint })
        : err(new CoreError(CoreErrorCode.INVALID_CONFIG, 'Invalid endpoint.'));
    },
    createBackendDriver() {
      return ok(realDriver('wireguard-plugin', counters));
    },
  };

  core.registerProtocolAdapter(plugin);
  core.registerTransport(udp);
  const result = await core.connectWithProtocol('WIREGUARD', 'UDP', {
    endpoint: 'vpn.example:51820',
  });

  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.error.code, CoreErrorCode.BACKEND_NOT_IMPLEMENTED);
  assert.deepEqual(counters, { prepared: 0, connected: 0 });
  assert.notEqual(core.getState(), TunnelState.CONNECTED);
  await core.dispose();
});

test('Protocol plugin: malformed validation and backend results fail closed', async () => {
  const validationCore = new CyberCore();
  const invalidValidation: ProtocolAdapterPlugin<unknown> = {
    descriptor: {
      id: 'invalid-validation-plugin',
      version: '1.0.0',
      kind: 'PROTOCOL',
      protocol: 'WIREGUARD',
      status: 'CONFIG_VALIDATION_ONLY',
      supportedTransports: ['UDP'],
    },
    validateConfig() {
      return null as never;
    },
    createBackendDriver() {
      return null as never;
    },
  };
  validationCore.registerProtocolAdapter(invalidValidation);
  const validation = validationCore.validateProtocolConfig('WIREGUARD', {});
  assert.equal(validation.ok, false);
  if (!validation.ok) assert.equal(validation.error.code, CoreErrorCode.COMPONENT_CRASH);
  await validationCore.dispose();

  const backendCore = new CyberCore();
  const invalidBackend: ProtocolAdapterPlugin<unknown> = {
    descriptor: {
      id: 'invalid-backend-plugin',
      version: '1.0.0',
      kind: 'PROTOCOL',
      protocol: 'WIREGUARD',
      status: 'IMPLEMENTED_AND_TESTED',
      supportedTransports: ['UDP'],
    },
    validateConfig() {
      return ok({});
    },
    createBackendDriver() {
      return null as never;
    },
  };
  backendCore.registerProtocolAdapter(invalidBackend);
  backendCore.registerTransport(udp);
  const backend = await backendCore.connectWithProtocol('WIREGUARD', 'UDP', {});
  assert.equal(backend.ok, false);
  if (!backend.ok) assert.equal(backend.error.code, CoreErrorCode.COMPONENT_CRASH);
  await backendCore.dispose();
});

test('Protocol plugin: backend ID must match its registered adapter identity', async () => {
  const core = new CyberCore();
  const plugin: ProtocolAdapterPlugin<{ endpoint: string }> = {
    descriptor: {
      id: 'expected-adapter-id',
      version: '1.0.0',
      kind: 'PROTOCOL',
      protocol: 'WIREGUARD',
      status: 'IMPLEMENTED_AND_TESTED',
      supportedTransports: ['UDP'],
    },
    validateConfig(input) {
      return ok(input as { endpoint: string });
    },
    createBackendDriver() {
      return ok(realDriver('different-backend-id', { prepared: 0, connected: 0 }));
    },
  };

  core.registerProtocolAdapter(plugin);
  core.registerTransport(udp);
  const result = await core.connectWithProtocol('WIREGUARD', 'UDP', {
    endpoint: 'vpn.example:51820',
  });
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.error.code, CoreErrorCode.INVALID_CONFIG);
  await core.dispose();
});
