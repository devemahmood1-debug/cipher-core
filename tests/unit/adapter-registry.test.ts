import test from 'node:test';
import assert from 'node:assert/strict';
import { AdapterRegistry } from '../../core/adapters';

test('AdapterRegistry: separates protocol, transport, and encapsulation axes', () => {
  const registry = new AdapterRegistry();
  registry.registerProtocol({
    id: 'wireguard-native',
    version: '1.0.0',
    kind: 'PROTOCOL',
    protocol: 'WIREGUARD',
    status: 'CONFIG_VALIDATION_ONLY',
    supportedTransports: ['UDP'],
  });
  registry.registerTransport({
    id: 'udp-socket',
    version: '1.0.0',
    kind: 'TRANSPORT',
    transport: 'UDP',
    mode: 'DATAGRAM',
    status: 'ARCHITECTURE_ONLY',
    compatibleProtocols: ['WIREGUARD'],
  });
  registry.registerEncapsulation({
    id: 'wstunnel',
    version: '1.0.0',
    kind: 'ENCAPSULATION',
    encapsulation: 'WSTUNNEL',
    status: 'ARCHITECTURE_ONLY',
    compatibleProtocols: ['WIREGUARD'],
    underlyingTransports: ['TCP'],
  });

  assert.deepEqual(registry.resolve('WIREGUARD', 'UDP'), {
    compatible: true,
    executable: false,
    reason: 'COMPATIBLE_BUT_NOT_ATTESTED',
  });
  registry.registerTransport({
    id: 'tcp-stream',
    version: '1.0.0',
    kind: 'TRANSPORT',
    transport: 'TCP',
    mode: 'STREAM',
    status: 'ARCHITECTURE_ONLY',
    compatibleProtocols: ['OPENVPN', 'WIREGUARD'],
  });
  assert.deepEqual(registry.resolve('WIREGUARD', 'TCP'), {
    compatible: false,
    executable: false,
    reason: 'PROTOCOL_TRANSPORT_MISMATCH',
  });
  assert.deepEqual(registry.resolve('WIREGUARD', 'UDP', 'WSTUNNEL', 'TCP'), {
    compatible: true,
    executable: false,
    reason: 'COMPATIBLE_BUT_NOT_ATTESTED',
  });
  assert.deepEqual(registry.resolve('WIREGUARD', 'UDP', 'WSTUNNEL'), {
    compatible: false,
    executable: false,
    reason: 'ENCAPSULATION_MISMATCH',
  });
  assert.deepEqual(registry.resolve('WIREGUARD', 'UDP', 'WSTUNNEL', 'HTTP2'), {
    compatible: false,
    executable: false,
    reason: 'UNKNOWN_TRANSPORT',
  });
});

test('AdapterRegistry: rejects duplicate protocol registrations', () => {
  const registry = new AdapterRegistry();
  const adapter = {
    id: 'wireguard-native',
    version: '1.0.0',
    kind: 'PROTOCOL' as const,
    protocol: 'WIREGUARD' as const,
    status: 'CONFIG_VALIDATION_ONLY' as const,
    supportedTransports: ['UDP' as const],
  };
  registry.registerProtocol(adapter);
  assert.throws(() => registry.registerProtocol(adapter), /already registered/);
});

test('AdapterRegistry: never marks declared-only adapters executable', () => {
  const registry = new AdapterRegistry();
  registry.registerProtocol({
    id: 'openvpn-engine',
    version: '0.1.0',
    kind: 'PROTOCOL',
    protocol: 'OPENVPN',
    status: 'ARCHITECTURE_ONLY',
    supportedTransports: ['UDP', 'TCP'],
  });
  registry.registerTransport({
    id: 'udp-transport',
    version: '0.1.0',
    kind: 'TRANSPORT',
    transport: 'UDP',
    mode: 'DATAGRAM',
    status: 'IMPLEMENTED_AND_TESTED',
    compatibleProtocols: ['OPENVPN'],
  });
  const result = registry.resolve('OPENVPN', 'UDP');
  assert.equal(result.compatible, true);
  assert.equal(result.executable, false);
});
