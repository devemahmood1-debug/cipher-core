import assert from 'node:assert/strict';
import { AdapterRegistry, parseIp } from '../dist/index.js';

assert.equal(typeof AdapterRegistry, 'function');
assert.equal(typeof parseIp, 'function');

const registry = new AdapterRegistry();
registry.registerProtocol({
  id: 'wireguard-reference',
  version: '0.1.0',
  kind: 'PROTOCOL',
  protocol: 'WIREGUARD',
  status: 'IMPLEMENTED_AND_TESTED',
  supportedTransports: ['UDP'],
});
registry.registerTransport({
  id: 'udp-reference',
  version: '0.1.0',
  kind: 'TRANSPORT',
  transport: 'UDP',
  mode: 'DATAGRAM',
  status: 'IMPLEMENTED_AND_TESTED',
  compatibleProtocols: ['WIREGUARD'],
});

const resolution = registry.resolve('WIREGUARD', 'UDP');
assert.deepEqual(resolution, {
  compatible: true,
  executable: false,
  reason: 'COMPATIBLE_BUT_NOT_ATTESTED',
});

const parsed = parseIp('1.1.1.1');
assert.equal(parsed.ok, true);

console.log('CYBER Core package consumer smoke test passed.');
