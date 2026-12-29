import { AdapterRegistry, parseIp } from '../dist/index.js';

const registry = new AdapterRegistry();
registry.registerProtocol({
  id: 'consumer-wireguard',
  version: '0.1.0',
  kind: 'PROTOCOL',
  protocol: 'WIREGUARD',
  status: 'IMPLEMENTED_AND_TESTED',
  supportedTransports: ['UDP'],
});

const parsed = parseIp('1.1.1.1');
if (parsed.ok) {
  const family: 4 | 6 = parsed.value.family;
  void family;
}

const resolution = registry.resolve('WIREGUARD', 'UDP');
const executable: false = resolution.executable;
void executable;
