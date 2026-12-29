import { CyberCore, parseIp } from 'cyber-core';

const registry = new CyberCore();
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

const resolution = registry.resolveAdapter('WIREGUARD', 'UDP');
const executable: false = resolution.executable;
void executable;
