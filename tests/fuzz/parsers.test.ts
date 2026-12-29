import test from 'node:test';
import assert from 'node:assert/strict';
import { ServerConfigEngine, parseCidr, parseEndpoint, redactString, validatePublicKey } from '../../core';

const FUZZ_INPUTS: readonly unknown[] = [
  '',
  ' ',
  '\0\0\0',
  'a'.repeat(20_000),
  '{"__proto__":{"polluted":true}}',
  '{"serverId":"abc","endpoint":"127.0.0.1:1"}',
  '[]',
  'null',
  '{{{broken json',
  '10.0.0.0/-1',
  '10.0.0.0/32/24',
  '010.000.000.001/24',
  '2001:::db8::1/64',
  '198.51.100.1:65536',
  '198.51.100.1:-5',
  '[2001:db8::1]:abc',
  'example.com:51820\n',
  'javascript:alert(1)',
  '../../../../etc/passwd',
  '🔥'.repeat(50),
  null,
  undefined,
  12345,
  {},
];

test('Fuzz: parsers and importers never throw uncaught exceptions or crash on malformed inputs', () => {
  const serverEngine = new ServerConfigEngine();

  for (const input of FUZZ_INPUTS) {
    if (typeof input === 'string') {
      const c = parseCidr(input);
      assert.equal(typeof c.ok, 'boolean');

      const e = parseEndpoint(input);
      assert.equal(typeof e.ok, 'boolean');

      const k = validatePublicKey(input);
      assert.equal(typeof k.ok, 'boolean');

      const s = serverEngine.importJson(input);
      assert.equal(typeof s.ok, 'boolean');

      const r = redactString(input);
      assert.equal(typeof r, 'string');
    } else {
      assert.equal(parseCidr(input as string).ok, false);
      assert.equal(parseEndpoint(input as string).ok, false);
      assert.equal(validatePublicKey(input as string).ok, false);
      assert.equal(serverEngine.importJson(input as string).ok, false);
    }
  }

  // Verify zero prototype pollution occurred
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});
