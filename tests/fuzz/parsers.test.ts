import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ServerConfigEngine,
  TrustRootStore,
  parseCidr,
  parseEndpoint,
  parseIp,
  redactString,
  validatePublicKey,
} from '../../core';

function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (1664525 * state + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789.:/[]-_=+\n\t\r%{}(),"\\\' ';

function randomString(rng: () => number, maxLen: number): string {
  const len = Math.floor(rng() * maxLen);
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += ALPHABET[Math.floor(rng() * ALPHABET.length)];
  }
  return out;
}

test('Fuzz: parsers and redactor handle 1,000 reproducible malformed inputs without throwing', async () => {
  const rng = createRng(0x5eed2026);
  const store = new TrustRootStore();
  const servers = new ServerConfigEngine(store);

  for (let i = 0; i < 1_000; i += 1) {
    const s = randomString(rng, 96);
    assert.doesNotThrow(() => parseIp(s));
    assert.doesNotThrow(() => parseCidr(s));
    assert.doesNotThrow(() => parseEndpoint(s));
    assert.doesNotThrow(() => validatePublicKey(s));
    assert.doesNotThrow(() => redactString(s));
  }

  // Fuzz JSON server importer including nested prototype pollution & oversized input
  const hostileInputs = [
    '',
    'null',
    '[]',
    '{"__proto__":{"polluted":true}}',
    '{"serverId":"ch-zrh-01","nested":{"constructor":{"prototype":{"admin":true}}}}',
    'A'.repeat(20_000),
    '{"serverId":"bad id","endpoint":"127.0.0.1:0"}',
  ];
  for (const input of hostileInputs) {
    const res = await servers.importJson(input);
    assert.equal(res.ok, false);
  }
});
