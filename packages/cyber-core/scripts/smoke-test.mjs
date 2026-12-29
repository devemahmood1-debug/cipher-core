import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const fixtureRoot = join(packageRoot, 'consumer-fixture');
const temporaryRoot = mkdtempSync(join(tmpdir(), 'cyber-core-consumer-'));
const consumerRoot = join(temporaryRoot, 'consumer');

function run(command, args, cwd, capture = false) {
  const result = spawnSync(command, args, {
    cwd,
    encoding: 'utf8',
    stdio: capture ? 'pipe' : 'inherit',
    shell: process.platform === 'win32',
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} failed in ${cwd}: ${result.stderr || result.stdout || result.status}`);
  }
  return result.stdout ?? '';
}

try {
  const packOutput = run('npm', ['pack', '--pack-destination', temporaryRoot, '--json'], packageRoot, true);
  const [pack] = JSON.parse(packOutput);
  if (!pack?.filename || !Array.isArray(pack.files)) {
    throw new Error('npm pack did not return a valid package manifest.');
  }

  assert.equal(pack.name, 'cyber-core');
  assert.equal(pack.version, '0.1.0');
  const packedFiles = new Set(pack.files.map((file) => file.path));
  for (const required of ['package.json', 'dist/index.js', 'dist/index.d.ts', 'README.md', 'LICENSE']) {
    assert.equal(packedFiles.has(required), true, `Package is missing required file: ${required}`);
  }
  for (const forbidden of ['src/', 'scripts/', 'consumer-fixture/', 'android/', 'platform/', 'protocol/']) {
    assert.equal([...packedFiles].some((file) => file.startsWith(forbidden)), false,
      `Development-only content leaked into package: ${forbidden}`);
  }

  mkdirSync(consumerRoot, { recursive: true });
  writeFileSync(join(consumerRoot, 'package.json'), JSON.stringify({
    name: 'cyber-core-clean-consumer',
    private: true,
    type: 'module',
  }, null, 2));

  const tarballPath = join(temporaryRoot, pack.filename);
  run('npm', ['install', '--offline', '--no-audit', '--no-fund', '--ignore-scripts', '--prefix', consumerRoot, tarballPath], packageRoot);

  writeFileSync(join(consumerRoot, 'consumer.mjs'), `import assert from 'node:assert/strict';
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
registry.registerTransport({
  id: 'consumer-udp',
  version: '0.1.0',
  kind: 'TRANSPORT',
  transport: 'UDP',
  mode: 'DATAGRAM',
  status: 'IMPLEMENTED_AND_TESTED',
  compatibleProtocols: ['WIREGUARD'],
});
assert.deepEqual(registry.resolveAdapter('WIREGUARD', 'UDP'), {
  compatible: true,
  executable: false,
  reason: 'COMPATIBLE_BUT_NOT_ATTESTED',
});
assert.equal(parseIp('1.1.1.1').ok, true);
await registry.dispose();
`);

  copyFileSync(join(fixtureRoot, 'consumer.ts'), join(consumerRoot, 'consumer.ts'));
  copyFileSync(join(fixtureRoot, 'tsconfig.json'), join(consumerRoot, 'tsconfig.json'));

  run('node', ['consumer.mjs'], consumerRoot);
  run('tsc', ['-p', 'tsconfig.json'], consumerRoot);

  console.log('CYBER Core tarball, clean npm install, ESM runtime, package exports, and NodeNext declarations passed.');
} finally {
  rmSync(temporaryRoot, { recursive: true, force: true });
}
