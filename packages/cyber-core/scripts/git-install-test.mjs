import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const fixtureRoot = join(packageRoot, 'consumer-fixture');
const temporaryRoot = mkdtempSync(join(tmpdir(), 'cyber-core-git-consumer-'));
const consumerRoot = join(temporaryRoot, 'consumer');
const commit = process.env.GITHUB_SHA ?? process.env.CYBER_GIT_REF;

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
  if (typeof commit !== 'string' || !/^[0-9a-f]{40}$/i.test(commit)) {
    throw new Error('A full immutable Git commit SHA is required in GITHUB_SHA or CYBER_GIT_REF.');
  }

  mkdirSync(consumerRoot, { recursive: true });
  writeFileSync(join(consumerRoot, 'package.json'), JSON.stringify({
    name: 'cyber-core-git-consumer',
    version: '1.0.0',
    private: true,
    type: 'module',
  }, null, 2));

  const gitSpecifier = `github:devemahmood1-debug/cipher-core#${commit}&path:/packages/cyber-core`;
  const exactBuildKey = `cyber-core@https://codeload.github.com/devemahmood1-debug/cipher-core/tar.gz/${commit}#path:/packages/cyber-core`;
  writeFileSync(join(consumerRoot, 'pnpm-workspace.yaml'),
    `allowBuilds:\n  "${exactBuildKey}": true\n`);
  run('pnpm', ['add', gitSpecifier], consumerRoot);

  writeFileSync(join(consumerRoot, 'consumer.mjs'), `import assert from 'node:assert/strict';
import { AdapterRegistry, parseIp } from 'cyber-core';

const registry = new AdapterRegistry();
registry.registerProtocol({
  id: 'git-consumer-wireguard',
  version: '0.1.0',
  kind: 'PROTOCOL',
  protocol: 'WIREGUARD',
  status: 'IMPLEMENTED_AND_TESTED',
  supportedTransports: ['UDP'],
});
registry.registerTransport({
  id: 'git-consumer-udp',
  version: '0.1.0',
  kind: 'TRANSPORT',
  transport: 'UDP',
  mode: 'DATAGRAM',
  status: 'IMPLEMENTED_AND_TESTED',
  compatibleProtocols: ['WIREGUARD'],
});
assert.equal(registry.resolve('WIREGUARD', 'UDP').executable, false);
assert.equal(parseIp('1.1.1.1').ok, true);
`);

  copyFileSync(join(fixtureRoot, 'consumer.ts'), join(consumerRoot, 'consumer.ts'));
  copyFileSync(join(fixtureRoot, 'tsconfig.json'), join(consumerRoot, 'tsconfig.json'));
  run('node', ['consumer.mjs'], consumerRoot);
  run('tsc', ['-p', 'tsconfig.json'], consumerRoot);

  console.log(`CYBER Core Git subdirectory installation and consumer tests passed for ${commit}.`);
} finally {
  rmSync(temporaryRoot, { recursive: true, force: true });
}
