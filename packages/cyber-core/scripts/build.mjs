import { spawnSync } from 'node:child_process';
import { existsSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const distRoot = join(packageRoot, 'dist');\nrmSync(distRoot, { recursive: true, force: true });

const result = spawnSync('tsc', ['-p', 'tsconfig.json'], {
  cwd: packageRoot,
  stdio: 'inherit',
  shell: process.platform === 'win32',
});
if (result.error) throw result.error;
if (result.status !== 0) {
  throw new Error(`CYBER Core TypeScript build failed with status ${result.status ?? 'unknown'}.`);
}

if (!existsSync(join(distRoot, 'index.js')) || !existsSync(join(distRoot, 'index.d.ts'))) {
  throw new Error('CYBER Core build did not produce both ESM and declaration entry points.');
}

console.log('CYBER Core standalone ESM package build completed.');
