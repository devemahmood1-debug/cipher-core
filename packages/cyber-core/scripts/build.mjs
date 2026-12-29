import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const repoRoot = resolve(packageRoot, '../..');
const distRoot = join(packageRoot, 'dist');

function run(command, args) {
  const result = spawnSync(command, args, {
    cwd: repoRoot,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} exited with status ${result.status ?? 'unknown'}`);
  }
}

rmSync(distRoot, { recursive: true, force: true });
mkdirSync(distRoot, { recursive: true });

run('esbuild', [
  'core/index.ts',
  '--bundle',
  '--platform=neutral',
  '--format=esm',
  '--target=es2022',
  `--outfile=${join(distRoot, 'index.js')}`,
]);

run('tsc', [
  '--declaration',
  '--emitDeclarationOnly',
  '--strict',
  '--skipLibCheck',
  '--target', 'ES2022',
  '--module', 'ESNext',
  '--moduleResolution', 'Bundler',
  '--lib', 'ES2022,DOM',
  '--rootDir', 'core',
  '--outDir', join(distRoot, 'types'),
  'core/index.ts',
]);

function patchDeclarationTree(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const file = join(directory, entry.name);
    if (entry.isDirectory()) {
      patchDeclarationTree(file);
      continue;
    }
    if (!entry.isFile() || !entry.name.endsWith('.d.ts')) continue;

    let source = readFileSync(file, 'utf8');
    source = source.replace(/((?:from|import)\s*\(?\s*['"])(\.{1,2}\/[^'"]+)(['"]\s*\)?)/g,
      (match, prefix, specifier, suffix) => {
        if (/\.(?:js|mjs|cjs|json)$/.test(specifier)) return match;
        const base = resolve(dirname(file), specifier);
        if (existsSync(`${base}.d.ts`)) return `${prefix}${specifier}.js${suffix}`;
        if (existsSync(join(base, 'index.d.ts'))) return `${prefix}${specifier}/index.js${suffix}`;
        throw new Error(`Unresolvable declaration import in ${relative(distRoot, file)}: ${specifier}`);
      });
    writeFileSync(file, source);
  }
}

patchDeclarationTree(join(distRoot, 'types'));

if (!existsSync(join(distRoot, 'index.js')) || !existsSync(join(distRoot, 'types', 'index.d.ts'))) {
  throw new Error('CYBER Core build did not produce the required runtime and type entry points.');
}

console.log('CYBER Core package build completed.');
