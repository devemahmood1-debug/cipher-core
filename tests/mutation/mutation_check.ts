/**
 * CIPHER-CORE — Real Source-Code Mutation Testing Runner
 *
 * Unlike simulated invariant assertions, this runner:
 * 1. Copies `core/`, `platform/`, `protocol/`, and `tests/` into an isolated
 *    temporary directory under os.tmpdir() (never mutates workspace files).
 * 2. Applies exact single-point mutations directly to real TypeScript source
 *    code of security-critical modules.
 * 3. Executes the actual Node test runner (`tsx --test`) against each mutant.
 * 4. Marks a mutant KILLED only when the real test suite exits non-zero.
 * 5. Marks a mutant SURVIVED when tests still exit zero (real test gap!).
 * 6. Restores source and deletes the temporary directory cleanly in `finally`.
 *
 * Run with: npx tsx tests/mutation/mutation_check.ts
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';

interface SourceMutant {
  readonly id: string;
  readonly file: string;
  readonly description: string;
  readonly target: string;
  readonly replacement: string;
  readonly testFiles: readonly string[];
  readonly critical: boolean;
}

const MUTANTS: readonly SourceMutant[] = [
  {
    id: 'MUT-SEC-01',
    file: 'core/security/index.ts',
    description: 'Disable Kill Switch non-CONNECTED block',
    target: 'if (this.policy.killSwitchEnabled && env.tunnelState !== TunnelState.CONNECTED) {',
    replacement: 'if (false && this.policy.killSwitchEnabled && env.tunnelState !== TunnelState.CONNECTED) {',
    testFiles: ['tests/unit/core.test.ts', 'tests/property/invariants.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-SEC-02',
    file: 'core/security/index.ts',
    description: 'Allow unauthorized policy downgrade silently',
    target: 'if (!auth?.authorizedDowngrade || !auth.reason?.trim()) {',
    replacement: 'if (false && (!auth?.authorizedDowngrade || !auth.reason?.trim())) {',
    testFiles: ['tests/unit/core.test.ts', 'tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-SEC-03',
    file: 'core/security/index.ts',
    description: 'Skip control endpoint token destination/port match check',
    target: 'if (record.normalizedIp !== normalizedDestIp || record.port !== destPort) {',
    replacement: 'if (false && (record.normalizedIp !== normalizedDestIp || record.port !== destPort)) {',
    testFiles: ['tests/unit/core.test.ts', 'tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-TUN-04',
    file: 'core/tunnel/index.ts',
    description: 'Bypass direct transition(CONNECTED) handshake gate',
    target: 'if (to === TunnelState.CONNECTED && !options?.internalAuthGate) {',
    replacement: 'if (false && to === TunnelState.CONNECTED && !options?.internalAuthGate) {',
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-TUN-05',
    file: 'core/tunnel/index.ts',
    description: 'Allow SIMULATED_OFFLINE backend when allowSimulatedBackend=false',
    target: "if (backend.kind === 'SIMULATED_OFFLINE' && !this.allowSimulatedBackend) {",
    replacement: "if (false && backend.kind === 'SIMULATED_OFFLINE' && !this.allowSimulatedBackend) {",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-TUN-06',
    file: 'core/tunnel/index.ts',
    description: 'Allow simulated backend to spoof CRYPTOGRAPHIC_NOISE_IK evidence',
    target: "} else if (evidence.evidenceType !== 'OFFLINE_SIMULATION_ONLY') {",
    replacement: "} else if (false && evidence.evidenceType !== 'OFFLINE_SIMULATION_ONLY') {",
    testFiles: ['tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-NET-07',
    file: 'core/network/index.ts',
    description: 'Disable stale callback sequence rejection in NetworkStateEngine',
    target: 'if (event.callbackSeq <= this.lastSeq) {',
    replacement: 'if (false && event.callbackSeq <= this.lastSeq) {',
    testFiles: ['tests/unit/core.test.ts', 'tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-SRV-08',
    file: 'core/server/index.ts',
    description: 'Accept revoked signing key in ServerConfigEngine',
    target: "if (key && key.status !== 'ACTIVE') {",
    replacement: "if (false && key && key.status !== 'ACTIVE') {",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-SRV-09',
    file: 'core/server/index.ts',
    description: 'Allow unsigned server config under requireSignature=true',
    target: 'if (!signature) {',
    replacement: 'if (false && !signature) {',
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-KEY-10',
    file: 'core/keys/index.ts',
    description: 'Disable degenerate/low-order public key rejection',
    target: 'if (allZero || allFF || KNOWN_LOW_ORDER_KEYS_BASE64.has(publicKeyBase64)) {',
    replacement: 'if (false && (allZero || allFF || KNOWN_LOW_ORDER_KEYS_BASE64.has(publicKeyBase64))) {',
    testFiles: ['tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-RTE-11',
    file: 'core/routing/index.ts',
    description: 'Disable FULL_TUNNEL excluded CIDRs prohibition',
    target: "if (input.mode === 'FULL_TUNNEL' && input.excludedCidrs.length > 0) {",
    replacement: "if (false && input.mode === 'FULL_TUNNEL' && input.excludedCidrs.length > 0) {",
    testFiles: ['tests/regression/regressions.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-RES-12',
    file: 'core/resources/index.ts',
    description: 'Allow resource acquisition after dispose()',
    target: 'if (this.disposed) {',
    replacement: 'if (false && this.disposed) {',
    testFiles: ['tests/unit/core.test.ts'],
    critical: false,
  },
];

interface MutantOutcome {
  readonly id: string;
  readonly file: string;
  readonly description: string;
  readonly critical: boolean;
  readonly status: 'KILLED' | 'SURVIVED' | 'ERROR';
  readonly exitCode: number | null;
  readonly durationMs: number;
  readonly note?: string;
}

function runTsxTests(cwd: string, testFiles: readonly string[]): { status: number | null; durationMs: number } {
  const start = performance.now();
  const tsxBin = path.join(cwd, 'node_modules', '.bin', 'tsx');
  const cmd = fs.existsSync(tsxBin) ? tsxBin : 'npx';
  const args = fs.existsSync(tsxBin)
    ? ['--test', ...testFiles]
    : ['--yes', 'tsx', '--test', ...testFiles];

  const proc = spawnSync(cmd, args, {
    cwd,
    encoding: 'utf8',
    timeout: 30_000,
    stdio: 'pipe',
  });
  return {
    status: proc.status,
    durationMs: Math.round(performance.now() - start),
  };
}

function main() {
  const repoRoot = process.cwd();
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cipher-core-mut-'));
  const outcomes: MutantOutcome[] = [];

  try {
    // Copy production & test directories into isolated temp dir
    for (const dir of ['core', 'platform', 'protocol', 'tests']) {
      fs.cpSync(path.join(repoRoot, dir), path.join(tmpRoot, dir), { recursive: true });
    }
    for (const file of ['package.json', 'tsconfig.json']) {
      const src = path.join(repoRoot, file);
      if (fs.existsSync(src)) fs.copyFileSync(src, path.join(tmpRoot, file));
    }
    // Symlink node_modules for fast offline execution
    const realNodeModules = path.join(repoRoot, 'node_modules');
    if (fs.existsSync(realNodeModules)) {
      fs.symlinkSync(realNodeModules, path.join(tmpRoot, 'node_modules'), 'dir');
    }

    // Baseline sanity check: unmutated copy MUST pass tests
    const allTestFiles = Array.from(new Set(MUTANTS.flatMap((m) => m.testFiles)));
    const baseline = runTsxTests(tmpRoot, allTestFiles);
    if (baseline.status !== 0) {
      console.error('BASELINE_FAILED: Unmutated copy failed tests; aborting mutation run.');
      process.exit(2);
    }

    for (const mutant of MUTANTS) {
      const absFile = path.join(tmpRoot, mutant.file);
      const original = fs.readFileSync(absFile, 'utf8');
      const count = original.split(mutant.target).length - 1;
      if (count !== 1) {
        outcomes.push({
          id: mutant.id,
          file: mutant.file,
          description: mutant.description,
          critical: mutant.critical,
          status: 'ERROR',
          exitCode: null,
          durationMs: 0,
          note: `Expected exactly 1 match for mutant target, found ${count}`,
        });
        continue;
      }

      const mutated = original.replace(mutant.target, mutant.replacement);
      fs.writeFileSync(absFile, mutated, 'utf8');
      try {
        const res = runTsxTests(tmpRoot, mutant.testFiles);
        outcomes.push({
          id: mutant.id,
          file: mutant.file,
          description: mutant.description,
          critical: mutant.critical,
          status: res.status === 0 ? 'SURVIVED' : 'KILLED',
          exitCode: res.status,
          durationMs: res.durationMs,
        });
      } finally {
        fs.writeFileSync(absFile, original, 'utf8');
      }
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  const killed = outcomes.filter((o) => o.status === 'KILLED').length;
  const survived = outcomes.filter((o) => o.status === 'SURVIVED').length;
  const errors = outcomes.filter((o) => o.status === 'ERROR').length;
  const total = outcomes.length;
  const scorePct = total > 0 ? Number(((killed / total) * 100).toFixed(1)) : 0;

  const report = {
    mode: 'REAL_SOURCE_CODE_MUTATION',
    total,
    killed,
    survived,
    errors,
    mutationScorePct: scorePct,
    outcomes,
  };

  console.log(JSON.stringify(report, null, 2));

  if (errors > 0 || survived > 0) {
    process.exit(1);
  }
}

main();
