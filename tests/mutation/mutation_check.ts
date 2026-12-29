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
 * Run with: ./node_modules/.bin/tsx tests/mutation/mutation_check.ts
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
    file: 'packages/cyber-core/src/security/index.ts',
    description: 'Disable Kill Switch non-CONNECTED block',
    target: 'if (this.policy.killSwitchEnabled && env.tunnelState !== TunnelState.CONNECTED) {',
    replacement: 'if (false && this.policy.killSwitchEnabled && env.tunnelState !== TunnelState.CONNECTED) {',
    testFiles: ['tests/unit/core.test.ts', 'tests/property/invariants.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-SEC-02',
    file: 'packages/cyber-core/src/security/index.ts',
    description: 'Allow unauthorized policy downgrade silently',
    target: 'if (downgrades.length > 0) {',
    replacement: 'if (false && downgrades.length > 0) {',
    testFiles: ['tests/unit/core.test.ts', 'tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-SEC-03',
    file: 'packages/cyber-core/src/security/index.ts',
    description: 'Disable fail-closed traffic block during network transition',
    target: 'if (isTransitioning && this.policy.blockDuringNetworkTransition) {',
    replacement: 'if (false && isTransitioning && this.policy.blockDuringNetworkTransition) {',
    testFiles: ['tests/unit/core.test.ts', 'tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-TUN-04',
    file: 'packages/cyber-core/src/tunnel/index.ts',
    description: 'Bypass direct transition(CONNECTED) handshake gate',
    target: "if (to === TunnelState.CONNECTED) {\n      this.recordTransition(\n        this.currentState,\n        to,\n        `${reason} (blocked: verified backend handshake required)`,",
    replacement: "if (false && to === TunnelState.CONNECTED) {\n      this.recordTransition(\n        this.currentState,\n        to,\n        `${reason} (blocked: verified backend handshake required)`,",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-TUN-05',
    file: 'packages/cyber-core/src/tunnel/index.ts',
    description: 'Allow SIMULATED_OFFLINE backend when allowSimulatedBackend=false',
    target: "if (backend.kind === 'SIMULATED_OFFLINE' && !this.allowSimulatedBackend) {",
    replacement: "if (false && backend.kind === 'SIMULATED_OFFLINE' && !this.allowSimulatedBackend) {",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-TUN-06',
    file: 'packages/cyber-core/src/tunnel/index.ts',
    description: 'Allow simulated backend to spoof CRYPTOGRAPHIC_NOISE_IK evidence',
    target: "} else if (evidence.authenticated || evidence.evidenceType !== 'OFFLINE_SIMULATION_ONLY') {",
    replacement: "} else if (false && (evidence.authenticated || evidence.evidenceType !== 'OFFLINE_SIMULATION_ONLY')) {",
    testFiles: ['tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-NET-07',
    file: 'packages/cyber-core/src/network/index.ts',
    description: 'Disable stale callback sequence rejection in NetworkStateEngine',
    target: 'if (event.callbackSeq <= this.lastSeq) {',
    replacement: 'if (false && event.callbackSeq <= this.lastSeq) {',
    testFiles: ['tests/unit/core.test.ts', 'tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-SRV-08',
    file: 'packages/cyber-core/src/server/index.ts',
    description: 'Accept revoked signing key in ServerConfigEngine',
    target: "if (key && key.status !== 'ACTIVE') {",
    replacement: "if (false && key && key.status !== 'ACTIVE') {",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-SRV-09',
    file: 'packages/cyber-core/src/server/index.ts',
    description: 'Allow unsigned server config under requireSignature=true',
    target: 'if (!signature) {',
    replacement: 'if (false && !signature) {',
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-KEY-10',
    file: 'packages/cyber-core/src/keys/index.ts',
    description: 'Disable degenerate/low-order public key rejection',
    target: 'if (allZero || allFF || KNOWN_LOW_ORDER_KEYS_BASE64.has(publicKeyBase64)) {',
    replacement: 'if (false && (allZero || allFF || KNOWN_LOW_ORDER_KEYS_BASE64.has(publicKeyBase64))) {',
    testFiles: ['tests/adversarial/security.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-RTE-11',
    file: 'packages/cyber-core/src/routing/index.ts',
    description: 'Disable FULL_TUNNEL excluded CIDRs prohibition',
    target: "if (input.mode === 'FULL_TUNNEL' && input.excludedCidrs.length > 0) {",
    replacement: "if (false && input.mode === 'FULL_TUNNEL' && input.excludedCidrs.length > 0) {",
    testFiles: ['tests/regression/regressions.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-RES-12',
    file: 'packages/cyber-core/src/resources/index.ts',
    description: 'Allow resource acquisition after dispose()',
    target: "if (this.disposed) {\n      throw new CoreError(\n        CoreErrorCode.RESOURCE_DISPOSED,\n        `Cannot acquire ${kind}:${label} after ResourceManager disposal.`",
    replacement: "if (false && this.disposed) {\n      throw new CoreError(\n        CoreErrorCode.RESOURCE_DISPOSED,\n        `Cannot acquire ${kind}:${label} after ResourceManager disposal.`",
    testFiles: ['tests/unit/core.test.ts'],
    critical: false,
  },
  {
    id: 'MUT-POL-14',
    file: 'packages/cyber-core/src/security/index.ts',
    description: 'Ignore newly added excluded applications in downgrade detection',
    target: 'if (addedExclusions.length > 0)',
    replacement: 'if (false && addedExclusions.length > 0)',
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-POL-15',
    file: 'packages/cyber-core/src/security/index.ts',
    description: 'Allow weakening strict DNS failure policy',
    target: "prev.dnsLeakMode === 'STRICT_DROP_ON_FAILURE' &&\n      next.dnsLeakMode !== 'STRICT_DROP_ON_FAILURE'",
    replacement: "false && prev.dnsLeakMode === 'STRICT_DROP_ON_FAILURE' &&\n      next.dnsLeakMode !== 'STRICT_DROP_ON_FAILURE'",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-RES-16',
    file: 'packages/cyber-core/src/resources/index.ts',
    description: 'Allow resetCounters after terminal disposal',
    target: "if (this.disposed) {\n      throw new CoreError(\n        CoreErrorCode.RESOURCE_DISPOSED,\n        'Cannot reset counters after ResourceManager disposal; disposal is terminal.'",
    replacement: "if (false && this.disposed) {\n      throw new CoreError(\n        CoreErrorCode.RESOURCE_DISPOSED,\n        'Cannot reset counters after ResourceManager disposal; disposal is terminal.'",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-TUN-17',
    file: 'packages/cyber-core/src/tunnel/index.ts',
    description: 'Allow caller-supplied REAL backend without native attestation',
    target: "if (backend.kind === 'REAL') {",
    replacement: "if (false && backend.kind === 'REAL') {",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
  {
    id: 'MUT-POL-18',
    file: 'packages/cyber-core/src/security/index.ts',
    description: 'Allow widening a single-stack policy to DUAL_STACK',
    target: "if (prev.ipStackMode !== 'DUAL_STACK' && next.ipStackMode === 'DUAL_STACK') {",
    replacement: "if (false && prev.ipStackMode !== 'DUAL_STACK' && next.ipStackMode === 'DUAL_STACK') {",
    testFiles: ['tests/unit/core.test.ts'],
    critical: true,
  },
];

interface TestRunResult {
  readonly status: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly errorCode: string | null;
  readonly durationMs: number;
}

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

function runTsxTests(cwd: string, testFiles: readonly string[]): TestRunResult {
  const start = performance.now();
  const tsxBin = path.join(cwd, 'node_modules', '.bin', 'tsx');
  if (!fs.existsSync(tsxBin)) {
    return {
      status: null,
      signal: null,
      errorCode: 'LOCAL_TSX_MISSING',
      durationMs: Math.round(performance.now() - start),
    };
  }

  const proc = spawnSync(tsxBin, ['--test', ...testFiles], {
    cwd,
    encoding: 'utf8',
    timeout: 120_000,
    stdio: 'pipe',
  });
  return {
    status: proc.status,
    signal: proc.signal,
    errorCode: proc.error
      ? ((proc.error as NodeJS.ErrnoException).code ?? proc.error.name)
      : null,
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
    const canonicalCoreSource = path.join(repoRoot, 'packages', 'cyber-core', 'src');
    const isolatedCoreSource = path.join(tmpRoot, 'packages', 'cyber-core', 'src');
    fs.mkdirSync(path.dirname(isolatedCoreSource), { recursive: true });
    fs.cpSync(canonicalCoreSource, isolatedCoreSource, { recursive: true });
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
    if (baseline.errorCode || baseline.signal || baseline.status !== 0) {
      throw new Error(
        `BASELINE_FAILED: Unmutated tests did not complete successfully (status=${baseline.status}, signal=${baseline.signal}, error=${baseline.errorCode}).`
      );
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
        const executionFailedToComplete =
          res.errorCode !== null || res.signal !== null || res.status === null;
        outcomes.push({
          id: mutant.id,
          file: mutant.file,
          description: mutant.description,
          critical: mutant.critical,
          status: executionFailedToComplete ? 'ERROR' : res.status === 0 ? 'SURVIVED' : 'KILLED',
          exitCode: res.status,
          durationMs: res.durationMs,
          ...(executionFailedToComplete
            ? { note: `Test process did not complete normally (signal=${res.signal}, error=${res.errorCode}).` }
            : {}),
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
