# Testing & Verification — CIPHER-CORE

## Measured Local CLI Results (Node v22.24.0)
- **Full Test Pyramid** (`unit`, `integration`, `property`, `fuzz`, `adversarial`, `regression`): **44/44 passed**, 0 failed, 0 skipped (1317 ms).
- **Real Source-Code Mutation Testing** (`tests/mutation/mutation_check.ts`):
  - Mode: `REAL_SOURCE_CODE_MUTATION` — copies `core/`, `platform/`, `protocol/`, and `tests/` to an isolated `os.tmpdir()` directory, applies exact single-point mutations to production source files, and runs real `tsx --test` per mutant.
  - First run: **11/12 killed (91.7%)** — `MUT-SEC-01` survived because `SEC-011-FAIL-CLOSED-DEFAULT` caught the `DROP` verdict right below `SEC-010-KILL-SWITCH` (shadowed equivalent branch).
  - After strengthening `tests/property/invariants.test.ts` to assert `d.ruleId === 'SEC-010-KILL-SWITCH'`, second run: **12/12 killed (100% of targeted security mutants)**, 0 errors.
- **Reproducible Offline Benchmarks** (`benchmarks/core.bench.ts`, heap `11.38 MB`, in-memory only):
  - `SecurityEngine.evaluatePacket`: 124,556 ops/sec (80.29 ms / 10,000)
  - `RoutingEngine.parseCidr` (IPv6 BigInt): 102,394 ops/sec (97.66 ms / 10,000)
  - `RoutingEngine.buildPlan` (Dual-Stack): 65,373 ops/sec (76.48 ms / 5,000)
  - `TunnelEngine` 9-state gated cycle: 20,624 ops/sec (96.98 ms / 2,000)
  - `redactString`: 814,252 ops/sec (12.28 ms / 10,000)
  - WebCrypto `sha256Hex`: 7,317 ops/sec (136.67 ms / 1,000)
  - WebCrypto `Ed25519 verify`: 1,861 ops/sec (107.46 ms / 200)

## Scope Note
These results verify TypeScript control-plane logic inside Node.js only. They do NOT measure Android kernel routing, UDP throughput, battery usage, or real network leak immunity.
