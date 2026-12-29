# AARAG VPN CORE

Independent, offline-first VPN core architecture in TypeScript with Android Kotlin `VpnService` architectural boundaries, WireGuard integration contracts, formal Finite State Machine, fail-closed Security Engine, BigInt IPv4/IPv6 Routing & DNS validators, Key Management boundary, and interactive engineering workbench.

## Run Local Tests & Benchmarks
```bash
npx tsx --test tests/unit/core.test.ts tests/integration/lifecycle.test.ts tests/property/invariants.test.ts tests/fuzz/parsers.test.ts tests/adversarial/security.test.ts tests/regression/regressions.test.ts
npx tsx tests/mutation/mutation_check.ts
npx tsx benchmarks/core.bench.ts
```

## Non-Production Notice
This repository operates strictly offline. It does **not** connect to external VPN servers, perform real WireGuard handshakes, or claim verified OS-level leak protection prior to Android device and lab packet-capture testing.
