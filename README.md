# CYBER — CIPHER-CORE

CIPHER-CORE is the offline-first TypeScript security core and engineering workbench for the CYBER project. It is built around explicit trust boundaries and fail-closed invariants.

> **Important Status Notice**: This repository is an **offline-first core and architectural workbench**, NOT a production VPN app. No external VPN servers, real WireGuard backend, authenticated live handshake, compiled Android APK, OS packet interception, or verified leak protection exists here. Public control-plane exemptions and network activation are intentionally unavailable until a trusted native backend attestation boundary exists.

## Architecture
- `core/` — Hardened offline core engines: 9-state `TunnelEngine`, `SecurityEngine`, `NetworkStateEngine`, `RoutingEngine`, `DnsEngine`, `KeyManagementEngine`, `ServerConfigEngine` + `TrustRootStore`, `ConnectionManager`, `ResourceManager`, `DiagnosticsEngine`, and WebCrypto helpers (`core/crypto`).
- `platform/` — Platform abstraction interfaces plus explicitly labeled `createSimulatedOfflineBackend()` test double (`kind: 'SIMULATED_OFFLINE'`).
- `protocol/` — `WireGuardProtocolAdapter` offline schema/MTU validator returning `BACKEND_NOT_IMPLEMENTED` on all tunnel/session execution calls.
- `android/` — Uncompiled Kotlin architectural boundaries (`AaragVpnService.kt`, `NetworkTransitionMonitor.kt`, `KeystoreManager.kt`, `AndroidManifest.xml`, `res/xml/data_extraction_rules.xml`).
- `tests/` — Unit, integration, property, fuzz, adversarial, regression suites + real isolated temp-dir source-code mutation runner.
- `benchmarks/` — Reproducible in-memory offline microbenchmarks.
- `src/` — Bilingual (AR/EN) engineering workbench UI decoupled from core policy logic.

## Verification Commands

First install (creates `bun.lock`):
```bash
bun install --ignore-scripts
```

Commit the generated `bun.lock` to make future installs reproducible. Once it is committed, use:
```bash
bun install --frozen-lockfile --ignore-scripts
bun audit
npm run lint
npm run build
./node_modules/.bin/tsx --test tests/unit/core.test.ts tests/integration/lifecycle.test.ts tests/property/invariants.test.ts tests/fuzz/parsers.test.ts tests/adversarial/security.test.ts tests/regression/regressions.test.ts
./node_modules/.bin/tsx tests/mutation/mutation_check.ts
./node_modules/.bin/tsx benchmarks/core.bench.ts
```

**Lockfile status:** Until `bun.lock` is committed, CI bootstraps a temporary lockfile from the declared semver ranges and emits a warning. That allows audit/build/tests to run, but does NOT provide reproducible dependency resolution.

## Documentation
See `docs/IMPLEMENTATION_STATUS.md`, `docs/THREAT_MODEL.md`, `docs/CRYPTOGRAPHY.md`, `docs/ANDROID_INTEGRATION.md`, `docs/WIREGUARD_INTEGRATION.md`, and `docs/LIMITATIONS.md`.


**Remediation branch note:** The first CI run on this branch is configured to commit the generated `bun.lock` to the branch. Once that file is present, dependency installation switches to frozen-lockfile mode. This bootstrap write is limited to the remediation branch; the workflow permission will be reduced again after the lockfile is pinned.
