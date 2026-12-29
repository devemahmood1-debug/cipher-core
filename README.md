# CYBER — CIPHER-CORE

CIPHER-CORE is the offline-first TypeScript security core and engineering workbench for the CYBER project. It is built around explicit trust boundaries and fail-closed invariants.

> **Important Status Notice**: This repository is an **offline-first core and architectural workbench**, NOT a production VPN app. No external VPN servers, real WireGuard backend, authenticated live handshake, compiled Android APK, OS packet interception, or verified leak protection exists here. Public control-plane exemptions and network activation are intentionally unavailable until a trusted native backend attestation boundary exists.

## Product Architecture

The target distribution is a public, reusable CYBER Core library plus a separate private Android application. See [the public library architecture](docs/OPEN_SOURCE_LIBRARY_ARCHITECTURE.md), [the protocol/transport support matrix](docs/PROTOCOL_TRANSPORT_SUPPORT_MATRIX.md), and [the private Android app boundary](docs/PRIVATE_ANDROID_APP_BOUNDARY.md).

**Packaging status:** this repository is not yet a distributable npm package. The root manifest is private and the current repository still combines core source with the React/Vite engineering workbench. Do not treat a GitHub install command as a supported consumer API until the standalone package extraction and clean-consumer installation tests are complete.

## Existing Repository Layout
- `core/` — Hardened offline core engines: 9-state `TunnelEngine`, `SecurityEngine`, `NetworkStateEngine`, `RoutingEngine`, `DnsEngine`, `KeyManagementEngine`, `ServerConfigEngine` + `TrustRootStore`, `ConnectionManager`, `ResourceManager`, `DiagnosticsEngine`, and WebCrypto helpers (`core/crypto`).
- `platform/` — Platform abstraction interfaces plus explicitly labeled `createSimulatedOfflineBackend()` test double (`kind: 'SIMULATED_OFFLINE'`).
- `protocol/` — `WireGuardProtocolAdapter` offline schema/MTU validator returning `BACKEND_NOT_IMPLEMENTED` on all tunnel/session execution calls.
- `android/` — Uncompiled Kotlin architectural boundaries (`AaragVpnService.kt`, `NetworkTransitionMonitor.kt`, `KeystoreManager.kt`, `AndroidManifest.xml`, `res/xml/data_extraction_rules.xml`).
- `tests/` — Unit, integration, property, fuzz, adversarial, regression suites + real isolated temp-dir source-code mutation runner.
- `benchmarks/` — Reproducible in-memory offline microbenchmarks.
- `src/` — Bilingual (AR/EN) engineering workbench UI decoupled from core policy logic.

## Package Build\n\nThe isolated package artifact is built and smoke-tested in CI:\n\n```bash\nnpm run build:cyber-core\nnpm run test:cyber-core\nnpm run test:cyber-core:types\n```\n\nSee `packages/cyber-core/README.md` and `docs/PACKAGE_DISTRIBUTION.md`. This internal package directory is not yet independently installable from the GitHub repository root.\n\n## Verification Commands

Install the exact dependency graph recorded in the committed lockfile:

```bash
bun install --frozen-lockfile --ignore-scripts
bun audit
npm run lint
npm run build
./node_modules/.bin/tsx --test tests/unit/core.test.ts tests/unit/adapter-registry.test.ts tests/integration/lifecycle.test.ts tests/property/invariants.test.ts tests/fuzz/parsers.test.ts tests/adversarial/security.test.ts tests/regression/regressions.test.ts
./node_modules/.bin/tsx tests/mutation/mutation_check.ts
./node_modules/.bin/tsx benchmarks/core.bench.ts
```

**Lockfile status:** `bun.lock` is committed. CI uses `bun install --frozen-lockfile` and fails closed if the manifest and lockfile disagree. To intentionally update dependencies, run `bun install --ignore-scripts`, review the lockfile diff and vulnerability audit, then commit both manifest and lockfile together.

## License\n\nThe public CYBER source is licensed under Apache-2.0. Third-party dependencies and future native VPN engines retain their own licenses; see `LICENSE` and the package distribution plan.\n\n## Documentation
See `docs/IMPLEMENTATION_STATUS.md`, `docs/THREAT_MODEL.md`, `docs/CRYPTOGRAPHY.md`, `docs/ANDROID_INTEGRATION.md`, `docs/WIREGUARD_INTEGRATION.md`, and `docs/LIMITATIONS.md`.


**Remediation branch note:** The first CI run on this branch is configured to commit the generated `bun.lock` to the branch. Once that file is present, dependency installation switches to frozen-lockfile mode. This bootstrap write is limited to the remediation branch; the workflow permission will be reduced again after the lockfile is pinned.
