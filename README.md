# CIPHER-CORE (AARAG Lineage)

An independent, offline-first TypeScript VPN core architecture and interactive engineering workbench built with strict fail-closed invariants and explicit integration boundaries.

> **Important Status Notice**: This repository is an **offline-first core and architectural workbench**, NOT a production VPN app. No external VPN servers, live WireGuard handshakes, or compiled Android APKs exist here.

## Architecture
- `core/` — Hardened offline core engines: 9-state `TunnelEngine`, `SecurityEngine`, `NetworkStateEngine`, `RoutingEngine`, `DnsEngine`, `KeyManagementEngine`, `ServerConfigEngine` + `TrustRootStore`, `ConnectionManager`, `ResourceManager`, `DiagnosticsEngine`, and WebCrypto helpers (`core/crypto`).
- `platform/` — Platform abstraction interfaces plus explicitly labeled `createSimulatedOfflineBackend()` test double (`kind: 'SIMULATED_OFFLINE'`).
- `protocol/` — `WireGuardProtocolAdapter` offline schema/MTU validator returning `BACKEND_NOT_IMPLEMENTED` on all tunnel/session execution calls.
- `android/` — Uncompiled Kotlin architectural boundaries (`AaragVpnService.kt`, `NetworkTransitionMonitor.kt`, `KeystoreManager.kt`, `AndroidManifest.xml`, `res/xml/data_extraction_rules.xml`).
- `tests/` — Unit, integration, property, fuzz, adversarial, regression suites + real isolated temp-dir source-code mutation runner.
- `benchmarks/` — Reproducible in-memory offline microbenchmarks.
- `src/` — Bilingual (AR/EN) engineering workbench UI decoupled from core policy logic.

## Verification Commands
```bash
bun install --frozen-lockfile --ignore-scripts
npm run lint
npm run build
npx tsx --test tests/unit/core.test.ts tests/integration/lifecycle.test.ts tests/property/invariants.test.ts tests/fuzz/parsers.test.ts tests/adversarial/security.test.ts tests/regression/regressions.test.ts
npx tsx tests/mutation/mutation_check.ts
npx tsx benchmarks/core.bench.ts
```

## Documentation
See `docs/IMPLEMENTATION_STATUS.md`, `docs/THREAT_MODEL.md`, `docs/CRYPTOGRAPHY.md`, `docs/ANDROID_INTEGRATION.md`, `docs/WIREGUARD_INTEGRATION.md`, and `docs/LIMITATIONS.md`.
