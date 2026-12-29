# Changelog

## 2.0.0 — CIPHER-CORE Security Remediation & Hardening
- Enabled strict TypeScript compiler checks (`strict: true`, `noImplicitAny`, `strictNullChecks`, `noUnusedLocals`, `noUnusedParameters`, `noImplicitReturns`, `noFallthroughCasesInSwitch`, `allowJs: false`).
- Upgraded `TunnelEngine` to hardened 9-state FSM (`IDLE`, `PREPARING`, `CONNECTING`, `HANDSHAKING`, `CONNECTED`, `RECONNECTING`, `DISCONNECTING`, `DISCONNECTED`, `FAILED`) requiring explicit `TunnelBackendDriver`, handshake evidence validation, `AbortSignal` timeout propagation, and rejecting default simulation.
- Removed caller-controlled boolean `isTunnelControlEndpoint` bypass in `SecurityEngine`; introduced unforgeable endpoint+port+TTL-scoped `ControlEndpointToken` and unauthorized policy downgrade blocking (`POLICY_DOWNGRADE_DENIED`).
- Added `NetworkStateEngine` preventing immediate `TRANSITIONING -> ACTIVE` overwrites and rejecting stale/out-of-order callbacks.
- Eliminated FNV-1a authenticity claims; added `core/crypto` using WebCrypto SHA-256 and Ed25519 signature verification against explicit `TrustRootStore`. Forced imported server `healthState` to `UNVERIFIED_OFFLINE`.
- Removed fake random-byte `publicKeyBase64` generation from `KeyManagementEngine`; production keys fail closed (`CRYPTO_UNAVAILABLE`) in JS and dev slots explicitly report `publicKeyBase64: null` + `BEST_EFFORT_JS_MEMORY`.
- Bounded `DiagnosticsEngine.knownSecrets` and `ResourceManager` released history; added `ResourceManager.dispose()` and redacted cleanup failure tracking.
- Hardened `protocol/WireGuardProtocolAdapter` to return `BACKEND_NOT_IMPLEMENTED` on live session/connect calls.
- Fixed `android/AaragVpnService.kt` (`START_NOT_STICKY`, atomic generation-guarded teardown), `android/NetworkTransitionMonitor.kt` (monotonic seq + hold `Transitioning` until explicit revalidation), and added `android/res/xml/data_extraction_rules.xml`.
- Replaced simulated mutation script with real isolated temp-directory source-code mutation testing runner (`tests/mutation/mutation_check.ts`).
- Strengthened property test to assert `SEC-010-KILL-SWITCH` ruleId after real mutation testing caught a shadowed branch blind spot (`MUT-SEC-01`).
- Aligned `.github/workflows/ci.yml` with `bun.lock` (`bun install --frozen-lockfile --ignore-scripts` + `bun audit`).

## 1.0.0 — Initial AARAG Offline Architecture
- Initial 8-state FSM, offline core engines, initial 30-test suite, and bilingual workbench UI.
