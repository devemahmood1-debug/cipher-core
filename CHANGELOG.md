# Changelog

## 0.1.0 — Offline Core Foundation (2026-12-29)
- Added multi-layer repository structure: `core/`, `platform/`, `protocol/`, `android/`, `tests/`, `benchmarks/`, `docs/`.
- Implemented formal 8-state `TunnelEngine` FSM with idempotency, cancellation safety, timeout, and resource leak checks.
- Implemented `SecurityEngine` fail-closed packet policy evaluator (`SEC-001`–`SEC-018`).
- Implemented BigInt IPv4/IPv6 `RoutingEngine`, `DnsEngine`, `KeyManagementEngine`, `ConnectionManager`, `ServerConfigEngine`, `DiagnosticsEngine`, and `ResourceManager`.
- **Bug Fixed (Discovered by Adversarial Test)**: Fixed a concurrency race in `TunnelEngine.disconnect()` where an early synchronous fast-path return bypassed queued `connect()` operations. Added permanent regression test in `tests/regression/regressions.test.ts`.
- **Bug Fixed (Discovered by Live Browser Suite)**: Fixed a secret-redaction regex bug in `core/errors.ts` where trailing `\b` after base64 `=` padding prevented scrubbing standalone WireGuard keys at end-of-string or before whitespace. Added permanent regression test in `tests/regression/regressions.test.ts`.
- Verified 30/30 local tests passing and 6/6 critical invariant mutants killed.
