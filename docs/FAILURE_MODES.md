# Failure Modes — CIPHER-CORE

| Failure Mode | Trigger | Fail-Closed Response |
|---|---|---|
| Missing backend driver | `tunnel.connect()` with no driver | Rejects with `BACKEND_NOT_IMPLEMENTED`; stays `DISCONNECTED` |
| Unauthorized simulation | `SIMULATED_OFFLINE` driver without opt-in | Rejects with `SIMULATION_REJECTED`; stays `DISCONNECTED` |
| Deceptive handshake evidence | Simulated driver claims `CRYPTOGRAPHIC_NOISE_IK` | Rejects with `HANDSHAKE_UNVERIFIED`; releases handles |
| Timeout during connect stage | Stage exceeds `connectTimeoutMs` | Propagates `AbortController.abort()`, cleans up LIFO, enters `FAILED` |
| Forged/expired/mismatched control token | Bad token on control-plane packet | `DROP` (`SEC-005-CONTROL-DENIED`) |
| Silent policy downgrade | `updatePolicy()` weakens active guard | Rejects with `POLICY_DOWNGRADE_DENIED`; preserves prior policy |
| Stale network callback | Out-of-order `callbackSeq` | Rejects with `STALE_CALLBACK`; state unchanged |
| Network handover before revalidation | Wi-Fi ↔ Cellular switch | Holds `TRANSITIONING`/`REVALIDATING`; `DROP` (`SEC-007-NETWORK-TRANSITION`) |
| Missing trust root / unsigned / revoked server config | `importJson()` default `requireSignature: true` | Rejects with `TRUST_ROOT_MISSING` / `SIGNATURE_REQUIRED` / `KEY_REVOKED` / `SIGNATURE_INVALID` |
| Post-disposal resource allocation | `acquire()` after `dispose()` | Throws `RESOURCE_DISPOSED` |
| Resource cleanup exception | Throwing teardown callback | Captured (redacted) in `recentFailures`; count incremented |
| Retry exhaustion | Backoff hits `maxAttempts` | Enters `FAILED` (`RETRY_EXHAUSTED`); Kill Switch remains active |
