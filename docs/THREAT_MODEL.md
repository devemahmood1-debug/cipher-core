# Threat Model — CYBER / CIPHER-CORE

## Scope and non-claims

This repository is an offline core/workbench, not a production VPN. It has no live WireGuard transport, no native cryptographic handshake, no compiled Android service, and no demonstrated OS-level packet interception. All modeled policy decisions are in-memory decisions.

## Assets

- Tunnel lifecycle state and backend evidence.
- Server signing trust roots and server configuration authenticity.
- Fail-closed policy state, including full-tunnel and DNS constraints.
- Key handles / development entropy slots (no production keys in JavaScript).
- Redacted diagnostic logs.

## Trust boundaries and mitigations

| Boundary | Threat | Current mitigation | Status |
|---|---|---|---|
| Caller / UI → `TunnelEngine` | Forged public flag forces `CONNECTED` | Public `transition()` always rejects `CONNECTED`; only an ECMAScript-private path can apply it after evidence validation. | `HARDENED; CI PASS (main run #59)` |
| Caller / UI → `SecurityEngine` | Forged authorization object weakens Kill Switch | Public `updatePolicy()` has no authorization parameter and rejects every detected downgrade. | `HARDENED; TEST PENDING` |
| Caller / UI → `SecurityEngine` | Arbitrary control-plane token bypasses packet policy | Public token minting and token-based packet exemption removed. Bootstrap sockets are not authorized by this in-memory policy engine. | `DISABLED BY DESIGN` |
| Split-tunnel policy | App exclusions are silently added to an existing split policy | Newly added excluded-app entries are classified as downgrades. | `HARDENED; TEST PENDING` |
| DNS policy | Strict failure mode is silently weakened | `STRICT_DROP_ON_FAILURE` → `BLOCK_NON_TUNNEL` is rejected. | `HARDENED; TEST PENDING` |
| OS connectivity → Core | Stale callbacks or caller Boolean marks a new network trusted | Monotonic callback sequence checks remain; public Boolean activation method removed. Network state remains blocked until a trusted native attestation API is implemented. | `FAIL-CLOSED; NATIVE API MISSING` |
| Resource lifecycle | Reset reopens a disposed resource manager | Disposal is terminal and `resetCounters()` rejects disposed instances. | `HARDENED; TEST PENDING` |
| Android TUN lifecycle | Disconnect races between generation check and descriptor publication | Both operations now use the same synchronization lock for generation changes and descriptor install/detach. | `SOURCE PATCHED; NOT ANDROID-TESTED` |
| Untrusted server JSON | Unsigned/tampered server config or self-asserted VERIFIED | Default signature requirement, Ed25519 TrustRootStore verification, forced offline health state, and forbidden-key validation. | `OFFLINE TESTED; CI PASS (main run #59)` |
| Diagnostics | Secret leakage or unbounded registered secrets | Bounded registrations and regex redaction for PEM/Bearer/WireGuard-like keys. | `OFFLINE TESTED IN PRIOR BASELINE; RE-RUN REQUIRED` |
| OS Kernel / Network | Real IPv4/IPv6/DNS leaks during Always-On VPN / Doze | Requires native WireGuard, compiled Android VpnService integration, and device packet capture. | `NOT IMPLEMENTED` |

## Latest verification evidence

GitHub Actions run `#59` on merge commit `1b63de8c3d285af48bb8e40898926faf06a4424a` completed successfully on `main`: frozen Bun 1.5.0 install, dependency audit, strict TypeScript, Vite build, 49/49 offline tests, 17/17 targeted source mutants killed (0 survived, 0 errors), offline benchmarks, and secret pattern scan. These results validate the offline software checks only; they do not validate Android runtime behavior or real VPN traffic.

## Dependency and verification risk

- `bun.lock` is committed and CI uses `bun install --frozen-lockfile`; dependency graph changes therefore require an explicit reviewed lockfile diff and audit.
- Mutation outcomes count a mutant as KILLED only after a normal test-process exit with a non-zero status. Spawn failures, signals, and timeouts are ERROR, never KILLED.
- CI must complete successfully before any source-level verification claim is made.

## Residual risks

- The current `TunnelEngine` rejects every caller-supplied `REAL` backend. Only explicitly opted-in `SIMULATED_OFFLINE` drivers can run in tests. Production integration still requires a maintained native backend and a verifiable attestation path; JavaScript evidence fields alone are not proof of a real Noise handshake.
- JavaScript garbage collection may retain copies of development entropy bytes despite `fill(0)`.
- Android lifecycle, OEM background behavior, Always-On VPN, DNS, IPv4, and IPv6 routing are not tested on physical devices.
- No independent external cryptographic review or penetration test has been conducted.
