# Implementation Status Matrix — CYBER / CIPHER-CORE

| Component | Status | Notes |
|---|---|---|
| `core/tunnel` public CONNECTED guard | `HARDENED; CI PASS (main run #59)` | Public transition cannot enter CONNECTED; caller-supplied REAL drivers are rejected until native attestation exists; private path validates evidence. |
| `core/security` policy updates | `HARDENED; CI PASS (main run #59)` | Public API rejects all downgrades, including split-app additions, weaker DNS failure mode, and widening a single-stack policy to DUAL_STACK. |
| Control-plane packet exemption | `DISABLED BY DESIGN` | No public token minting or exception path. Native backend must later own and attest its bootstrap socket separately. |
| `core/network` activation | `FAIL-CLOSED; NATIVE ATTESTATION NOT IMPLEMENTED` | No public Boolean API can promote network state to ACTIVE. Traffic remains blocked in this offline build. |
| `core/resources` disposal | `HARDENED; CI PASS (main run #59)` | Disposal is terminal; resetCounters cannot reopen a disposed manager. |
| `core/routing` | `OFFLINE VALIDATION ONLY` | CIDR parsing and route-plan checks do not install OS routes. |
| `core/dns` | `OFFLINE VALIDATION ONLY` | Digest/config validation does not operate a real resolver. |
| `core/server` | `OFFLINE CRYPTOGRAPHIC VERIFICATION` | Ed25519 verification against an explicitly supplied TrustRootStore; roots are not provisioned here. |
| `core/keys` | `PRODUCTION KEY GENERATION NOT IMPLEMENTED` | JavaScript dev slots only; no native X25519 or hardware-backed WireGuard private key. |
| `protocol/WireGuardProtocolAdapter` | `CONFIG VALIDATION ONLY` | Session preparation, tunnel transport, and handshake execution fail with BACKEND_NOT_IMPLEMENTED. |
| `android/AaragVpnService.kt` | `NOT COMPILED / DEVICE UNVERIFIED` | TUN lifecycle boundary only; generation/install/teardown race hardened in source, not Android-tested. |
| `android/NetworkTransitionMonitor.kt` | `NOT COMPILED / DEVICE UNVERIFIED` | Network changes remain fail-closed; no caller-supplied Boolean can mark network Active. |
| Android Keystore / native X25519 | `NOT IMPLEMENTED` | AES master-key contract does not establish WireGuard key handling. |
| OS packet capture / DNS / IPv4 / IPv6 leak validation | `NOT IMPLEMENTED` | Requires compiled Android integration and physical-device packet capture. |
| Independent security audit / penetration test | `NOT PERFORMED` | No certification or production-security claim. |
| Dependency lockfile | `COMMITTED` | Bun 1.5.0 lockfile committed; CI installs with `--frozen-lockfile`. |
| CI on main | `PASS — RUN #59` | Frozen Bun install, audit, strict typecheck, build, 49/49 offline tests, 17/17 targeted mutations killed, benchmarks, and secret scan all passed. |
