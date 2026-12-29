# Threat Model — CIPHER-CORE

## Assets
- Tunnel fail-closed enforcement state
- Server signing trust roots and server configuration authenticity
- Ephemeral control-plane socket exemptions (`ControlEndpointToken`)
- Key handles / entropy slots (no production keys permitted in JS)
- Redacted diagnostic logs

## Trust Boundaries & Mitigations
| Boundary | Threat | Enforced Mitigation | Status |
|---|---|---|---|
| Caller / UI → `SecurityEngine` | Forged `isTunnelControlEndpoint` boolean bypassing Kill Switch | Removed boolean; requires engine-minted, endpoint+port+TTL-scoped `ControlEndpointToken` | `IMPLEMENTED AND VERIFIED` |
| Caller / UI → `SecurityEngine` | Silent weakening of Kill Switch / IPv6 / DNS policy | `detectDowngrades()` rejects with `POLICY_DOWNGRADE_DENIED` unless audited | `IMPLEMENTED AND VERIFIED` |
| Caller / Backend → `TunnelEngine` | Fake `CONNECTED` state without real backend or handshake | Rejects absent backend, rejects simulated backend by default, blocks direct `transition(CONNECTED)`, validates `HandshakeEvidence` | `IMPLEMENTED AND VERIFIED` |
| OS Connectivity → Core | Out-of-order callbacks or premature `ACTIVE` restoration | `NetworkStateEngine` enforces monotonic `callbackSeq` and holds `TRANSITIONING`/`REVALIDATING` until explicit revalidation | `IMPLEMENTED AND VERIFIED` |
| Untrusted JSON → `ServerConfigEngine` | Unsigned/tampered server config, self-asserted `VERIFIED`, nested `__proto__` | Default `requireSignature: true` with WebCrypto Ed25519 + `TrustRootStore`, forces `UNVERIFIED_OFFLINE`, recursive forbidden-key check | `IMPLEMENTED AND VERIFIED` |
| Diagnostics / Errors | Secret leakage (PEM, Bearer, WireGuard base64 keys) or unbounded `knownSecrets` | Bounded FIFO `knownSecrets`, depth/length caps, regex scrubbing | `IMPLEMENTED AND VERIFIED` |
| OS Kernel / Network | Real packet leaks (IPv4/IPv6/DNS) during Always-On VPN / Doze | Requires native WireGuard + Android `VpnService` + `tcpdump`/Wireshark capture | `NOT IMPLEMENTED` / `REQUIRES ANDROID DEVICE TESTING` |

## Residual Risks
- JavaScript garbage collection may retain copies of dev entropy bytes despite `fill(0)`.
- Real Android OS routing behavior and OEM background kill policies are untested.
- No independent external cryptographic or penetration audit has been conducted.
