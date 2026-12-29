# Security Policy — CIPHER-CORE

**Project Classification**: Offline-First VPN Core Architecture (NOT a production VPN application).

## Non-Negotiable Guarantees Enforced in Code
1. **Fail-Closed Default**: `SecurityEngine` drops all outbound modeled packets when tunnel state != `CONNECTED`, TUN is down, DNS is unhealthy, routes are unhealthy, tampering is flagged, context is missing, protocol is unsupported, or network is transitioning/revalidating.
2. **No Caller Bypass**: Caller booleans cannot bypass policy; control-plane egress requires an engine-minted, endpoint+port+TTL-scoped `ControlEndpointToken`.
3. **Anti-Downgrade Policy Guard**: Weakening active protections in `SecurityEngine.updatePolicy()` fails with `POLICY_DOWNGRADE_DENIED` unless explicitly authorized and logged.
4. **No Fake Connections**: `TunnelEngine.connect()` rejects absent backends (`BACKEND_NOT_IMPLEMENTED`), rejects simulated backends by default (`SIMULATION_REJECTED`), and forbids direct `transition(CONNECTED)` (`HANDSHAKE_UNVERIFIED`).
5. **Standard WebCrypto Only**: Server authenticity verification uses Ed25519 against an explicit `TrustRootStore` (no hardcoded trust roots, no FNV-1a authenticity claims). Integrity digests use SHA-256.
6. **Zero Secret Logging**: `DiagnosticsEngine` enforces bounded secret redaction (`knownSecrets <= 1024`) plus regex scrubbing for PEM private keys, Bearer tokens, and standalone 44-char WireGuard base64 keys.

## Explicit Non-Claims
- This repository does NOT provide real OS-level packet interception or VPN encryption.
- JavaScript memory zeroization (`Uint8Array.fill(0)`) is best-effort only.
- Production WireGuard cryptography (`Noise_IKpsk2`, Curve25519, ChaCha20-Poly1305) is NOT implemented here.

## Reporting Vulnerabilities
Do not open public issues with sensitive exploit details or credentials. Report security findings privately through the repository maintainer's private channel on GitHub.
