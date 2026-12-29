# WireGuard Integration — CIPHER-CORE

**Status: `NOT IMPLEMENTED`**

## What Exists in `protocol/index.ts`
- `WireGuardProtocolAdapter` validates configuration schemas offline:
  - Rejects raw 44-char base64 keys placed into `privateKeyHandleId`.
  - Validates interface addresses, DNS resolver IPs, MTU bounds (`1280..1500`), peer endpoint syntax, `allowedIps`, peer public key canonical base64 + low-order Curve25519 points, and keepalive bounds (`0..600`).
- `validatePacketMtu()` computes exact WireGuard outer framing overhead (`60` bytes IPv4, `80` bytes IPv6).

## What Explicitly Fails Closed
- `prepare()`, `connect()`, `verifyHandshake()`, and `prepareSession()` all return `CoreErrorCode.BACKEND_NOT_IMPLEMENTED`.
- `getHandshakeState()` returns `{ state: 'UNIMPLEMENTED', implementationStatus: 'NOT_IMPLEMENTED' }`.
- No fake sessions, fake RX/TX counters, or custom WireGuard cryptography exist.

## Future Integration Requirements
1. Embed an audited native WireGuard implementation (e.g., `wireguard-android` / Go `wireguard-go` or Rust `boringtun`) behind `TunnelBackendContract`.
2. Derive X25519 public keys natively and keep private keys inside hardware Keystore / native memory.
3. Produce verifiable cryptographic handshake attestation from the native backend. A JavaScript object containing `authenticated: true` is NOT sufficient proof by itself.
4. Bind the attestation to the exact backend session, peer public-key fingerprint, and current underlying network identity.
5. Keep the control-plane socket exception private to the native backend. Do not restore a public JavaScript token-minting API or caller-supplied authorization Boolean.
6. Provide a trusted network-revalidation contract; do not expose any public method that promotes a network to `ACTIVE` from a Boolean supplied by UI/application code.
