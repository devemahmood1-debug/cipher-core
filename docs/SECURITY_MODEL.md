# Security Model — AARAG VPN CORE

1. **Secure-by-Default**: `SECURE_DEFAULT_POLICY` enables Kill Switch, Fail-Closed, Full Tunnel, Dual-Stack IPv4+IPv6 protection, DNS-through-tunnel, and network transition blocking.
2. **No Fail-Open**: Any ambiguity, malformed IP, invalid config, tamper signal, TUN loss, or DNS error resolves to `DROP`.
3. **No Custom Cryptography**: WireGuard cryptography is strictly delegated to the future audited native backend behind `TunnelBackendContract`.
4. **Integrity Note**: `computeConfigFingerprint()` currently uses FNV-1a 64-bit strictly for offline accidental-corruption / unit-test tamper detection. Production configuration signing must replace this with cryptographic HMAC-SHA256 or Ed25519 signature verification.
5. **Least Privilege**: `AndroidManifest.xml` forbids cloud backups (`allowBackup="false"`) and requests only VPN/network/foreground permissions.
