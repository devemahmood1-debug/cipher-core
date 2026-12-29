# Limitations & Honest Blockers — CIPHER-CORE

1. **No Live VPN Connectivity**: Zero real servers, UDP sockets, external endpoints, or encrypted VPN tunnels exist in this workspace.
2. **No Native WireGuard Backend**: `WireGuardProtocolAdapter` returns `BACKEND_NOT_IMPLEMENTED` on all execution/session calls.
3. **No Android SDK / Gradle Project / Physical Device**: Kotlin files in `android/` have not been compiled or executed on Android hardware.
4. **JavaScript Memory Limits**: `Uint8Array.fill(0)` cannot guarantee physical erasure against GC compaction or JIT copies. Production keys fail closed (`CRYPTO_UNAVAILABLE`).
5. **WebCrypto Ed25519 Runtime Variance**: Verified on Node v22.24.0; older browsers without Ed25519 in WebCrypto fail closed cleanly with `CRYPTO_UNAVAILABLE`.
6. **Package Manager Peer Dependency Conflict**: Workspace uses `bun.lock` (`bun audit`: 0 vulnerabilities across 261 packages). Running `npm install --package-lock-only` fails due to starter-template `esbuild@^0.25.0` vs `vite@8.4.6` `peerOptional esbuild@^0.27.0 || ^0.28.0`; CI uses `bun install --frozen-lockfile --ignore-scripts` to match the repository's actual lockfile.
7. **No Git Push From Workspace**: `/app/applet` has no `.git` repository or remote credentials for `github.com/devemahmood1-debug/cipher-core`. Changes must be pushed via the platform's GitHub sync UI.
8. **No Independent External Security Audit**: External cryptographic review, penetration testing, and packet capture (`tcpdump`/`Wireshark`) remain mandatory before any production claim.
