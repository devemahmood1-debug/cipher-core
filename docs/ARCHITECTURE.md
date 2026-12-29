# AARAG VPN CORE — Architecture

## 1. Purpose & Phase Scope
AARAG VPN CORE is an independent, offline-first VPN core architecture designed with strict separation between Control Plane, Data Plane, Platform Runtime, and Presentation UI.

**Current Phase**: Local Core Architecture, Validation Contracts, and Offline Verification ONLY.
No external servers, no real network handshakes, no cloud APIs, no paid infrastructure.

## 2. Layered Architecture
1. **Application Layer (`/src/`)**: Interactive engineering workbench for inspecting and exercising the real Core Engine modules locally. Zero cryptographic or policy enforcement logic lives in UI components.
2. **Core Engine (`/core/`)**: Pure TypeScript modules with zero platform dependencies:
   - `tunnel/` — Formal 8-state Finite State Machine (`DISCONNECTED`, `INITIALIZING`, `CONNECTING`, `CONNECTED`, `DEGRADED`, `RECONNECTING`, `STOPPING`, `FAILED`).
   - `security/` — Fail-closed Kill Switch policy evaluator (`SEC-001` through `SEC-018`).
   - `routing/` — Exact BigInt IPv4/IPv6 CIDR parser, overlap/conflict/loop detector, Full Tunnel default, Split Tunneling.
   - `dns/` — Resolver validation, tamper detection, strict fail-closed query handling.
   - `keys/` — Opaque key handle lifecycle, CSPRNG generation boundary, rotation, revocation, zeroization.
   - `connection/` — Bounded exponential backoff with jitter, network switch handling, sleep/resume.
   - `server/` — Offline schema validation, integrity fingerprinting, duplicate detection.
   - `policy/` — Secure-by-default immutable policy model.
   - `resources/` — Tracked LIFO resource cleanup and leak assertion engine.
   - `diagnostics/` — Bounded local ring-buffer logger with mandatory secret scrubbing.
3. **Platform Abstraction Layer (`/platform/`)**: Contracts for TUN, Network callbacks, SecureStorage, and Foreground Service, plus `OfflinePlatformAdapter`.
4. **Protocol Layer (`/protocol/`)**: `WireGuardProtocolAdapter` contract boundary (validation, MTU framing overhead, opaque private key handle enforcement). Zero custom crypto.
5. **Android Boundary (`/android/`)**: Least-privilege Kotlin architectural contracts (`AaragVpnService.kt`, `KeystoreManager.kt`, `NetworkTransitionMonitor.kt`, `AndroidManifest.xml`). Pending Android SDK compilation and physical device testing.
