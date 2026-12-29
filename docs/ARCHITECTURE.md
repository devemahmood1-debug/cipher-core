# Architecture — CIPHER-CORE

## Layer Separation
1. **Application Layer (`src/`)**: React workbench UI for inspection and interactive offline testing. Zero cryptographic primitives or policy enforcement logic live here.
2. **Core Engine (`core/`)**: Pure TypeScript, zero network calls, zero Android SDK imports, zero Google AI runtime dependencies.
   - `core/errors.ts`: Typed `CoreError` / `Result<T>` and depth/length-bounded secret redactor.
   - `core/crypto/`: Standard WebCrypto SHA-256 + Ed25519 helpers and deterministic JSON canonicalization.
   - `core/network/`: `NetworkStateEngine` enforcing fail-closed transitions and explicit backend revalidation.
   - `core/tunnel/`: 9-state FSM requiring explicit backend driver and validated `HandshakeEvidence`.
   - `core/security/`: Default-deny policy evaluator with `ControlEndpointToken` and anti-downgrade guard.
   - `core/routing/`: Exact `BigInt` IPv4/IPv6 CIDR parser, overlap/loop detection, and stack blackholing.
   - `core/dns/`: Fail-closed DNS validation with SHA-256 integrity digests.
   - `core/keys/`: Honest JS dev key slots (`publicKeyBase64: null`) and fail-closed production key rejection.
   - `core/server/`: `TrustRootStore` + Ed25519-verified config importer with recursive prototype-key blocking.
   - `core/connection/`: Bounded exponential backoff coordinator coupled to `NetworkStateEngine`.
   - `core/resources/`: Bounded active/history resource tracker with disposal and captured cleanup failures.
   - `core/diagnostics/`: Bounded ring-buffer redacted logger (`schemaVersion: '2.0.0'`).
3. **Platform Abstraction Layer (`platform/`)**: Interfaces isolating Core from Android runtime + explicit `SIMULATED_OFFLINE` test driver.
4. **Protocol Boundary (`protocol/`)**: WireGuard schema/MTU validator and unimplemented backend contract (`BACKEND_NOT_IMPLEMENTED`).
5. **Android Boundary (`android/`)**: Uncompiled Kotlin contracts prepared for future Android SDK integration.

## Control Plane vs Data Plane
- **Control Plane** (lifecycle, policy, server trust, key handles, diagnostics) is strictly isolated inside `core/`.
- **Data Plane** (actual packet encryption, UDP transport, kernel TUN forwarding) is **NOT IMPLEMENTED** in this offline workspace.
