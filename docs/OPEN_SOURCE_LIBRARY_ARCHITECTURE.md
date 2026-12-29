# CYBER Public Core Library Architecture

## Product boundary

CYBER has two deliverables with different distribution and trust boundaries:

1. **CYBER Core** — public, reusable, versioned library. It contains platform-neutral orchestration, typed contracts, policy evaluation, lifecycle coordination, configuration validation, and adapter registration.
2. **CYBER Android App** — private application maintained in a separate private repository. It owns the UI, branding, navigation, server catalog, app preferences, account/sync features if any, and app-specific UX.

The public repository must never contain private app credentials, signing material, private server inventory, or app-only business logic. A separate private repository is the preferred distribution boundary; do not rely only on build flags to hide private source.

## Core responsibilities

- Normalize connection lifecycle and typed outcomes.
- Validate protocol-neutral connection intents and policy inputs.
- Enforce fail-closed state transitions and cancellation semantics.
- Coordinate protocol, transport, and platform adapters without implementing OS networking itself.
- Expose diagnostics with redaction and bounded resource use.
- Define capability discovery so callers can tell implemented, unavailable, and unsupported features apart.
- Provide deterministic offline tests and adapter conformance tests.

## Explicit non-responsibilities

- No custom VPN cryptographic protocol or parallel encryption layer.
- No reimplementation of WireGuard, IPsec, or OpenVPN cryptography.
- No Android VpnService, TUN descriptor, socket protection, OS route installation, or Android Keystore implementation inside the platform-neutral core.
- No promise that a protocol or transport works merely because its type exists.
- No React, browser, DOM, or UI dependency in the published core package.

## Layering

```text
Private Android application
  ├─ UI / navigation / branding / app preferences
  ├─ private server catalog and app-specific UX
  └─ Android integration composition root
       ├─ Android Platform Adapter (VpnService, TUN, routes, DNS, sockets)
       ├─ Protocol Adapter (WireGuard / OpenVPN / IKEv2)
       └─ Transport / encapsulation adapter (UDP / TCP / TLS / WebSocket / WSTunnel)
                    │
                    ▼
             CYBER Core Library
       lifecycle / policy / orchestration / contracts
```

The arrows represent dependency direction: adapters implement contracts owned by the core. The core must not import Android, React, a specific native VPN implementation, or app-specific code.

## Protocol, transport, and encapsulation are separate axes

- **Protocol engines:** WireGuard, OpenVPN, IKEv2/IPsec.
- **Transports:** UDP, TCP, and protocol-specific stream/datagram channels.
- **Encapsulation or proxy layers:** WSTunnel, WebSocket, TLS, HTTP/2 where technically compatible.

A transport must declare compatibility with a protocol engine. For example, the standard WireGuard protocol uses UDP. It does not natively become TCP or WebSocket; any wrapping must be an explicitly separate, compatible encapsulation component and must not be presented as native WireGuard transport.

## Adapter contract requirements

Every adapter must expose:
- stable adapter ID and semantic version;
- protocol/transport/encapsulation identity and compatibility declarations;
- capabilities and implementation status;
- strict config validation;
- prepare/connect/handshake-or-session-verification/disconnect lifecycle;
- cancellation and timeout behavior;
- typed errors;
- resource ownership and deterministic teardown;
- conformance tests.

Only a trusted native backend may provide evidence that can move a production session to CONNECTED. A JavaScript object, plugin declaration, Boolean, or self-asserted status string is not trusted attestation.

## Public package distribution gate

The current repository is **not yet a distributable CYBER Core package**. Before publishing:
1. Extract the platform-neutral core into a self-contained package directory with no workbench/runtime imports.
2. Define package exports, ESM/CJS policy (prefer ESM initially), type declarations, supported Node/browser runtimes, and a lockfile-backed build.
3. Ensure package tarball contains all runtime files and excludes workbench, secrets, Android app code, and development-only assets.
4. Verify installation from a clean external consumer project using both a Git URL and a versioned registry package.
5. Add API compatibility tests and release automation.
6. Publish only after all package and adapter acceptance gates pass.

Do not set `private: false`, invent a package name, or claim npm install support until the package layout and clean-consumer test are complete.

## Current implementation truth

The existing root repository still combines core source and a React/Vite engineering workbench. The current WireGuard adapter is config validation only and returns BACKEND_NOT_IMPLEMENTED for execution. Android Kotlin files are architectural boundaries and are not an assembled or device-tested Android VPN app. See IMPLEMENTATION_STATUS.md and LIMITATIONS.md.

## Migration sequence

1. Preserve the existing hardened core and its passing offline checks.
2. Extract a framework-independent package without changing security semantics.
3. Introduce the protocol/transport adapter registry and compatibility validation.
4. Add protocol adapters one at a time using maintained implementations.
5. Build the private Android app and native platform adapter in a separate private repository.
6. Verify real connection, handoff, Kill Switch, DNS, IPv4/IPv6 behavior on physical devices before production claims.
