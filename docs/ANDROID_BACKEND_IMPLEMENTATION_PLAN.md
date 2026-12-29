# CYBER Android backend implementation plan

This document records implementation choices based on the upstream projects and Android APIs linked below. It is a design/selection record, not a claim that any backend is already integrated.

## Product boundaries

- `packages/cyber-core` remains platform-neutral TypeScript. It owns policy, lifecycle coordination, routing/DNS planning, adapter compatibility, and diagnostics.
- Android protocol engines and OS integration belong in a reusable Android adapter layer, not in the core package.
- The branded VPN application, UI, server catalogue, private endpoints, app preferences, and signing material remain in a separate private application repository.
- The Android adapter is responsible for native session lifecycle and evidence. A JavaScript plugin must never be allowed to assert that a real tunnel is connected.

## Backend decisions

| Requested mode | Correct category | Recommended implementation path | Current status |
|---|---|---|---|
| WireGuard | VPN protocol | Official WireGuard Android `tunnel` library from Maven Central, using its maintained userspace backend and Android VpnService integration. Do not implement WireGuard crypto or packet engine in CYBER. | Not integrated |
| IKEv2/IPsec | VPN protocol suite | Prefer Android `VpnManager` with `Ikev2VpnProfile` on API 30+ where platform support meets requirements. Let Android own IKE/IPsec negotiation and data plane. | Not integrated |
| OpenVPN | VPN protocol | Official OpenVPN 3 Core (C++), with its supported Android/JNI/SWIG integration path and a platform TUN builder. Do not implement OpenVPN crypto or TLS. | Not integrated |
| UDP | Transport | Native datagram transport only where the selected protocol supports it. WireGuard uses UDP; OpenVPN supports UDP mode. | Metadata only |
| TCP | Transport | Native stream transport for engines that support it, notably OpenVPN TCP mode. It is not a native WireGuard transport. | Metadata only |
| WSTunnel | Encapsulation / proxy transport | Use the upstream Rust WSTunnel implementation as a separately versioned component. First prove an Android JNI/library integration; do not assume the CLI binary is a safe in-app sidecar. | Metadata only |
| WebSocket / TLS / HTTP/2 | Transport/encapsulation layers | Compose only through an implementation that declares and tests the exact stack. Do not treat these as VPN protocols or as interchangeable layers. | Metadata only |

## Protocol-specific constraints

### WireGuard

- Use the official `com.wireguard.android:tunnel` artifact and upstream API.
- Pin an exact verified artifact version and checksum in the Android adapter build; do not use a floating version.
- Keep WireGuard's native UDP behavior. To carry it through WSTunnel, the outer TCP/WebSocket path must be a distinct encapsulation layer.
- The native adapter must own the WireGuard tunnel lifecycle and expose verifiable handshake/session evidence to the trusted Android boundary. Current upstream source exposes `Statistics.PeerStats.latestHandshakeEpochMillis` via `Statistics.peer(Peer.Key)`; `GoBackend` parses the corresponding WireGuard UAPI fields. The published Javadocs appear incomplete, so the exact pinned Maven artifact must be compiled and tested for this API before integration. `Tunnel.State.UP` alone is not handshake proof.

Upstream: [WireGuard Android](https://github.com/WireGuard/wireguard-android).

### IKEv2/IPsec

- Android exposes `VpnManager` and `Ikev2VpnProfile` for platform-managed IKEv2/IPsec profiles from API 30.
- This is a different integration model from a custom `VpnService` TUN. Do not pretend both engines share an identical low-level driver.
- CYBER should orchestrate profile validation, lifecycle, policy intent, and status; Android owns the native IKE/IPsec session.
- Do not add a custom IKEv2 or IPsec cryptographic implementation merely to make the APIs look uniform.

References: [VpnManager](https://developer.android.com/reference/android/net/VpnManager), [Ikev2VpnProfile](https://developer.android.com/reference/android/net/Ikev2VpnProfile).

### OpenVPN

- Use the upstream OpenVPN 3 Core rather than writing another OpenVPN implementation.
- Its transport selection is protocol-specific; UDP and TCP are distinct OpenVPN modes.
- Android integration requires native C++/JNI and `TunBuilderBase` lifecycle work. The TypeScript core must not pretend that a JS adapter alone provides this data plane.
- **License gate:** upstream states OpenVPN 3 is distributed under AGPL-3.0 or MPL-2.0 (with an OpenSSL linking exception). A private-source Android app must not assume it can bundle the core without obligations. Select the applicable license path, review all linked dependencies, and complete a compliance review before integration or binary distribution.

Upstream: [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3), [OpenVPN 3 license](https://github.com/OpenVPN/openvpn3/blob/master/LICENSE.md), [TunBuilderBase](https://github.com/OpenVPN/openvpn3/blob/master/openvpn/tun/builder/base.hpp).

### WSTunnel

- WSTunnel is not a VPN protocol and does not replace WireGuard encryption. It is an encapsulation/forwarding layer for traffic that is already protected by the VPN protocol.
- The upstream project has a Rust library crate as well as a CLI. The existence of an Android CLI binary does not prove that running a child process inside a production Android app is safe or reliable.
- The upstream project is BSD-3-Clause and its workspace contains a Rust crate and CLI, but it does not provide a stable Android AAR/JNI contract. Upstream discussion has described embedding as requiring refactoring; later discussion points to library entrypoints, so the exact current API must be verified against a pinned release rather than assumed.
- A reported Android binary issue in an upstream release involved an uninitialized Android NDK context. This is not proof that every release fails, but it makes an Android device proof-of-concept mandatory before choosing this implementation.
- Preferred investigation path: a small Rust/JNI proof-of-concept against a pinned upstream commit, with explicit Android context initialization, start/stop, cancellation, bounded buffers, and descriptor ownership. Do not rely on executing a CLI sidecar as the production design.
- Upstream documentation warns against relying on its shared embedded self-signed certificate. Production configuration must use an explicitly managed server trust root and verify the peer certificate.
- A WireGuard-over-WSTunnel profile must route the WSTunnel server endpoint outside the VPN to prevent a routing loop, protect/bind its control socket to the intended underlying network, and validate MTU/fragmentation behavior.

Upstream: [WSTunnel](https://github.com/erebe/wstunnel), [WSTunnel documentation](https://wstunnel.com/docs/), [upstream embedding discussion](https://github.com/erebe/wstunnel/discussions/353), [reported Android context issue](https://github.com/erebe/wstunnel/issues/501).

## Android application shell

Recommended default for the private app: a small Capacitor Android shell with a vanilla HTML/CSS/TypeScript UI, because CYBER Core is already TypeScript and the app needs a Kotlin native bridge for VPN services. The public core must remain independent of Capacitor and UI frameworks. This is a recommended direction, not an already-created app.

The native bridge must:
- own Android permission and VPN service/profile lifecycle;
- bind/protect control-plane sockets and underlying network selection;
- own TUN descriptors and deterministic teardown where a VpnService engine is used;
- expose typed events and evidence, never a caller-provided `connected: true` Boolean;
- reject stale callbacks using a monotonically increasing network/session generation;
- keep private server profiles and signing configuration out of the public repository.

## Required proof-of-concept sequence

1. Build a minimal Android Gradle library module for the platform adapter, separate from the private UI app.
2. Integrate the official WireGuard tunnel artifact and verify create/start/handshake/stop/teardown on a physical Android device.
3. Prove the native attestation bridge: a JS caller cannot forge a connected state, stale evidence is rejected, and a disconnected/replaced session invalidates prior evidence.
4. Integrate Android `VpnManager` IKEv2 profile lifecycle on API 30+ and test platform permission/revocation paths.
5. Integrate OpenVPN 3 Core via its official native bindings and run UDP/TCP interoperability tests.
6. Prototype WSTunnel as a Rust/JNI component; validate certificate verification, server authentication, route bypass, MTU, reconnect, cancellation, and resource cleanup.
7. Only then add `IMPLEMENTED_AND_TESTED` capability declarations for each proven combination.

## Release gates

No protocol or transport is advertised as supported until all applicable gates pass:

- upstream dependency/version/license review and SBOM entry;
- deterministic configuration validation and malformed-input tests;
- real native session/handshake verification;
- connect, reconnect, network handoff, cancellation, and teardown tests;
- IPv4/IPv6 route and DNS leak validation;
- Kill Switch behavior under backend crash and permission revocation;
- physical-device tests across supported Android versions;
- no secrets, private endpoints, or app signing material in public source.

## Explicit non-claims

The repository now contains an isolated Android Gradle library module at `android-adapters/cyber-core-android` using the official WireGuard tunnel AAR. It exposes backend state and per-peer handshake timestamps but is not yet wired into `CyberCore` because the signed native attestation bridge is still pending. There is no OpenVPN/IKEv2 engine, no live TCP/WSTunnel implementation, and no physical-device leak-test evidence.
