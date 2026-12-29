# CYBER Android adapter — WireGuard

This is a reusable Android library module, separate from the private CYBER VPN application. It integrates the official `com.wireguard.android:tunnel:1.0.20260102` backend. It does not implement WireGuard cryptography or a custom WireGuard protocol.

## Build

Requirements:
- Android SDK 36
- Java 21
- Gradle 8.14.3
- Android Gradle Plugin 8.13.0
- Kotlin Android plugin 2.2.21

From this directory:

```bash
gradle :cyber-core-android:assembleDebug :cyber-core-android:testDebugUnitTest
```

The module uses minSdk 24 and Java 17 bytecode/desugaring. The upstream AAR contributes its `GoBackend.VpnService` manifest entry; do not declare a duplicate service in the consuming app without checking the merged manifest.

## Kotlin integration

```kotlin
val consentIntent = WireGuardBackendController.prepareVpnPermission(context)
// If non-null, launch it from an Activity and wait for the user's result.

val controller = WireGuardBackendController.create(
    context = context,
    tunnelName = "cyber-main"
)

val configBytes = loadWireGuardProfileFromSecureStorage()
try {
    val snapshot = controller.connect(configBytes).get()
    // snapshot.backendState == UP means the backend/TUN service is up.
    // It does NOT mean the peer handshake has completed.
    val peerEvidence = snapshot.peers
} finally {
    configBytes.fill(0)
}

// Later:
controller.disconnect().get()
controller.shutdown().get()
```

Backend operations are serialized on a private executor and return `CompletableFuture`. Do not block the Android main thread waiting on these futures. State callbacks are delivered from the backend executor; dispatch UI work to the main thread.

## Handshake evidence

The adapter reports per-peer:
- SHA-256 fingerprint of the peer public key;
- `latestHandshakeEpochMillis` from the official WireGuard backend's `Statistics.PeerStats`;
- peer RX/TX byte counters.

Use `WireGuardSnapshot.hasFreshHandshake(peerFingerprint, nowEpochMillis, maxAgeMillis)` with an explicit caller-selected freshness window. The adapter does not invent a default threshold. A peer's timestamp can remain zero until traffic causes a handshake; this controller does not generate synthetic probe traffic.

**Never equate `Tunnel.State.UP` with an authenticated peer or CYBER `CONNECTED`.** The final CYBER state machine still requires its signed native attestation envelope, session/network generation binding, and anti-replay checks. This module does not yet produce that envelope and is not yet wired into `CyberCore.connectWithProtocol()`.

## Data handling

- The controller does not persist profile bytes or log configuration.
- Input bytes are defensively copied and the internal copy is zeroed after parsing; callers must zero their own buffer when finished.
- The parsed WireGuard config (including its private key) remains in memory while the backend is active and is released from this controller on disconnect/shutdown.
- Snapshots expose only a peer-key fingerprint, not the raw peer key or interface private key.
- The controller is terminal after `shutdown()`.

## Current verification boundary

CI builds the Android library and runs JVM unit tests for the upstream config parser boundary and peer-handshake freshness logic. This is not a physical-device test. The following are still pending:
- Android VPN consent and service lifecycle on physical devices;
- actual WireGuard server interoperability and peer handshake;
- network handoff and reconnect;
- IPv4/IPv6 route and DNS leak tests;
- Kill Switch behavior;
- signed native attestation integration with CYBER Core.

No production support claim should be made until those gates pass.
