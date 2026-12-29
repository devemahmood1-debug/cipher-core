# Android Platform Boundary (`/android/`)

These Kotlin files define the **Phase 4 Android Integration Boundary** for AARAG VPN CORE:

- `AndroidManifest.xml` — Least-privilege permissions, `allowBackup="false"`, `BIND_VPN_SERVICE`, `SUPPORTS_ALWAYS_ON`.
- `AaragVpnService.kt` — Serialized `VpnService` lifecycle boundary using `Mutex`, `setBlocking(true)` fail-closed TUN setup, IPv6 blackhole on IPv4-only profiles, and deterministic cleanup in `onRevoke()` / `onDestroy()`.
- `KeystoreManager.kt` — Hardware-backed Android Keystore boundary (AES-256-GCM master key wrapper; no plaintext key storage or logging).
- `NetworkTransitionMonitor.kt` — `ConnectivityManager.NetworkCallback` boundary with explicit `Transitioning` fail-closed state between Wi-Fi and Cellular handovers.

## Verification Status (Honest Reporting)
- **NOT compiled with Gradle / Android SDK** in this web/Node.js workspace.
- **NOT tested on a physical Android device or emulator**.
- Permission denial, Doze/battery optimization, process recreation, Always-On VPN lockdown, and real packet capture (`tcpdump` / Wireshark) remain **pending Android device verification**.
