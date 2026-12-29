# Android Integration Boundary

**Status: `NOT IMPLEMENTED` / `REQUIRES ANDROID DEVICE TESTING`**

The files in `/android/` define the intended platform boundary for integrating `CIPHER-CORE` with Android's `VpnService`, `ConnectivityManager`, and `Keystore`.

## What Is Present
- `AaragVpnService.kt`: Architectural boundary enforcing `START_NOT_STICKY` fail-closed command handling, `Mutex` + `AtomicReference` + generation-guarded teardown, `setBlocking(true)`, and IPv6 blackhole route when IPv4-only.
- `NetworkTransitionMonitor.kt`: Fail-closed transition monitor that holds `Transitioning`/`Revalidating` until explicit backend revalidation succeeds on the matching active network handle (monotonic callback ordering).
- `KeystoreManager.kt`: Hardware Keystore boundary contract (not verified).
- `AndroidManifest.xml` & `res/xml/data_extraction_rules.xml`: Least-privilege manifest with backups and device transfer disabled.

## What Is NOT Present / NOT Verified
- No Android Gradle project (`build.gradle.kts`, `settings.gradle.kts`, `gradlew`).
- No compilation against Android SDK / Kotlin compiler in this workspace.
- No foreground notification channel implementation.
- No native WireGuard JNI / Go / Rust backend linked.
- No Always-On VPN / Lockdown verification on physical Android hardware.
- No battery/Doze/background kill or Wi-Fi ↔ Cellular handoff measurements on real devices.
