# Android Integration — CIPHER-CORE

**Status: `NOT IMPLEMENTED` / `REQUIRES ANDROID DEVICE TESTING`**

## Remediations Applied to Kotlin Boundary Files
- `android/AaragVpnService.kt`:
  - `ACTION_CONNECT` returns `START_NOT_STICKY` and calls `stopTunnelSafely("backend_not_implemented")` instead of misleadingly returning `START_REDELIVER_INTENT`.
  - Uses `AtomicReference<ParcelFileDescriptor?>` and `AtomicLong` generation counter to prevent double-close and `establishBlockingTun()` vs `onRevoke()`/`onDestroy()` races.
  - Configures `Builder.setBlocking(true)` and blackholes `::/0` when IPv4-only.
- `android/NetworkTransitionMonitor.kt`:
  - Removed immediate `Transitioning -> Active` overwrite inside `onAvailable()`.
  - Tracks monotonic `callbackSeq` and `activeNetworkId` to reject out-of-order callbacks.
  - Holds `Transitioning`/`Revalidating` until `confirmBackendRevalidation(networkId, authenticatedHandshakeConfirmed, osValidated)` succeeds.
- `android/KeystoreManager.kt`:
  - Clarified that StrongBox is NOT requested/verified and `setUserAuthenticationRequired(false)` requires review for Always-On background restart trade-offs.
- `android/AndroidManifest.xml` & `android/res/xml/data_extraction_rules.xml`:
  - Fixed dangling `@xml/data_extraction_rules` reference; cloud backup and device transfer explicitly disabled.

## Missing Prerequisites
- Full Android Gradle project, Android SDK compilation, Kotlin unit/instrumented tests, foreground notification implementation, native WireGuard JNI/backend, and physical device testing (Always-On VPN, Lockdown, Doze, Wi-Fi ↔ Cellular handoff).
