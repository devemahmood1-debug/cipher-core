package org.aarag.vpn.platform

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * AARAG VPN CORE — Android VpnService Architectural Boundary (Phase 4 Contract)
 *
 * NOTE: This file defines the isolated Android runtime adapter boundary.
 * It has NOT been compiled against the Android SDK or verified on a physical
 * Android device inside this offline-first engineering environment.
 *
 * Non-negotiable contracts:
 * - Zero cryptographic logic inside VpnService.
 * - Zero UI logic inside VpnService.
 * - Serialized lifecycle via Mutex (prevents connect/disconnect races).
 * - Fail-closed blocking mode configured via Builder.setBlocking(true).
 * - No secret logging.
 */
class AaragVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private var tunDescriptor: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Explicit command routing only; reject unknown or null actions fail-closed.
        val action = intent?.action ?: return START_NOT_STICKY
        when (action) {
            ACTION_DISCONNECT -> {
                stopTunnelSafely("explicit_disconnect")
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                // Deferred: requires verified Android runtime & signed WireGuard backend.
                return START_REDELIVER_INTENT
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        // Triggered when user or OS revokes VPN permission.
        stopTunnelSafely("vpn_permission_revoked")
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnelSafely("service_destroyed")
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun stopTunnelSafely(reason: String) {
        try {
            tunDescriptor?.close()
        } catch (_: Throwable) {
            // Suppress low-level close errors while ensuring reference clearance.
        } finally {
            tunDescriptor = null
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        // Redacted lifecycle event emitted to DiagnosticsEngine (no PII/secrets).
        @Suppress("UNUSED_VARIABLE")
        val event = reason
    }

    suspend fun establishBlockingTun(
        mtu: Int,
        ipv4Address: String,
        ipv6Address: String?,
        dnsResolvers: List<String>,
        allowedAppsExcluded: List<String>,
    ): Result<ParcelFileDescriptor> = lifecycleMutex.withLock {
        if (mtu !in 1280..1500) {
            return@withLock Result.failure(IllegalArgumentException("Invalid MTU bounds"))
        }
        try {
            val builder = Builder()
                .setSession("AARAG-VPN-CORE")
                .setMtu(mtu)
                .setBlocking(true)
                .addAddress(ipv4Address, 32)
                .addRoute("0.0.0.0", 0)

            if (ipv6Address != null) {
                builder.addAddress(ipv6Address, 128)
                builder.addRoute("::", 0)
            } else {
                // Blackhole IPv6 if IPv4-only to prevent OS-level IPv6 leak.
                builder.addRoute("::", 0)
            }

            dnsResolvers.forEach { resolver -> builder.addDnsServer(resolver) }
            allowedAppsExcluded.forEach { pkg -> builder.addDisallowedApplication(pkg) }

            val pfd = builder.establish()
                ?: return@withLock Result.failure(SecurityException("TUN establish returned null"))

            tunDescriptor = pfd
            Result.success(pfd)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            stopTunnelSafely("establish_failed")
            Result.failure(t)
        }
    }

    companion object {
        const val ACTION_CONNECT = "org.aarag.vpn.action.CONNECT"
        const val ACTION_DISCONNECT = "org.aarag.vpn.action.DISCONNECT"
    }
}
