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
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * CIPHER-CORE (AARAG lineage) — Android VpnService Architectural Boundary
 *
 * IMPLEMENTATION STATUS: NOT COMPILED / NOT VERIFIED ON ANDROID SDK OR DEVICE.
 * No Gradle build, Android SDK compilation, or physical device test has been
 * executed inside this offline-first workspace.
 *
 * Non-negotiable contracts:
 * - Zero cryptographic logic inside VpnService.
 * - Zero UI logic inside VpnService.
 * - Serialized establish operations via Mutex.
 * - Atomic TUN install/teardown ordering via lifecycleLock + generation counter.
 * - Fail-closed blocking mode configured via Builder.setBlocking(true).
 * - ACTION_CONNECT returns START_NOT_STICKY and fails closed until a verified
 *   native WireGuard backend and foreground notification pipeline exist.
 * - No secret logging.
 */
class AaragVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private val lifecycleLock = Any()
    private val tunRef = AtomicReference<ParcelFileDescriptor?>(null)
    private val sessionGeneration = AtomicLong(0L)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Explicit command routing only; reject unknown or null actions fail-closed.
        val action = intent?.action ?: run {
            stopTunnelSafely("null_action")
            return START_NOT_STICKY
        }
        return when (action) {
            ACTION_DISCONNECT -> {
                stopTunnelSafely("explicit_disconnect")
                START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                // Remediation: Do NOT return START_REDELIVER_INTENT when no TUN or
                // foreground service has been started. Fail closed explicitly.
                stopTunnelSafely("backend_not_implemented")
                START_NOT_STICKY
            }
            else -> {
                stopTunnelSafely("unknown_action")
                START_NOT_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopTunnelSafely("vpn_permission_revoked")
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnelSafely("service_destroyed")
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun stopTunnelSafely(reason: String) {
        // Generation advance and descriptor detachment are one atomic operation.
        // A concurrent establish cannot publish a TUN after teardown linearizes.
        val pfd = synchronized(lifecycleLock) {
            sessionGeneration.incrementAndGet()
            tunRef.getAndSet(null)
        }
        if (pfd != null) {
            try {
                pfd.close()
            } catch (_: Throwable) {
                // Reference is already cleared via getAndSet(null).
                // Emit redacted error counter to diagnostics in native integration phase.
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        @Suppress("UNUSED_VARIABLE")
        val redactedEvent = reason
    }

    suspend fun establishBlockingTun(
        mtu: Int,
        ipv4Address: String,
        ipv6Address: String?,
        dnsResolvers: List<String>,
        allowedAppsExcluded: List<String>,
    ): Result<ParcelFileDescriptor> = lifecycleMutex.withLock {
        val expectedGen = synchronized(lifecycleLock) {
            sessionGeneration.incrementAndGet()
        }
        if (mtu !in 1280..1500) {
            return@withLock Result.failure(IllegalArgumentException("Invalid MTU bounds"))
        }
        if (!isIpv4Literal(ipv4Address)) {
            return@withLock Result.failure(IllegalArgumentException("Invalid IPv4 interface address"))
        }
        if (ipv6Address != null && !isIpv6Literal(ipv6Address)) {
            return@withLock Result.failure(IllegalArgumentException("Invalid IPv6 interface address"))
        }
        if (dnsResolvers.isEmpty() || dnsResolvers.any { !isIpLiteral(it) }) {
            return@withLock Result.failure(IllegalArgumentException("DNS resolvers must be numeric IP literals"))
        }
        val packagePattern = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
        if (allowedAppsExcluded.size != allowedAppsExcluded.toSet().size ||
            allowedAppsExcluded.any { !packagePattern.matches(it) }) {
            return@withLock Result.failure(IllegalArgumentException("Invalid or duplicate excluded application"))
        }
        try {
            val builder = Builder()
                .setSession("CIPHER-CORE")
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

            // Check generation and publish the descriptor under the SAME lock
            // used by stopTunnelSafely(). This closes the old check-then-set race.
            val installResult = synchronized(lifecycleLock) {
                if (sessionGeneration.get() != expectedGen) {
                    false to null
                } else {
                    true to tunRef.getAndSet(pfd)
                }
            }
            if (!installResult.first) {
                runCatching { pfd.close() }
                return@withLock Result.failure(
                    CancellationException("TUN establish superseded by disconnect/revoke")
                )
            }
            installResult.second?.let { previous ->
                runCatching { previous.close() }
            }
            Result.success(pfd)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            stopTunnelSafely("establish_failed")
            Result.failure(t)
        }
    }

    private fun isIpv4Literal(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            if (part.isEmpty() || part.length > 3 || (part.length > 1 && part.startsWith('0'))) {
                false
            } else {
                val octet = part.toIntOrNull()
                octet != null && octet in 0..255
            }
        }
    }

    private fun isIpv6Literal(value: String): Boolean {
        if (!value.contains(':') || value.contains('%') ||
            !Regex("^[0-9A-Fa-f:.]+$").matches(value)) return false
        return runCatching { InetAddress.getByName(value) is Inet6Address }.getOrDefault(false)
    }

    private fun isIpLiteral(value: String): Boolean =
        isIpv4Literal(value) || isIpv6Literal(value)

    companion object {
        const val ACTION_CONNECT = "org.aarag.vpn.action.CONNECT"
        const val ACTION_DISCONNECT = "org.aarag.vpn.action.DISCONNECT"
    }
}
