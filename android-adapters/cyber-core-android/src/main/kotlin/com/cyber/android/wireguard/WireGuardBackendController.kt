package com.cyber.android.wireguard

import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.wireguard.android.backend.Backend
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.crypto.Key
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Per-peer statistics returned by the official WireGuard backend.
 *
 * A non-zero latestHandshakeEpochMillis is native peer-handshake evidence.
 * It is not, by itself, a complete CYBER native attestation envelope.
 */
data class WireGuardPeerSnapshot(
    val peerFingerprintSha256: String,
    val latestHandshakeEpochMillis: Long,
    val rxBytes: Long,
    val txBytes: Long
)

/**
 * Native backend state and per-peer statistics.
 *
 * backendState == UP means the Android VPN service/TUN backend is up. It does
 * not mean that a peer handshake has completed. Check the per-peer handshake
 * timestamp separately and bind it to the active CYBER session generation.
 */
data class WireGuardSnapshot(
    val tunnelName: String,
    val backendState: Tunnel.State,
    val backendVersion: String,
    val peers: List<WireGuardPeerSnapshot>
) {
    fun hasFreshHandshake(
        peerFingerprintSha256: String,
        nowEpochMillis: Long,
        maxAgeMillis: Long
    ): Boolean {
        if (maxAgeMillis <= 0L || nowEpochMillis < 0L) return false
        val timestamp = peers.firstOrNull {
            it.peerFingerprintSha256 == peerFingerprintSha256
        }?.latestHandshakeEpochMillis ?: return false
        return timestamp > 0L &&
            timestamp <= nowEpochMillis &&
            nowEpochMillis - timestamp <= maxAgeMillis
    }
}

/**
 * Reusable Android controller backed by the official WireGuard GoBackend.
 *
 * All blocking backend calls are serialized on one private executor. The
 * controller never persists profile bytes and never logs configuration data.
 * The caller remains responsible for obtaining VPN consent via
 * [prepareVpnPermission] before calling [connect].
 */
class WireGuardBackendController private constructor(
    private val backend: Backend,
    private val tunnel: Tunnel,
    private val executor: ExecutorService
) {
    private val closed = AtomicBoolean(false)
    private val currentConfig = AtomicReference<Config?>(null)

    @Volatile
    private var shutdownFuture: CompletableFuture<Void>? = null

    companion object {
        private const val MAX_CONFIG_BYTES = 256 * 1024

        /**
         * Returns the Android consent Intent, or null if VPN consent is already granted.
         * The host Activity must launch a non-null Intent and wait for its result.
         */
        @JvmStatic
        fun prepareVpnPermission(context: Context): Intent? = VpnService.prepare(context)

        /**
         * Creates a controller using the official userspace GoBackend.
         * The upstream AAR contributes its GoBackend.VpnService manifest entry.
         */
        @JvmStatic
        @JvmOverloads
        fun create(
            context: Context,
            tunnelName: String,
            stateListener: ((Tunnel.State) -> Unit)? = null
        ): WireGuardBackendController {
            require(!Tunnel.isNameInvalid(tunnelName)) { "Invalid WireGuard tunnel name." }
            val appContext = context.applicationContext
            val tunnel = CallbackTunnel(tunnelName, stateListener)
            return WireGuardBackendController(
                GoBackend(appContext),
                tunnel,
                Executors.newSingleThreadExecutor()
            )
        }
    }

    /**
     * Parses and starts a WireGuard profile. The byte array is defensively copied
     * and the internal copy is zeroed after parsing. The caller should also zero
     * its original buffer when it no longer needs it.
     *
     * The returned snapshot reports backend state and per-peer handshake data;
     * it does not claim CYBER's overall tunnel state is CONNECTED.
     */
    fun connect(configUtf8: ByteArray): CompletableFuture<WireGuardSnapshot> {
        if (closed.get()) return failedFuture(IllegalStateException("WireGuard controller is shut down."))
        val configCopy = configUtf8.copyOf()
        if (configCopy.isEmpty() || configCopy.size > MAX_CONFIG_BYTES) {
            configCopy.fill(0)
            return failedFuture(IllegalArgumentException("WireGuard configuration size is invalid."))
        }

        return try {
            CompletableFuture.supplyAsync({
                try {
                    ensureOpen()
                    val parsed = ByteArrayInputStream(configCopy).use { Config.parse(it) }
                    require(parsed.peers.isNotEmpty()) { "WireGuard configuration must contain at least one peer." }

                    val newState = backend.setState(tunnel, Tunnel.State.UP, parsed)
                    check(newState == Tunnel.State.UP) { "WireGuard backend did not enter UP state." }
                    currentConfig.set(parsed)
                    snapshotInternal()
                } finally {
                    configCopy.fill(0)
                }
            }, executor)
        } catch (error: RejectedExecutionException) {
            configCopy.fill(0)
            failedFuture(error)
        }
    }

    fun disconnect(): CompletableFuture<WireGuardSnapshot> = submit {
        ensureOpen()
        backend.setState(tunnel, Tunnel.State.DOWN, null)
        currentConfig.set(null)
        snapshotInternal()
    }

    fun snapshot(): CompletableFuture<WireGuardSnapshot> = submit {
        ensureOpen()
        snapshotInternal()
    }

    /**
     * Terminal, idempotent shutdown. No further connect/snapshot/disconnect
     * calls are accepted after shutdown begins.
     */
    @Synchronized
    fun shutdown(): CompletableFuture<Void> {
        shutdownFuture?.let { return it }
        if (!closed.compareAndSet(false, true)) {
            return CompletableFuture.completedFuture(null)
        }

        val future = try {
            CompletableFuture.runAsync({
                backend.setState(tunnel, Tunnel.State.DOWN, null)
                currentConfig.set(null)
            }, executor)
        } catch (error: RejectedExecutionException) {
            failedFuture<Void>(error)
        }
        shutdownFuture = future
        future.whenComplete { _, _ -> executor.shutdown() }
        return future
    }

    private fun submit(operation: () -> WireGuardSnapshot): CompletableFuture<WireGuardSnapshot> {
        if (closed.get()) return failedFuture(IllegalStateException("WireGuard controller is shut down."))
        return try {
            CompletableFuture.supplyAsync({
                ensureOpen()
                operation()
            }, executor)
        } catch (error: RejectedExecutionException) {
            failedFuture(error)
        }
    }

    private fun snapshotInternal(): WireGuardSnapshot {
        val state = backend.getState(tunnel)
        val activeConfig = currentConfig.get()
        val peers = if (state == Tunnel.State.UP && activeConfig != null) {
            val statistics = backend.getStatistics(tunnel)
            activeConfig.peers.map { peer ->
                val peerStats = statistics.peer(peer.publicKey)
                WireGuardPeerSnapshot(
                    peerFingerprintSha256 = sha256Hex(peer.publicKey),
                    latestHandshakeEpochMillis = peerStats?.latestHandshakeEpochMillis() ?: 0L,
                    rxBytes = peerStats?.rxBytes() ?: 0L,
                    txBytes = peerStats?.txBytes() ?: 0L
                )
            }
        } else {
            emptyList()
        }

        return WireGuardSnapshot(
            tunnelName = tunnel.name,
            backendState = state,
            backendVersion = backend.version,
            peers = peers
        )
    }

    private fun ensureOpen() {
        check(!closed.get()) { "WireGuard controller is shut down." }
    }

    private fun sha256Hex(key: Key): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(key.bytes)
        val hex = "0123456789abcdef"
        return buildString(digest.size * 2) {
            digest.forEach { byte ->
                val value = byte.toInt() and 0xff
                append(hex[value ushr 4])
                append(hex[value and 0x0f])
            }
        }
    }

    private class CallbackTunnel(
        private val tunnelName: String,
        private val stateListener: ((Tunnel.State) -> Unit)?
    ) : Tunnel {
        override fun getName(): String = tunnelName

        override fun onStateChange(newState: Tunnel.State) {
            try {
                stateListener?.invoke(newState)
            } catch (_: Throwable) {
                // UI callbacks must not disrupt the native VPN backend lifecycle.
            }
        }
    }

    private fun <T> failedFuture(error: Throwable): CompletableFuture<T> {
        val future = CompletableFuture<T>()
        future.completeExceptionally(error)
        return future
    }
}
