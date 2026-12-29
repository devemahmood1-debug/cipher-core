package org.aarag.vpn.platform

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicLong

/**
 * CIPHER-CORE (AARAG lineage) — Network Transition Monitor Boundary
 *
 * IMPLEMENTATION STATUS: NOT COMPILED / NOT VERIFIED ON ANDROID SDK OR DEVICE.
 *
 * Remediation guarantees:
 * - Never overwrites Transitioning directly with Active inside onAvailable().
 * - Uses monotonic callback sequence tracking and activeNetworkId matching to
 *   prevent out-of-order/stale callback restoration.
 * - Holds traffic in a fail-closed Transitioning/Revalidating state until the
 *   tunnel backend explicitly calls confirmBackendRevalidation() with a valid
 *   authenticated handshake on the CURRENT network handle.
 */
sealed interface PlatformNetworkState {
    data object Unavailable : PlatformNetworkState
    data class Transitioning(val networkId: Long, val transport: String) : PlatformNetworkState
    data class Revalidating(val networkId: Long, val transport: String) : PlatformNetworkState
    data class Active(val networkId: Long, val transport: String, val validated: Boolean) : PlatformNetworkState
}

class NetworkTransitionMonitor(
    private val connectivityManager: ConnectivityManager
) {
    private val _state = MutableStateFlow<PlatformNetworkState>(PlatformNetworkState.Unavailable)
    val state: StateFlow<PlatformNetworkState> = _state.asStateFlow()

    private val lock = Any()
    private val callbackSeq = AtomicLong(0L)
    private var activeNetworkId: Long? = null
    private var activeTransport: String = "NONE"

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val seq = callbackSeq.incrementAndGet()
            val nextId = network.networkHandle
            val caps = connectivityManager.getNetworkCapabilities(network)
            val transport = when {
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "WIFI"
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "CELLULAR"
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "ETHERNET"
                else -> "OTHER"
            }

            synchronized(lock) {
                // Reject stale callback ordering
                if (seq < callbackSeq.get()) return
                val identityChanged = activeNetworkId != nextId || activeTransport != transport
                if (identityChanged || _state.value is PlatformNetworkState.Unavailable) {
                    activeNetworkId = nextId
                    activeTransport = transport
                    // Fail-closed: HOLD in Transitioning until backend confirms revalidation.
                    _state.value = PlatformNetworkState.Transitioning(nextId, transport)
                }
            }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            val seq = callbackSeq.incrementAndGet()
            val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            synchronized(lock) {
                if (seq < callbackSeq.get()) return
                if (activeNetworkId == network.networkHandle && !validated && _state.value is PlatformNetworkState.Active) {
                    _state.value = PlatformNetworkState.Revalidating(network.networkHandle, activeTransport)
                }
            }
        }

        override fun onLost(network: Network) {
            val seq = callbackSeq.incrementAndGet()
            synchronized(lock) {
                if (seq < callbackSeq.get()) return
                if (activeNetworkId == network.networkHandle) {
                    activeNetworkId = null
                    activeTransport = "NONE"
                    _state.value = PlatformNetworkState.Unavailable
                }
            }
        }
    }

    fun beginRevalidation(networkId: Long): Boolean = synchronized(lock) {
        if (activeNetworkId != networkId) return false
        _state.value = PlatformNetworkState.Revalidating(networkId, activeTransport)
        return true
    }

    /**
     * Explicit gate: Active is reachable ONLY when the tunnel backend confirms
     * an authenticated handshake on the currently active network handle.
     */
    fun confirmBackendRevalidation(
        networkId: Long,
        authenticatedHandshakeConfirmed: Boolean,
        osValidated: Boolean,
    ): Boolean = synchronized(lock) {
        if (activeNetworkId != networkId) return false
        if (!authenticatedHandshakeConfirmed) {
            _state.value = PlatformNetworkState.Transitioning(networkId, activeTransport)
            return false
        }
        val current = _state.value
        if (current !is PlatformNetworkState.Transitioning && current !is PlatformNetworkState.Revalidating) {
            return false
        }
        _state.value = PlatformNetworkState.Active(networkId, activeTransport, osValidated)
        return true
    }

    fun register() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        connectivityManager.registerNetworkCallback(request, callback)
    }

    fun unregister() {
        runCatching { connectivityManager.unregisterNetworkCallback(callback) }
        synchronized(lock) {
            activeNetworkId = null
            activeTransport = "NONE"
            _state.value = PlatformNetworkState.Unavailable
        }
    }
}
