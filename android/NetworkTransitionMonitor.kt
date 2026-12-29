package org.aarag.vpn.platform

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * AARAG VPN CORE — Network Transition Monitor Boundary
 *
 * Observes Wi-Fi <-> Cellular transitions and emits fail-closed transition
 * signals to Core SecurityEngine / ConnectionManager without callback races.
 */
sealed interface PlatformNetworkState {
    data object Unavailable : PlatformNetworkState
    data object Transitioning : PlatformNetworkState
    data class Active(val transport: String, val validated: Boolean) : PlatformNetworkState
}

class NetworkTransitionMonitor(
    private val connectivityManager: ConnectivityManager
) {
    private val _state = MutableStateFlow<PlatformNetworkState>(PlatformNetworkState.Unavailable)
    val state: StateFlow<PlatformNetworkState> = _state.asStateFlow()

    private var activeNetworkId: Long? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val nextId = network.networkHandle
            if (activeNetworkId != null && activeNetworkId != nextId) {
                // Trigger fail-closed window during network switch
                _state.value = PlatformNetworkState.Transitioning
            }
            activeNetworkId = nextId
            val caps = connectivityManager.getNetworkCapabilities(network)
            val transport = when {
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "WIFI"
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "CELLULAR"
                caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "ETHERNET"
                else -> "OTHER"
            }
            val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            _state.value = PlatformNetworkState.Active(transport, validated)
        }

        override fun onLost(network: Network) {
            if (activeNetworkId == network.networkHandle) {
                activeNetworkId = null
                _state.value = PlatformNetworkState.Unavailable
            }
        }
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
    }
}
