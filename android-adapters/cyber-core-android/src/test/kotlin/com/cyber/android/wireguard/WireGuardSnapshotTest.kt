package com.cyber.android.wireguard

import com.wireguard.android.backend.Tunnel
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WireGuardSnapshotTest {
    @Test
    fun freshHandshakeRequiresExpectedPeerAndTimestampWithinWindow() {
        val snapshot = WireGuardSnapshot(
            tunnelName = "cyber-test",
            backendState = Tunnel.State.UP,
            backendVersion = "test",
            peers = listOf(
                WireGuardPeerSnapshot(
                    peerFingerprintSha256 = "expected-peer",
                    latestHandshakeEpochMillis = 9_000L,
                    rxBytes = 128L,
                    txBytes = 256L
                )
            )
        )

        assertTrue(snapshot.hasFreshHandshake("expected-peer", 10_000L, 2_000L))
        assertFalse(snapshot.hasFreshHandshake("other-peer", 10_000L, 2_000L))
        assertFalse(snapshot.hasFreshHandshake("expected-peer", 10_000L, 500L))
        assertFalse(snapshot.hasFreshHandshake("expected-peer", 8_000L, 2_000L))
        assertFalse(snapshot.hasFreshHandshake("expected-peer", 10_000L, 0L))
    }

    @Test
    fun backendUpWithoutPeerHandshakeIsNotAuthenticated() {
        val snapshot = WireGuardSnapshot(
            tunnelName = "cyber-test",
            backendState = Tunnel.State.UP,
            backendVersion = "test",
            peers = listOf(
                WireGuardPeerSnapshot(
                    peerFingerprintSha256 = "expected-peer",
                    latestHandshakeEpochMillis = 0L,
                    rxBytes = 0L,
                    txBytes = 128L
                )
            )
        )

        assertFalse(snapshot.hasFreshHandshake("expected-peer", 10_000L, 5_000L))
    }
}
