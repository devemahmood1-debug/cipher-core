package com.cyber.android.wireguard

import com.wireguard.config.BadConfigException
import com.wireguard.config.Config
import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyFormatException
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class WireGuardConfigParserTest {
    @Test
    fun parsesMinimalConfigurationWithOfficialParser() {
        val config = Config.parse(ByteArrayInputStream(VALID_CONFIG.toByteArray(StandardCharsets.UTF_8)))

        assertEquals(1, config.peers.size)
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", config.peers.first().publicKey.toBase64())
        assertEquals(1, config.getInterface().addresses.size)
    }

    @Test
    fun rejectsConfigurationWithoutInterfaceSection() {
        val invalid = "[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        assertThrows(BadConfigException::class.java) {
            Config.parse(ByteArrayInputStream(invalid.toByteArray(StandardCharsets.UTF_8)))
        }
    }

    @Test
    fun rejectsMalformedPublicKey() {
        assertThrows(KeyFormatException::class.java) {
            Key.fromBase64("not-a-wireguard-key")
        }
    }

    private companion object {
        const val VALID_CONFIG = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.0.0.2/32
            DNS = 1.1.1.1

            [Peer]
            PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            AllowedIPs = 0.0.0.0/0
            Endpoint = 198.51.100.1:51820
            PersistentKeepalive = 25
        """
    }
}
