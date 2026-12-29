package org.aarag.vpn.platform

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator

/**
 * CIPHER-CORE (AARAG lineage) — Android Keystore Boundary (Contract Only)
 *
 * IMPLEMENTATION STATUS: NOT COMPILED / NOT VERIFIED ON ANDROID SDK OR DEVICE.
 * StrongBox hardware backing is NOT requested or verified here (setIsStrongBoxBacked
 * must be checked dynamically on physical API 28+ devices during Android integration).
 * setUserAuthenticationRequired(false) is intentionally documented for Always-On
 * background VPN restart prior to user unlock; trade-off requires security review.
 */
class KeystoreManager {
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun ensureMasterKeyExists(alias: String = DEFAULT_KEY_ALIAS): Result<String> {
        return runCatching {
            if (!keyStore.containsAlias(alias)) {
                val generator = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES,
                    ANDROID_KEYSTORE
                )
                val spec = KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setUserAuthenticationRequired(false)
                    .build()
                generator.init(spec)
                generator.generateKey()
            }
            alias
        }
    }

    fun deleteKey(alias: String): Result<Unit> = runCatching {
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "aarag_vpn_master_key_v1"
    }
}
