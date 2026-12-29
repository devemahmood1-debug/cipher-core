package org.aarag.vpn.platform

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator

/**
 * AARAG VPN CORE — Android Keystore Boundary (Contract Only)
 *
 * Isolates master encryption keys inside hardware-backed Android Keystore
 * (StrongBox when available). Never logs or exports plaintext key bytes.
 * Pending Android SDK compilation and physical device verification.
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
