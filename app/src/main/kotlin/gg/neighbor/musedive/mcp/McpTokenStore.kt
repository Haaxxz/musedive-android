// Copyright 2026 notef; HXZ fork additions
// SPDX-License-Identifier: Apache-2.0

package gg.neighbor.musedive.mcp

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Bearer token for the in-house MCP server, generated on first use and kept encrypted with an
 * AES-256-GCM Android Keystore key (same pattern as PairingStore). Shown once in Details so the
 * owner can paste it into Muse's secure credential storage; never logged.
 */
class McpTokenStore(context: Context) {
    private val prefs = context.getSharedPreferences("mcp", Context.MODE_PRIVATE)

    @Synchronized
    fun token(): String {
        prefs.getString(BLOB, null)?.let { blob ->
            runCatching {
                val bytes = Base64.decode(blob, Base64.NO_WRAP)
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, IV_BYTES))
                return String(cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES), Charsets.UTF_8)
            }
        }
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val fresh = "dive_" + Base64.encodeToString(raw, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val sealed = cipher.iv + cipher.doFinal(fresh.encodeToByteArray())
        prefs.edit().putString(BLOB, Base64.encodeToString(sealed, Base64.NO_WRAP)).commit()
        return fresh
    }

    @Synchronized
    fun rotate(): String {
        prefs.edit().remove(BLOB).commit()
        return token()
    }

    private fun key(): SecretKey {
        val store = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val ALIAS = "musedive.mcp"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val BLOB = "token"
    }
}
