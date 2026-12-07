package com.circuitdojo.tycus

import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.KeyStore
import java.security.SecureRandom
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore (TEE) AES-256-GCM Device wrapping key store
 * on channel `tycus/vault` (spec/vault.md §3).
 *
 * Exposes three methods: `createKey`, `openKey`, `deleteKey`. Keystore work
 * runs on a single background executor. Keys are create-only and are never
 * deleted on error paths.
 */
class VaultKeystore(messenger: BinaryMessenger) : MethodChannel.MethodCallHandler {

    private val channel = MethodChannel(messenger, CHANNEL)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val keystoreExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private val secureRandom = SecureRandom()

    init {
        channel.setMethodCallHandler(this)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "createKey" -> handleCreateKey(call, result)
            "openKey" -> handleOpenKey(call, result)
            "deleteKey" -> handleDeleteKey(call, result)
            else -> result.notImplemented()
        }
    }

    private fun handleCreateKey(call: MethodCall, result: MethodChannel.Result) {
        val alias = call.argument<String>("keyAlias")
        if (alias == null || !isValidAlias(alias)) {
            result.error("INVALID_ARGS", "Invalid createKey arguments.", null)
            return
        }
        keystoreExecutor.execute {
            val kek = ByteArray(KEK_LEN)
            var handedToMain = false
            try {
                val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
                if (ks.containsAlias(alias)) {
                    postError(result, "KEY_EXISTS", "Keystore alias already exists.")
                    return@execute
                }
                secureRandom.nextBytes(kek)
                val key = generateAesKey(alias)
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.ENCRYPT_MODE, key)
                cipher.updateAAD(alias.toByteArray(Charsets.UTF_8))
                val ct = cipher.doFinal(kek)
                val iv = cipher.iv
                if (iv == null || iv.size != IV_LEN || ct.size != CT_LEN) {
                    postError(result, "KEYSTORE_ERROR", "Unexpected GCM IV or ciphertext size.")
                    return@execute
                }
                val blob = ByteArray(BLOB_LEN)
                System.arraycopy(iv, 0, blob, 0, IV_LEN)
                System.arraycopy(ct, 0, blob, IV_LEN, CT_LEN)
                handedToMain = true
                mainHandler.post {
                    try {
                        result.success(mapOf("kek" to kek, "osBlob" to blob))
                    } finally {
                        kek.fill(0)
                    }
                }
            } catch (e: Exception) {
                postError(result, "KEYSTORE_ERROR", e.message ?: "Failed to create keystore key.")
            } finally {
                if (!handedToMain) {
                    kek.fill(0)
                }
            }
        }
    }

    private fun handleOpenKey(call: MethodCall, result: MethodChannel.Result) {
        val alias = call.argument<String>("keyAlias")
        val blob = call.argument<ByteArray>("osBlob")
        if (alias == null || blob == null || blob.size != BLOB_LEN || !isValidAlias(alias)) {
            result.error("INVALID_ARGS", "Invalid openKey arguments.", null)
            return
        }
        val iv = blob.copyOfRange(0, IV_LEN)
        val ct = blob.copyOfRange(IV_LEN, BLOB_LEN)
        keystoreExecutor.execute {
            try {
                val key = loadKey(alias)
                if (key == null) {
                    postError(result, "KEY_NOT_FOUND", "Device vault key not found in Keystore.")
                    return@execute
                }
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
                cipher.updateAAD(alias.toByteArray(Charsets.UTF_8))
                val kek = cipher.doFinal(ct)
                if (kek.size != KEK_LEN) {
                    kek.fill(0)
                    postError(result, "KEYSTORE_ERROR", "Unexpected unwrapped key length.")
                    return@execute
                }
                mainHandler.post {
                    try {
                        result.success(kek)
                    } finally {
                        kek.fill(0)
                    }
                }
            } catch (e: Exception) {
                postError(result, "KEYSTORE_ERROR", e.message ?: "Failed to open keystore key.")
            }
        }
    }

    private fun handleDeleteKey(call: MethodCall, result: MethodChannel.Result) {
        val alias = call.argument<String>("keyAlias")
        if (alias == null || !isValidAnyAlias(alias)) {
            result.error("INVALID_ARGS", "Invalid key alias.", null)
            return
        }
        keystoreExecutor.execute {
            deleteKeyInternal(alias)
            mainHandler.post { result.success(null) }
        }
    }

    private fun postError(result: MethodChannel.Result, code: String, message: String) {
        mainHandler.post { result.error(code, message, null) }
    }

    private fun generateAesKey(alias: String): SecretKey {
        // Standard hardware-backed TEE AndroidKeyStore (avoiding StrongBox
        // partial-HAL encrypt/reopen failures and small slot limits).
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)
            .build()
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun loadKey(alias: String): SecretKey? {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        return ks.getKey(alias, null) as? SecretKey
    }

    private fun deleteKeyInternal(alias: String) {
        try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias)
            }
        } catch (_: Exception) {
            // Best-effort cleanup.
        }
    }

    companion object {
        const val CHANNEL = "tycus/vault"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val KEK_LEN = 32
        private const val IV_LEN = 12
        private const val CT_LEN = 48
        private const val BLOB_LEN = IV_LEN + CT_LEN
        private val ANY_ALIAS_PATTERN =
            Regex("^tycus\\.vault\\.[0-9a-f]{32}\\.(device|bio)\\.[0-9a-f]{16}$")
        private val DEVICE_ALIAS_PATTERN =
            Regex("^tycus\\.vault\\.[0-9a-f]{32}\\.device\\.[0-9a-f]{16}$")

        fun isValidAnyAlias(alias: String): Boolean = ANY_ALIAS_PATTERN.matches(alias)

        fun isValidAlias(alias: String): Boolean = DEVICE_ALIAS_PATTERN.matches(alias)
    }
}
