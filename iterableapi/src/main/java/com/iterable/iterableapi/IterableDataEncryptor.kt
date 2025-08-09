package com.iterable.iterableapi

import android.util.Base64
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import android.os.Build
import java.security.KeyStore.PasswordProtection
import androidx.annotation.VisibleForTesting
import java.security.SecureRandom
import javax.crypto.spec.IvParameterSpec
import android.annotation.TargetApi

class IterableDataEncryptor {
    companion object {
        private const val TAG = "IterableDataEncryptor"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION_MODERN = "AES/GCM/NoPadding"
        private const val TRANSFORMATION_LEGACY = "AES/CBC/PKCS5Padding"
        private const val ITERABLE_KEY_ALIAS = "iterable_encryption_key"
        private const val GCM_TAG_LENGTH = 128
        private const val GCM_IV_LENGTH = 12
        private const val CBC_IV_LENGTH = 16
        private val TEST_KEYSTORE_PASSWORD = "test_password".toCharArray()

        @Volatile
        private var sharedKeyStore: KeyStore? = null
        
        @Volatile
        private var encryptionAvailable: Boolean = false

        private fun getOrCreateKeyStore(): KeyStore? {
            if (sharedKeyStore != null) {
                return sharedKeyStore
            }
            
            synchronized(this) {
                if (sharedKeyStore != null) {
                    return sharedKeyStore
                }
                
                sharedKeyStore = try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR2) {
                        try {
                            KeyStore.getInstance(ANDROID_KEYSTORE).apply {
                                load(null)
                            }
                        } catch (e: Exception) {
                            IterableLogger.w(TAG, "Failed to initialize AndroidKeyStore, trying PKCS12", e)
                            try {
                                KeyStore.getInstance("PKCS12").apply {
                                    load(null, TEST_KEYSTORE_PASSWORD)
                                }
                            } catch (e2: Exception) {
                                IterableLogger.e(TAG, "Failed to initialize PKCS12 KeyStore", e2)
                                null
                            }
                        }
                    } else {
                        try {
                            KeyStore.getInstance("PKCS12").apply {
                                load(null, TEST_KEYSTORE_PASSWORD)
                            }
                        } catch (e: Exception) {
                            IterableLogger.e(TAG, "Failed to initialize PKCS12 KeyStore on legacy device", e)
                            null
                        }
                    }
                } catch (e: Exception) {
                    IterableLogger.e(TAG, "Unexpected error during KeyStore initialization", e)
                    null
                }
                
                return sharedKeyStore
            }
        }
    }

    private val keyStore: KeyStore? = getOrCreateKeyStore()

    init {
        try {
            if (keyStore != null && !keyStore.containsAlias(ITERABLE_KEY_ALIAS)) {
                generateKey()
            }
            synchronized(IterableDataEncryptor) {
                encryptionAvailable = keyStore != null
            }
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Failed to initialize encryption, falling back to plain text", e)
            synchronized(IterableDataEncryptor) {
                encryptionAvailable = false
            }
        }
    }

    private fun generateKey() {
        try {
            if (canUseAndroidKeyStore()) {
                generateAndroidKeyStoreKey()?.let { return }
            }
            generateFallbackKey()
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Failed to generate key, encryption will be disabled", e)
            synchronized(IterableDataEncryptor) {
                sharedKeyStore = null
                encryptionAvailable = false
            }
        }
    }

    private fun canUseAndroidKeyStore(): Boolean {
        return try {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
                   keyStore?.type == ANDROID_KEYSTORE
        } catch (e: Exception) {
            IterableLogger.w(TAG, "Error checking AndroidKeyStore availability", e)
            false
        }
    }

    @TargetApi(Build.VERSION_CODES.M)
    private fun generateAndroidKeyStoreKey(): Unit? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                val keyGenerator = KeyGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_AES,
                    ANDROID_KEYSTORE
                )

                val keySpec = KeyGenParameterSpec.Builder(
                    ITERABLE_KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM, KeyProperties.BLOCK_MODE_CBC)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE, KeyProperties.ENCRYPTION_PADDING_PKCS7)
                    .build()

                keyGenerator.init(keySpec)
                keyGenerator.generateKey()
                Unit
            } else {
                null
            }
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Failed to generate key using AndroidKeyStore", e)
            null
        }
    }

    private fun generateFallbackKey() {
        try {
            val keyGenerator = KeyGenerator.getInstance("AES")
            keyGenerator.init(256)
            val secretKey = keyGenerator.generateKey()

            val keyEntry = KeyStore.SecretKeyEntry(secretKey)
            val protParam = if (keyStore?.type == "PKCS12") {
                PasswordProtection(TEST_KEYSTORE_PASSWORD)
            } else {
                null
            }
            
            try {
                keyStore?.setEntry(ITERABLE_KEY_ALIAS, keyEntry, protParam)
            } catch (e: java.security.KeyStoreException) {
                // Some Android KeyStore implementations don't support SecretKeyEntry
                // Fall back to using PKCS12 keystore instead
                IterableLogger.w(TAG, "AndroidKeyStore doesn't support SecretKeyEntry, falling back to PKCS12", e)
                usePkcs12FallbackKey(secretKey)
            }
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Failed to generate fallback key", e)
            throw e
        }
    }
    
    private fun usePkcs12FallbackKey(secretKey: SecretKey) {
        try {
            val pkcs12KeyStore = KeyStore.getInstance("PKCS12").apply {
                load(null, TEST_KEYSTORE_PASSWORD)
            }
            
            val keyEntry = KeyStore.SecretKeyEntry(secretKey)
            val protParam = PasswordProtection(TEST_KEYSTORE_PASSWORD)
            pkcs12KeyStore.setEntry(ITERABLE_KEY_ALIAS, keyEntry, protParam)
            
            // Replace the problematic keyStore with the working PKCS12 one
            synchronized(IterableDataEncryptor) {
                sharedKeyStore = pkcs12KeyStore
            }
            
            IterableLogger.d(TAG, "Successfully created PKCS12 fallback key")
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Failed to create PKCS12 fallback key", e)
            throw e
        }
    }

    private fun getKey(): SecretKey? {
        return try {
            val protParam = if (keyStore?.type == "PKCS12") {
                PasswordProtection(TEST_KEYSTORE_PASSWORD)
            } else {
                null
            }
            (keyStore?.getEntry(ITERABLE_KEY_ALIAS, protParam) as? KeyStore.SecretKeyEntry)?.secretKey
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Failed to retrieve encryption key", e)
            null
        }
    }

    fun encrypt(value: String?): String? {
        if (value == null) return null
        
        // If encryption is not available, return null to indicate plain text should be used
        if (!encryptionAvailable) {
            IterableLogger.d(TAG, "Encryption not available, returning null")
            return null
        }

        return try {
            val data = value.toByteArray(Charsets.UTF_8)
            val encryptedData = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.KITKAT) {
                encryptModern(data)
            } else {
                encryptLegacy(data)
            }

            encryptedData?.let {
                // Combine isModern flag, IV length, IV, and encrypted data
                val combined = ByteArray(1 + 1 + it.iv.size + it.data.size)
                combined[0] = if (it.isModernEncryption) 1 else 0
                combined[1] = it.iv.size.toByte()  // Store IV length
                System.arraycopy(it.iv, 0, combined, 2, it.iv.size)
                System.arraycopy(it.data, 0, combined, 2 + it.iv.size, it.data.size)

                Base64.encodeToString(combined, Base64.NO_WRAP)
            }
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Encryption failed, returning null for plain text fallback", e)
            null
        }
    }

    fun decrypt(value: String?): String? {
        if (value == null) return null
        
        // If encryption is not available, we can't decrypt anything
        if (!encryptionAvailable) {
            IterableLogger.d(TAG, "Encryption not available, cannot decrypt")
            throw DecryptionException("Encryption not available on this device")
        }

        return try {
            val combined = Base64.decode(value, Base64.NO_WRAP)
            
            // Extract components
            val isModern = combined[0] == 1.toByte()
            val ivLength = combined[1].toInt()
            val iv = combined.copyOfRange(2, 2 + ivLength)
            val encrypted = combined.copyOfRange(2 + ivLength, combined.size)

            val encryptedData = EncryptedData(encrypted, iv, isModern)
            
            // If it's modern encryption and we're on an old device, fail fast
            if (isModern && Build.VERSION.SDK_INT < Build.VERSION_CODES.KITKAT) {
                throw DecryptionException("Modern encryption cannot be decrypted on legacy devices")
            }

            // Use the appropriate decryption method
            val decrypted = if (isModern) {
                decryptModern(encryptedData)
            } else {
                decryptLegacy(encryptedData)
            }

            decrypted?.let { String(it, Charsets.UTF_8) }
        } catch (e: DecryptionException) {
            // Re-throw DecryptionException directly
            throw e
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Decryption failed", e)
            throw DecryptionException("Failed to decrypt data", e)
        }
    }

    @TargetApi(Build.VERSION_CODES.KITKAT)
    private fun encryptModern(data: ByteArray): EncryptedData? {
        return try {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.KITKAT) {
                return encryptLegacy(data)
            }
            
            val key = getKey() ?: return null
            val cipher = Cipher.getInstance(TRANSFORMATION_MODERN)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val encrypted = cipher.doFinal(data)
            EncryptedData(encrypted, iv, true)
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Modern encryption failed", e)
            null
        }
    }

    private fun encryptLegacy(data: ByteArray): EncryptedData? {
        return try {
            val key = getKey() ?: return null
            val cipher = Cipher.getInstance(TRANSFORMATION_LEGACY)
            val iv = generateIV(isModern = false)
            val spec = IvParameterSpec(iv)
            cipher.init(Cipher.ENCRYPT_MODE, key, spec)
            val encrypted = cipher.doFinal(data)
            EncryptedData(encrypted, iv, false)
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Legacy encryption failed", e)
            null
        }
    }

    @TargetApi(Build.VERSION_CODES.KITKAT)
    private fun decryptModern(encryptedData: EncryptedData): ByteArray? {
        return try {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.KITKAT) {
                throw DecryptionException("Cannot decrypt modern encryption on legacy device")
            }
            
            val key = getKey() ?: throw DecryptionException("Encryption key not available")
            val cipher = Cipher.getInstance(TRANSFORMATION_MODERN)
            val spec = GCMParameterSpec(GCM_TAG_LENGTH, encryptedData.iv)
            cipher.init(Cipher.DECRYPT_MODE, key, spec)
            cipher.doFinal(encryptedData.data)
        } catch (e: DecryptionException) {
            throw e
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Modern decryption failed", e)
            throw DecryptionException("Failed to decrypt data", e)
        }
    }

    private fun decryptLegacy(encryptedData: EncryptedData): ByteArray? {
        return try {
            val key = getKey() ?: throw DecryptionException("Encryption key not available")
            val cipher = Cipher.getInstance(TRANSFORMATION_LEGACY)
            val spec = IvParameterSpec(encryptedData.iv)
            cipher.init(Cipher.DECRYPT_MODE, key, spec)
            cipher.doFinal(encryptedData.data)
        } catch (e: DecryptionException) {
            throw e
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Legacy decryption failed", e)
            throw DecryptionException("Failed to decrypt data", e)
        }
    }

    private fun generateIV(isModern: Boolean = false): ByteArray {
        return try {
            val length = if (isModern) GCM_IV_LENGTH else CBC_IV_LENGTH
            val iv = ByteArray(length)
            SecureRandom().nextBytes(iv)
            iv
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Failed to generate IV", e)
            // Return a fallback IV if SecureRandom fails
            ByteArray(if (isModern) GCM_IV_LENGTH else CBC_IV_LENGTH)
        }
    }

    data class EncryptedData(
        val data: ByteArray,
        val iv: ByteArray,
        val isModernEncryption: Boolean
    )

    class DecryptionException(message: String, cause: Throwable? = null) : Exception(message, cause)

    fun resetKeys() {
        try {
            keyStore?.deleteEntry(ITERABLE_KEY_ALIAS)
            generateKey()
        } catch (e: Exception) {
            IterableLogger.e(TAG, "Failed to regenerate key, disabling encryption", e)
            synchronized(IterableDataEncryptor) {
                sharedKeyStore = null
                encryptionAvailable = false
            }
        }
    }

    @VisibleForTesting
    fun getKeyStore(): KeyStore? = keyStore
    
    @VisibleForTesting
    fun isEncryptionAvailable(): Boolean = encryptionAvailable
}
