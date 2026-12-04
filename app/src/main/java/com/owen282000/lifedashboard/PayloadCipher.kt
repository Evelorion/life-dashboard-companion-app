package com.owen282000.lifedashboard

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Zero-knowledge end-to-end encryption (`ld-e2ee-v1` / `ld1:`) for webhook payloads.
 *
 * Wire format:
 *   `ld1:` + standard Base64(`salt[16] || iv[12] || aes_gcm_ciphertext_with_16B_tag`)
 *
 * Key derivation matches browser WebCrypto (`crypto.js`):
 *   PBKDF2-HMAC-SHA256, 210,000 iterations, 256-bit AES-GCM key, 128-bit authentication tag.
 */
object PayloadCipher {
    const val PROTOCOL_VERSION = "ld-e2ee-v1"
    const val PREFIX = "ld1:"
    private const val PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256"
    private const val PBKDF2_ITERATIONS = 210_000
    private const val KEY_BITS = 256
    private const val SALT_BYTES = 16
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private const val PASSPHRASE_BYTES = 24

    private val ENVELOPE_PASSTHROUGH_KEYS = listOf("timestamp", "sequence", "source", "test", "kind")
    private val random = SecureRandom()

    fun generatePassphrase(): String {
        val bytes = ByteArray(PASSPHRASE_BYTES)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    fun encrypt(plainText: String, passphrase: String): String {
        val trimmed = passphrase.trim()
        require(trimmed.isNotEmpty()) { "E2EE passphrase cannot be blank" }
        val salt = ByteArray(SALT_BYTES).also(random::nextBytes)
        val iv = ByteArray(IV_BYTES).also(random::nextBytes)
        val key = deriveKey(trimmed, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        val sealed = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        val packed = ByteArray(SALT_BYTES + IV_BYTES + sealed.size)
        System.arraycopy(salt, 0, packed, 0, SALT_BYTES)
        System.arraycopy(iv, 0, packed, SALT_BYTES, IV_BYTES)
        System.arraycopy(sealed, 0, packed, SALT_BYTES + IV_BYTES, sealed.size)
        return PREFIX + Base64.getEncoder().encodeToString(packed)
    }

    fun decrypt(cipherText: String, passphrase: String): String {
        val trimmed = passphrase.trim()
        require(trimmed.isNotEmpty()) { "E2EE passphrase cannot be blank" }
        require(cipherText.startsWith(PREFIX)) { "Unsupported ciphertext format (expected $PREFIX)" }
        val packed = Base64.getDecoder().decode(cipherText.removePrefix(PREFIX).trim())
        require(packed.size > SALT_BYTES + IV_BYTES + (TAG_BITS / 8)) { "Truncated ld1 ciphertext" }
        val salt = packed.copyOfRange(0, SALT_BYTES)
        val iv = packed.copyOfRange(SALT_BYTES, SALT_BYTES + IV_BYTES)
        val body = packed.copyOfRange(SALT_BYTES + IV_BYTES, packed.size)
        val key = deriveKey(trimmed, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        val plain = cipher.doFinal(body)
        return String(plain, Charsets.UTF_8)
    }

    fun wrapWebhookEnvelope(plainJson: String, passphrase: String): String {
        val sourceObj: JsonObject = try {
            Json.parseToJsonElement(plainJson).jsonObject
        } catch (_: Exception) {
            buildJsonObject { }
        }
        val ciphertext = encrypt(plainJson, passphrase)
        return buildJsonObject {
            for (key in ENVELOPE_PASSTHROUGH_KEYS) {
                sourceObj[key]?.let { put(key, it) }
            }
            put("e2ee", PROTOCOL_VERSION)
            put("ciphertext", ciphertext)
        }.toString()
    }

    private fun deriveKey(passphrase: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_BITS)
        val factory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM)
        val keyBytes = try {
            factory.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
        return SecretKeySpec(keyBytes, "AES")
    }
}
