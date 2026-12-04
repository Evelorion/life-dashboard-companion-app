package com.owen282000.lifedashboard

import com.owen282000.lifedashboard.viewmodel.DestinationDraft
import com.owen282000.lifedashboard.viewmodel.WebhookDraft
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import javax.crypto.AEADBadTagException

class PayloadCipherTest {
    @Test
    fun roundTripsPlaintext() {
        val plain = """{"timestamp":"2026-12-04T04:00:00Z","steps":[{"count":8123}],"note":"健康测试 🚀"}"""
        val pass = "correct horse battery staple"
        val cipher = PayloadCipher.encrypt(plain, pass)
        assertTrue(cipher.startsWith(PayloadCipher.PREFIX))
        assertEquals(plain, PayloadCipher.decrypt(cipher, pass))
    }

    @Test
    fun freshRandomSaltAndIvProduceDifferentCiphertexts() {
        val plain = """{"steps":[{"count":100}]}"""
        val pass = "same-passphrase"
        val first = PayloadCipher.encrypt(plain, pass)
        val second = PayloadCipher.encrypt(plain, pass)
        assertNotEquals(first, second)
        assertEquals(plain, PayloadCipher.decrypt(first, pass))
        assertEquals(plain, PayloadCipher.decrypt(second, pass))
    }

    @Test
    fun wrongPassphraseOrTamperedCiphertextFails() {
        val plain = """{"heart_rate":[{"bpm":72}]}"""
        val cipher = PayloadCipher.encrypt(plain, "right-pass")
        try {
            PayloadCipher.decrypt(cipher, "wrong-pass")
            fail("Expected decryption to fail with wrong passphrase")
        } catch (_: AEADBadTagException) {
            // expected
        }

        val chars = cipher.toCharArray()
        val last = chars.lastIndex - 2
        chars[last] = if (chars[last] == 'A') 'B' else 'A'
        try {
            PayloadCipher.decrypt(String(chars), "right-pass")
            fail("Expected decryption to fail on tampered ciphertext")
        } catch (_: Exception) {
            // expected tag verification failure
        }
    }

    @Test
    fun wrapWebhookEnvelopeStripsMeasurementsAndKeepsRoutingMetadata() {
        val raw = """
            {
              "timestamp": "2026-12-04T04:05:00Z",
              "sequence": 42,
              "source": "health",
              "kind": "delta",
              "test": false,
              "steps": [{"count": 9001}],
              "heart_rate": [{"bpm": 68}],
              "sleep": [{"duration_minutes": 420}],
              "apps": [{"package": "com.example.app"}]
            }
        """.trimIndent()
        val pass = PayloadCipher.generatePassphrase()
        val wrapped = PayloadCipher.wrapWebhookEnvelope(raw, pass)
        val obj = Json.parseToJsonElement(wrapped).jsonObject

        assertEquals(PayloadCipher.PROTOCOL_VERSION, obj["e2ee"]!!.jsonPrimitive.content)
        assertEquals("2026-12-04T04:05:00Z", obj["timestamp"]!!.jsonPrimitive.content)
        assertEquals(42, obj["sequence"]!!.jsonPrimitive.int)
        assertEquals("health", obj["source"]!!.jsonPrimitive.content)
        assertEquals("delta", obj["kind"]!!.jsonPrimitive.content)
        assertFalse(obj["test"]!!.jsonPrimitive.boolean)

        assertFalse(obj.containsKey("steps"))
        assertFalse(obj.containsKey("heart_rate"))
        assertFalse(obj.containsKey("sleep"))
        assertFalse(obj.containsKey("apps"))

        val decrypted = PayloadCipher.decrypt(obj["ciphertext"]!!.jsonPrimitive.content, pass)
        assertEquals(raw, decrypted)
    }

    @Test
    fun decryptsBrowserWebCryptoVector() {
        val vector =
            "ld1:pN333pJMkGJN73trz1WMF5NBmwlX7uRYJuhxMhyP+pmCh1ye8edVz4Vu6Mw54yUk4oegrB1aYj9ussPPvORh45h9NEI2bQ=="
        val decrypted = PayloadCipher.decrypt(vector, "correct horse battery staple")
        assertEquals("""{"steps":[{"count":5432}]}""", decrypted)
    }

    @Test
    fun destinationDraftPreservesAndClearsE2eeKeyOnHostChange() {
        val saved = Destination(
            id = "d1",
            url = "https://a.example.com/health",
            secret = "hmac-sec",
            e2eeKey = "e2ee-pass"
        )
        val initial = DestinationDraft.existing(WebhookDraft(destinations = listOf(saved)), "d1")
        assertEquals("e2ee-pass", initial.e2eeKey)

        val moved = initial.withUrl("https://b.example.com/health")
        assertNull(moved.destination.e2eeKey)

        val restored = moved.withUrl("https://a.example.com/v2/health")
        assertEquals("e2ee-pass", restored.e2eeKey)
    }
}
