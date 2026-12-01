package com.linko.gateway

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PhoneASessionGrantEnvelopeTest {
    @Test
    fun decodesCanonicalBase64Envelope() {
        val envelope = ByteArray(PhoneASessionGrantVerifier.MIN_ENVELOPE_BYTES) { (it + 1).toByte() }
        val encoded = Base64.getEncoder().withoutPadding().encodeToString(envelope)

        val decoded = PhoneASessionGrantEnvelope.decodeBase64(encoded)

        assertEquals(envelope.toList(), decoded.toList())
        decoded.fill(0)
    }

    @Test
    fun rejectsWhitespaceAndMalformedBase64() {
        assertThrows(GatewayCredentialException::class.java) {
            PhoneASessionGrantEnvelope.decodeBase64("YWJj\n")
        }
        assertThrows(GatewayCredentialException::class.java) {
            PhoneASessionGrantEnvelope.decodeBase64("not base64!")
        }
    }

    @Test
    fun rejectsOutOfRangeEnvelopeSize() {
        val shortEnvelope = ByteArray(PhoneASessionGrantVerifier.MIN_ENVELOPE_BYTES - 1)
        val encoded = Base64.getEncoder().withoutPadding().encodeToString(shortEnvelope)

        assertThrows(GatewayCredentialException::class.java) {
            PhoneASessionGrantEnvelope.decodeBase64(encoded)
        }
    }
}
