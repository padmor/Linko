package com.linko.gateway

import java.util.Base64

/** Strict Base64 envelope decoder used by the development grant import bridge. */
object PhoneASessionGrantEnvelope {
    fun decodeBase64(value: String): ByteArray {
        if (value.isBlank() || value.length > MAX_BASE64_CHARS ||
            value.any { it.isWhitespace() }
        ) {
            throw GatewayCredentialException("Session grant must be a single Base64 value")
        }

        val decoded = try {
            Base64.getDecoder().decode(value)
        } catch (error: IllegalArgumentException) {
            throw GatewayCredentialException("Session grant is not valid Base64", error)
        }

        if (decoded.size !in PhoneASessionGrantVerifier.MIN_ENVELOPE_BYTES..
            PhoneASessionGrantVerifier.MAX_ENVELOPE_BYTES ||
            Base64.getEncoder().withoutPadding().encodeToString(decoded) != value
        ) {
            decoded.fill(0)
            throw GatewayCredentialException("Session grant has an invalid size or encoding")
        }
        return decoded
    }

    private const val MAX_BASE64_CHARS = 684
}
