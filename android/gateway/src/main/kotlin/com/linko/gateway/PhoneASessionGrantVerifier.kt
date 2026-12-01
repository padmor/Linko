package com.linko.gateway

import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.net.IDN
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Locale

/** Signature verification is supplied by the Go core so Android 10 does not depend on an Ed25519 JCA provider. */
fun interface SessionGrantSignatureVerifier {
    fun verify(payload: ByteArray, signature: ByteArray, trustedPublicKey: ByteArray): Boolean
}

/**
 * Strict verifier for the signed Phone A grant v1 wire format.
 *
 * A real control-plane public key must be injected from a trusted app release
 * configuration. The grant is never allowed to provide its own trust key.
 */
class PhoneASessionGrantVerifier(
    trustedSigningPublicKey: ByteArray,
    private val signatureVerifier: SessionGrantSignatureVerifier
) {
    private val trustedKey = trustedSigningPublicKey.copyOf()

    init {
        require(trustedKey.size == ED25519_PUBLIC_KEY_BYTES) {
            "Pinned control-plane signing key must be 32 bytes"
        }
        require(!trustedKey.all { it.toInt() == 0 }) {
            "Pinned control-plane signing key must not be empty"
        }
    }

    fun verifyAndCreateCredentials(
        envelope: ByteArray,
        expectedPhoneAPublicKey: ByteArray,
        phoneAPrivateKey: ByteArray,
        nowEpochSeconds: Long
    ): GatewaySessionCredentials {
        if (envelope.size !in (MIN_ENVELOPE_BYTES)..MAX_ENVELOPE_BYTES) {
            throw GatewayCredentialException("Phone A session grant has an invalid size")
        }
        if (expectedPhoneAPublicKey.size != WIREGUARD_KEY_BYTES ||
            expectedPhoneAPublicKey.all { it.toInt() == 0 } ||
            phoneAPrivateKey.size != WIREGUARD_KEY_BYTES ||
            phoneAPrivateKey.all { it.toInt() == 0 }
        ) {
            throw GatewayCredentialException("Pending Phone A identity is invalid")
        }

        val payloadSize = envelope.size - ED25519_SIGNATURE_BYTES
        val payload = envelope.copyOfRange(0, payloadSize)
        val signature = envelope.copyOfRange(payloadSize, envelope.size)

        try {
            val pinnedKey = trustedKey.copyOf()
            val signatureValid = try {
                signatureVerifier.verify(payload, signature, pinnedKey)
            } finally {
                pinnedKey.fill(0)
            }
            if (!signatureValid) {
                throw GatewayCredentialException("Phone A session grant signature is invalid")
            }
            val grant = parsePayload(payload)
            try {
                if (!constantTimeEquals(grant.phoneAPublicKey, expectedPhoneAPublicKey)) {
                    throw GatewayCredentialException("Session grant belongs to a different Phone A identity")
                }
                validateTimes(grant.issuedAt, grant.expiresAt, nowEpochSeconds)

                return GatewaySessionCredentials(
                    privateKey = phoneAPrivateKey,
                    peerPublicKey = grant.peerPublicKey,
                    sessionId = grant.relaySessionId,
                    relayAddress = "${grant.relayHost}:${grant.relayPort}",
                    localAddress = grant.phoneATunnelAddress,
                    peerAddress = grant.peerTunnelAddress,
                    mtu = grant.mtu
                )
            } finally {
                grant.phoneAPublicKey.fill(0)
                grant.peerPublicKey.fill(0)
                grant.relaySessionId.fill(0)
            }
        } catch (error: GatewayCredentialException) {
            throw error
        } catch (error: Exception) {
            throw GatewayCredentialException("Phone A session grant is malformed", error)
        } finally {
            payload.fill(0)
            signature.fill(0)
        }
    }

    private fun parsePayload(payload: ByteArray): ParsedGrant {
        val input = DataInputStream(ByteArrayInputStream(payload))
        val version = input.readUnsignedByte()
        if (version != FORMAT_VERSION) {
            throw GatewayCredentialException("Phone A session grant version is unsupported")
        }

        val grantId = ByteArray(16).also(input::readFully)
        val phoneAKey = ByteArray(WIREGUARD_KEY_BYTES).also(input::readFully)
        val peerKey = ByteArray(WIREGUARD_KEY_BYTES).also(input::readFully)
        val sessionId = ByteArray(16).also(input::readFully)
        try {
            if (grantId.allZero() || peerKey.allZero() || sessionId.allZero()) {
                throw GatewayCredentialException("Phone A session grant contains an empty identifier or key")
            }
            if (constantTimeEquals(phoneAKey, peerKey)) {
                throw GatewayCredentialException("Phone A and peer public keys must differ")
            }

            val hostLength = input.readUnsignedShort()
            if (hostLength !in 1..MAX_HOST_BYTES) {
                throw GatewayCredentialException("Session relay host has an invalid length")
            }
            val hostBytes = ByteArray(hostLength).also(input::readFully)
            val host = try {
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(hostBytes)).toString()
            } finally {
                hostBytes.fill(0)
            }
            validateRelayHost(host)

            val port = input.readUnsignedShort()
            if (port == 0) throw GatewayCredentialException("Session relay port is invalid")

            val phoneAIp = ByteArray(4).also(input::readFully)
            val peerIp = ByteArray(4).also(input::readFully)
            val phoneAAddress = phoneAIp.toIpv4()
            val peerAddress = peerIp.toIpv4()
            if (!isUnicastTunnelIpv4(phoneAIp) || !isUnicastTunnelIpv4(peerIp) ||
                phoneAAddress == peerAddress
            ) {
                throw GatewayCredentialException("Session tunnel addresses are invalid")
            }

            val mtu = input.readUnsignedShort()
            if (mtu !in MIN_MTU..MAX_MTU) {
                throw GatewayCredentialException("Session MTU is outside the allowed range")
            }

            val issuedAt = input.readLong()
            val expiresAt = input.readLong()
            if (input.available() != 0) {
                throw GatewayCredentialException("Phone A session grant contains trailing data")
            }

            return ParsedGrant(
                phoneAPublicKey = phoneAKey,
                peerPublicKey = peerKey,
                relaySessionId = sessionId,
                relayHost = host,
                relayPort = port,
                phoneATunnelAddress = phoneAAddress,
                peerTunnelAddress = peerAddress,
                mtu = mtu,
                issuedAt = issuedAt,
                expiresAt = expiresAt
            )
        } catch (error: Exception) {
            phoneAKey.fill(0)
            peerKey.fill(0)
            sessionId.fill(0)
            throw error
        } finally {
            grantId.fill(0)
        }
    }

    private fun validateTimes(issuedAt: Long, expiresAt: Long, now: Long) {
        if (issuedAt < 0 || expiresAt <= now || expiresAt <= issuedAt ||
            issuedAt > now + MAX_FUTURE_SKEW_SECONDS ||
            expiresAt - issuedAt > MAX_GRANT_LIFETIME_SECONDS
        ) {
            throw GatewayCredentialException("Phone A session grant is expired or has invalid timestamps")
        }
    }

    private fun validateRelayHost(host: String) {
        if (host.isBlank() || host.length > MAX_HOST_BYTES ||
            host.any { it.isWhitespace() || it == '/' || it == ':' || it == '@' || it == '\\' }
        ) {
            throw GatewayCredentialException("Session relay host is invalid")
        }
        val ascii = try { IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT) }
        catch (error: Exception) { throw GatewayCredentialException("Session relay host is invalid", error) }
        if (ascii.length > 253 || ascii.split('.').any { label ->
                label.isEmpty() || label.length > 63 || label.startsWith('-') || label.endsWith('-')
            }
        ) {
            throw GatewayCredentialException("Session relay host is invalid")
        }
    }

    private fun isUnicastTunnelIpv4(bytes: ByteArray): Boolean {
        val first = bytes[0].toInt() and 0xff
        val last = bytes[3].toInt() and 0xff
        return bytes.size == 4 && first != 0 && first != 127 &&
            first < 224 && !(first == 169 && (bytes[1].toInt() and 0xff) == 254) &&
            !(first == 255 && last == 255)
    }

    private fun ByteArray.toIpv4(): String =
        joinToString(".") { (it.toInt() and 0xff).toString() }

    private fun ByteArray.allZero(): Boolean = all { it.toInt() == 0 }

    private fun constantTimeEquals(left: ByteArray, right: ByteArray): Boolean {
        if (left.size != right.size) return false
        var difference = 0
        for (index in left.indices) {
            difference = difference or (left[index].toInt() xor right[index].toInt())
        }
        return difference == 0
    }

    private data class ParsedGrant(
        val phoneAPublicKey: ByteArray,
        val peerPublicKey: ByteArray,
        val relaySessionId: ByteArray,
        val relayHost: String,
        val relayPort: Int,
        val phoneATunnelAddress: String,
        val peerTunnelAddress: String,
        val mtu: Int,
        val issuedAt: Long,
        val expiresAt: Long
    )

    companion object {
        const val FORMAT_VERSION = 1
        const val ED25519_PUBLIC_KEY_BYTES = 32
        const val ED25519_SIGNATURE_BYTES = 64
        const val WIREGUARD_KEY_BYTES = 32
        const val MAX_HOST_BYTES = 253
        const val MIN_MTU = 576
        const val MAX_MTU = 1500
        const val MAX_FUTURE_SKEW_SECONDS = 60L
        const val MAX_GRANT_LIFETIME_SECONDS = 24L * 60L * 60L
        const val MAX_PAYLOAD_BYTES = 448
        const val MIN_PAYLOAD_BYTES = 1 + 16 + 32 + 32 + 16 + 2 + 1 + 2 + 4 + 4 + 2 + 8 + 8
        const val MIN_ENVELOPE_BYTES = MIN_PAYLOAD_BYTES + ED25519_SIGNATURE_BYTES
        const val MAX_ENVELOPE_BYTES = MAX_PAYLOAD_BYTES + ED25519_SIGNATURE_BYTES
    }
}
