package com.linko.gateway

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PhoneASessionGrantVerifierTest {
    private val phoneAKey = ByteArray(32) { (it + 1).toByte() }
    private val privateKey = ByteArray(32) { (it + 65).toByte() }
    private val signingKey = ByteArray(32) { 0x2a }

    @Test
    fun verifiesGrantAndBuildsCredentials() {
        val verifier = verifier(signatureAccepted = true)
        val credentials = verifier.verifyAndCreateCredentials(
            envelope(), phoneAKey, privateKey, NOW
        )

        credentials.useWireGuardConfig { actualPrivate, peerKey, sessionId, relay, local, peer, mtu ->
            assertTrue(actualPrivate.contentEquals(privateKey))
            assertTrue(peerKey.contentEquals(ByteArray(32) { (it + 33).toByte() }))
            assertTrue(sessionId.contentEquals(ByteArray(16) { (it + 97).toByte() }))
            assertEquals("relay.linko.example:51820", relay)
            assertEquals("10.77.0.1", local)
            assertEquals("10.77.0.2", peer)
            assertEquals(1280, mtu)
        }
    }

    @Test
    fun rejectsInvalidSignature() {
        expectRejected(envelope(), phoneAKey, signatureAccepted = false)
    }

    @Test
    fun rejectsGrantForAnotherPhoneA() {
        expectRejected(envelope(), ByteArray(32) { 0x7f }, signatureAccepted = true)
    }

    @Test
    fun rejectsExpiredGrant() {
        expectRejected(envelope(expiresAt = NOW - 1), phoneAKey, signatureAccepted = true)
    }

    @Test
    fun rejectsGrantIssuedTooFarInFuture() {
        expectRejected(envelope(issuedAt = NOW + 61, expiresAt = NOW + 3600), phoneAKey, true)
    }

    @Test
    fun rejectsGrantWithLifetimeOver24Hours() {
        expectRejected(envelope(issuedAt = NOW, expiresAt = NOW + 86401), phoneAKey, true)
    }

    @Test
    fun rejectsUnsupportedVersionAndTrailingBytes() {
        expectRejected(envelope(version = 2), phoneAKey, true)
        expectRejected(envelope() + byteArrayOf(0), phoneAKey, true)
    }

    @Test
    fun rejectsInvalidRelayHostAndMtu() {
        expectRejected(envelope(host = "https://relay.example/path"), phoneAKey, true)
        expectRejected(envelope(mtu = 1501), phoneAKey, true)
    }

    private fun verifier(signatureAccepted: Boolean) =
        PhoneASessionGrantVerifier(signingKey) { payload, signature, pinnedKey ->
            payload.isNotEmpty() &&
                signature.contentEquals(ByteArray(64) { 0x5a }) &&
                pinnedKey.contentEquals(signingKey) &&
                signatureAccepted
        }

    private fun expectRejected(
        grant: ByteArray,
        expectedKey: ByteArray,
        signatureAccepted: Boolean
    ) {
        try {
            verifier(signatureAccepted).verifyAndCreateCredentials(
                grant, expectedKey, privateKey, NOW
            )
            throw AssertionError("Expected invalid session grant to be rejected")
        } catch (expected: GatewayCredentialException) {
            // Expected fail-closed behavior.
        } finally {
            grant.fill(0)
        }
    }

    private fun envelope(
        version: Int = 1,
        host: String = "relay.linko.example",
        mtu: Int = 1280,
        issuedAt: Long = NOW - 30,
        expiresAt: Long = NOW + 3600
    ): ByteArray {
        val payloadBuffer = ByteArrayOutputStream()
        DataOutputStream(payloadBuffer).use { output ->
            output.writeByte(version)
            output.write(ByteArray(16) { (it + 1).toByte() }) // grant ID
            output.write(phoneAKey)
            output.write(ByteArray(32) { (it + 33).toByte() }) // peer public key
            output.write(ByteArray(16) { (it + 97).toByte() }) // relay session ID
            val hostBytes = host.toByteArray(Charsets.UTF_8)
            output.writeShort(hostBytes.size)
            output.write(hostBytes)
            output.writeShort(51820)
            output.write(byteArrayOf(10, 77, 0, 1))
            output.write(byteArrayOf(10, 77, 0, 2))
            output.writeShort(mtu)
            output.writeLong(issuedAt)
            output.writeLong(expiresAt)
        }
        return payloadBuffer.toByteArray() + ByteArray(64) { 0x5a }
    }

    private companion object {
        const val NOW = 1_800_000_000L
    }
}
