package com.linko.gateway

/**
 * Promotes a pending Phone A identity to an approved session only after the
 * grant verifier has authenticated and validated every field.
 *
 * Construct this only with the trusted signing key provisioned by a release
 * that is paired with the control-plane signing key. No key is accepted from
 * the incoming grant or from JavaScript.
 */
class PhoneASessionGrantInstaller(
    private val pendingKeyStore: PendingPhoneAKeyStore,
    private val credentialStore: GatewayCredentialStore,
    private val verifier: PhoneASessionGrantVerifier
) {
    fun install(envelope: ByteArray, nowEpochSeconds: Long): Boolean {
        var installed = false
        val identityFound = pendingKeyStore.withKeyPair { privateKey, publicKey ->
            val credentials = verifier.verifyAndCreateCredentials(
                envelope = envelope,
                expectedPhoneAPublicKey = publicKey,
                phoneAPrivateKey = privateKey,
                nowEpochSeconds = nowEpochSeconds
            )
            try {
                credentialStore.save(credentials)
                installed = true
            } finally {
                credentials.close()
            }
        }
        return identityFound && installed
    }
}
