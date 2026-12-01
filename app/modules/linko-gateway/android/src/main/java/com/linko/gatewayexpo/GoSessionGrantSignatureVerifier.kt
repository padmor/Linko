package com.linko.gatewayexpo

import com.linko.gateway.SessionGrantSignatureVerifier
import com.linko.mobile.Mobile

/**
 * Uses Go's standard-library Ed25519 verifier. This avoids relying on an
 * Ed25519 JCA provider that is not consistently available on Android 10.
 */
class GoSessionGrantSignatureVerifier : SessionGrantSignatureVerifier {
  override fun verify(
    payload: ByteArray,
    signature: ByteArray,
    trustedPublicKey: ByteArray
  ): Boolean {
    return Mobile.verifyPhoneASessionGrant(payload, signature, trustedPublicKey)
  }
}
