package mobile

import (
	"crypto/ed25519"
	"errors"
)

var sessionGrantDomain = []byte("LINKO_PHONE_A_SESSION_GRANT_V1\x00")

// VerifyPhoneASessionGrant verifies a v1 Phone A session grant using the
// control-plane Ed25519 public key. The signature covers the domain separator
// followed by the exact payload bytes; callers must not re-encode the payload.
func VerifyPhoneASessionGrant(payload, signature, publicKey []byte) bool {
	if len(payload) == 0 || len(payload) > 448 {
		return false
	}
	if len(signature) != ed25519.SignatureSize || len(publicKey) != ed25519.PublicKeySize {
		return false
	}

	message := make([]byte, 0, len(sessionGrantDomain)+len(payload))
	message = append(message, sessionGrantDomain...)
	message = append(message, payload...)
	valid := ed25519.Verify(ed25519.PublicKey(publicKey), message, signature)
	clear(message)
	return valid
}

// ValidateSessionGrantKeySizes is kept internal for tests and future protocol
// adapters; malformed key material must never reach the verifier.
func validateSessionGrantKeySizes(signature, publicKey []byte) error {
	if len(signature) != ed25519.SignatureSize || len(publicKey) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 key or signature size")
	}
	return nil
}
