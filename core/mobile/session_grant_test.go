package mobile

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestVerifyPhoneASessionGrant(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	payload := []byte{1, 2, 3, 4}
	message := append(append([]byte(nil), sessionGrantDomain...), payload...)
	signature := ed25519.Sign(privateKey, message)

	if !VerifyPhoneASessionGrant(payload, signature, publicKey) {
		t.Fatal("valid signed grant was rejected")
	}
	payload[0] ^= 0xff
	if VerifyPhoneASessionGrant(payload, signature, publicKey) {
		t.Fatal("modified grant payload was accepted")
	}
}

func TestVerifyPhoneASessionGrantRejectsMalformedInputs(t *testing.T) {
	for _, test := range []struct{name string; payload, signature, publicKey []byte}{
		{"empty payload", nil, make([]byte, ed25519.SignatureSize), make([]byte, ed25519.PublicKeySize)},
		{"short signature", []byte{1}, []byte{1}, make([]byte, ed25519.PublicKeySize)},
		{"short public key", []byte{1}, make([]byte, ed25519.SignatureSize), []byte{1}},
		{"oversized payload", make([]byte, 449), make([]byte, ed25519.SignatureSize), make([]byte, ed25519.PublicKeySize)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if VerifyPhoneASessionGrant(test.payload, test.signature, test.publicKey) {
				t.Fatal("malformed grant was accepted")
			}
		})
	}
}
