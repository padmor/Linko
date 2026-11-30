package mobile

import "testing"

func TestGeneratePhoneAKeyPair(t *testing.T) {
	pair, err := GeneratePhoneAKeyPair()
	if err != nil {
		t.Fatalf("GeneratePhoneAKeyPair() error = %v", err)
	}
	defer clear(pair)

	if len(pair) != wireGuardKeySize*2 {
		t.Fatalf("key pair length = %d, want %d", len(pair), wireGuardKeySize*2)
	}
	privateKey := pair[:wireGuardKeySize]
	publicKey := pair[wireGuardKeySize:]
	if allZero(privateKey) || allZero(publicKey) {
		t.Fatal("generated key pair contains an all-zero key")
	}

	anotherPair, err := GeneratePhoneAKeyPair()
	if err != nil {
		t.Fatalf("second GeneratePhoneAKeyPair() error = %v", err)
	}
	defer clear(anotherPair)
	if string(pair) == string(anotherPair) {
		t.Fatal("two generated key pairs unexpectedly match")
	}
}

func allZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}
