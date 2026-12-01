package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateCreatesMatchingKeyPairAndDoesNotOverwrite(t *testing.T) {
	directory := t.TempDir()
	publicText, err := generate(directory)
	if err != nil {
		t.Fatal(err)
	}

	publicBytes, err := base64.RawStdEncoding.DecodeString(publicText)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	if len(publicBytes) != ed25519.PublicKeySize {
		t.Fatalf("public key length = %d, want %d", len(publicBytes), ed25519.PublicKeySize)
	}

	privateBytes, err := os.ReadFile(filepath.Join(directory, privateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(privateBytes)
	if block == nil {
		t.Fatal("private key is not valid PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		t.Fatal("stored private key is not Ed25519")
	}
	if !ed25519.PublicKey(privateKey.Public().(ed25519.PublicKey)).Equal(ed25519.PublicKey(publicBytes)) {
		t.Fatal("stored public and private keys do not match")
	}

	if _, err := generate(directory); err == nil {
		t.Fatal("second generation unexpectedly overwrote existing keys")
	}
}

func TestGenerateRejectsEmptyDirectory(t *testing.T) {
	if _, err := generate(""); err == nil {
		t.Fatal("empty directory was accepted")
	}
}
