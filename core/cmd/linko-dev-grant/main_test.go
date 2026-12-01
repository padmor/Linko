package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"testing"
	"time"
)

func testOptions() grantOptions {
	phoneA := make([]byte, 32)
	peer := make([]byte, 32)
	phoneA[0], peer[0] = 1, 2
	return grantOptions{
		phoneAKey: base64.StdEncoding.EncodeToString(phoneA),
		peerKey: base64.StdEncoding.EncodeToString(peer),
		relayHost: "relay.linko.test",
		relayPort: 51820,
		phoneAIp: "10.77.0.1",
		peerIp: "10.77.0.2",
		mtu: 1280,
		lifetime: time.Hour,
	}
}

func TestCreateGrantProducesVerifiableEnvelope(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	options := testOptions()
	now := time.Unix(1_800_000_000, 0).UTC()

	envelope, err := createGrant(options, privateKey, now)
	if err != nil { t.Fatal(err) }
	if len(envelope) < 64 { t.Fatal("grant envelope is too short") }

	payload := envelope[:len(envelope)-ed25519.SignatureSize]
	signature := envelope[len(payload):]
	message := append([]byte(grantDomain), payload...)
	if !ed25519.Verify(publicKey, message, signature) {
		t.Fatal("generated signature did not verify")
	}
	if string(payload[:1]) != string([]byte{1}) {
		t.Fatal("unexpected grant version")
	}
	if got := binary.BigEndian.Uint64(payload[len(payload)-16:len(payload)-8]); got != uint64(now.Unix()) {
		t.Fatalf("issued_at = %d, want %d", got, now.Unix())
	}
	if got := binary.BigEndian.Uint64(payload[len(payload)-8:]); got != uint64(now.Add(time.Hour).Unix()) {
		t.Fatalf("expires_at = %d, want %d", got, now.Add(time.Hour).Unix())
	}
}

func TestCreateGrantRejectsInvalidInputs(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	now := time.Now()
	tests := []struct {
		name string
		change func(*grantOptions)
	}{
		{"invalid phone key", func(o *grantOptions) { o.phoneAKey = "bad" }},
		{"same peer key", func(o *grantOptions) { o.peerKey = o.phoneAKey }},
		{"invalid relay host", func(o *grantOptions) { o.relayHost = "https://relay.example/path" }},
		{"IPv6 relay host", func(o *grantOptions) { o.relayHost = "::1" }},
		{"invalid relay port", func(o *grantOptions) { o.relayPort = 0 }},
		{"invalid tunnel address", func(o *grantOptions) { o.phoneAIp = "127.0.0.1" }},
		{"same tunnel address", func(o *grantOptions) { o.peerIp = o.phoneAIp }},
		{"invalid MTU", func(o *grantOptions) { o.mtu = 1501 }},
		{"excessive lifetime", func(o *grantOptions) { o.lifetime = 25*time.Hour }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options := testOptions()
			test.change(&options)
			if _, err := createGrant(options, privateKey, now); err == nil {
				t.Fatal("invalid grant options were accepted")
			}
		})
	}
}

func TestDecodeKeyRejectsAllZero(t *testing.T) {
	zero := make([]byte, 32)
	if _, err := decodeKey(base64.StdEncoding.EncodeToString(zero)); err == nil {
		t.Fatal("all-zero public key was accepted")
	}
}
