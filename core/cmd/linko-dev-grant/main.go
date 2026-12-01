package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	privateKeyFile = "ed25519-private.pem"
	publicKeyFile  = "ed25519-public.txt"
	grantDomain    = "LINKO_PHONE_A_SESSION_GRANT_V1\x00"
	maxGrantLife   = 24 * time.Hour
)

type grantOptions struct {
	phoneAKey string
	peerKey   string
	relayHost string
	relayPort uint
	phoneAIp  string
	peerIp    string
	mtu       uint
	lifetime  time.Duration
}

func main() {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		fail("cannot locate the current user's local data directory", err)
	}
	defaultDir := filepath.Join(cacheDir, "Linko", "dev-signing")

	keyDir := flag.String("key-dir", defaultDir, "directory containing the local development signing key")
	phoneAKey := flag.String("phone-a-public-key", "", "Phone A WireGuard public key (Base64)")
	peerKey := flag.String("peer-public-key", "", "temporary Phone B WireGuard public key (Base64)")
	relayHost := flag.String("relay-host", "", "relay DNS hostname or IPv4 address")
	relayPort := flag.Uint("relay-port", 0, "relay UDP port (1-65535)")
	phoneAIp := flag.String("phone-a-ip", "", "Phone A tunnel IPv4 address")
	peerIp := flag.String("peer-ip", "", "peer tunnel IPv4 address")
	mtu := flag.Uint("mtu", 1280, "WireGuard tunnel MTU (576-1500)")
	lifetime := flag.Duration("lifetime", time.Hour, "grant lifetime (maximum 24h)")
	output := flag.String("out", "", "optional output file for the Base64 grant envelope")
	flag.Parse()

	options := grantOptions{
		phoneAKey: *phoneAKey,
		peerKey:   *peerKey,
		relayHost: *relayHost,
		relayPort: *relayPort,
		phoneAIp:  *phoneAIp,
		peerIp:    *peerIp,
		mtu:       *mtu,
		lifetime:  *lifetime,
	}
	privateKey, err := loadPrivateKey(*keyDir)
	if err != nil {
		fail("cannot load development signing key", err)
	}
	defer clear(privateKey)

	envelope, err := createGrant(options, privateKey, time.Now())
	if err != nil {
		fail("cannot create session grant", err)
	}
	encoded := base64.RawStdEncoding.EncodeToString(envelope)
	clear(envelope)

	if *output != "" {
		if err := writeGrantFile(*output, encoded+"\n"); err != nil {
			fail("cannot write grant file", err)
		}
		fmt.Println("Signed development grant saved:", *output)
		fmt.Println("The file contains a signed test approval, not a private key.")
		return
	}

	fmt.Println("SIGNED DEVELOPMENT GRANT (Base64)")
	fmt.Println(encoded)
	fmt.Println("Treat this grant as temporary test credentials; do not post it publicly.")
}

func createGrant(options grantOptions, privateKey ed25519.PrivateKey, now time.Time) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("development signing key has an invalid size")
	}
	if options.lifetime <= 0 || options.lifetime > maxGrantLife {
		return nil, errors.New("grant lifetime must be greater than zero and no more than 24 hours")
	}
	if options.relayPort < 1 || options.relayPort > 65535 {
		return nil, errors.New("relay UDP port must be between 1 and 65535")
	}
	if options.mtu < 576 || options.mtu > 1500 {
		return nil, errors.New("MTU must be between 576 and 1500")
	}

	phoneAKey, err := decodeKey(options.phoneAKey)
	if err != nil {
		return nil, fmt.Errorf("Phone A public key: %w", err)
	}
	defer clear(phoneAKey)
	peerKey, err := decodeKey(options.peerKey)
	if err != nil {
		return nil, fmt.Errorf("peer public key: %w", err)
	}
	defer clear(peerKey)
	if equalBytes(phoneAKey, peerKey) {
		return nil, errors.New("Phone A and peer public keys must differ")
	}

	host, err := validateRelayHost(options.relayHost)
	if err != nil {
		return nil, err
	}
	phoneAIp := net.ParseIP(options.phoneAIp).To4()
	peerIp := net.ParseIP(options.peerIp).To4()
	if !validTunnelIPv4(phoneAIp) || !validTunnelIPv4(peerIp) {
		return nil, errors.New("tunnel addresses must be valid unicast IPv4 addresses")
	}
	if phoneAIp.Equal(peerIp) {
		return nil, errors.New("Phone A and peer tunnel addresses must differ")
	}

	grantID := make([]byte, 16)
	sessionID := make([]byte, 16)
	if _, err := rand.Read(grantID); err != nil {
		return nil, fmt.Errorf("generate grant ID: %w", err)
	}
	if _, err := rand.Read(sessionID); err != nil {
		clear(grantID)
		return nil, fmt.Errorf("generate relay session ID: %w", err)
	}
	defer clear(grantID)
	defer clear(sessionID)

	hostBytes := []byte(host)
	if len(hostBytes) == 0 || len(hostBytes) > 253 {
		return nil, errors.New("relay host must encode to 1-253 UTF-8 bytes")
	}

	issuedAt := now.Unix()
	expiresAt := now.Add(options.lifetime).Unix()
	payload := make([]byte, 0, 1+16+32+32+16+2+len(hostBytes)+2+4+4+2+8+8)
	payload = append(payload, 1)
	payload = append(payload, grantID...)
	payload = append(payload, phoneAKey...)
	payload = append(payload, peerKey...)
	payload = append(payload, sessionID...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(len(hostBytes)))
	payload = append(payload, hostBytes...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(options.relayPort))
	payload = append(payload, phoneAIp...)
	payload = append(payload, peerIp...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(options.mtu))
	payload = binary.BigEndian.AppendUint64(payload, uint64(issuedAt))
	payload = binary.BigEndian.AppendUint64(payload, uint64(expiresAt))

	message := make([]byte, 0, len(grantDomain)+len(payload))
	message = append(message, grantDomain...)
	message = append(message, payload...)
	signature := ed25519.Sign(privateKey, message)
	clear(message)

	envelope := make([]byte, 0, len(payload)+ed25519.SignatureSize)
	envelope = append(envelope, payload...)
	envelope = append(envelope, signature...)
	clear(payload)
	clear(signature)
	return envelope, nil
}

func loadPrivateKey(directory string) (ed25519.PrivateKey, error) {
	if directory == "" {
		return nil, errors.New("key directory is required")
	}
	path := filepath.Join(directory, privateKeyFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer clear(data)

	block, rest := pem.Decode(data)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("private key file is not a clean PKCS#8 PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("stored key is not a valid Ed25519 private key")
	}
	return append(ed25519.PrivateKey(nil), privateKey...), nil
}

func decodeKey(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(value))
	}
	if err != nil || len(decoded) != 32 {
		clear(decoded)
		return nil, errors.New("expected a 32-byte Base64 WireGuard public key")
	}
	if allZero(decoded) {
		clear(decoded)
		return nil, errors.New("public key must not be all zero")
	}
	return decoded, nil
}

func validateRelayHost(value string) (string, error) {
	host := strings.TrimSpace(value)
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " /:@\\\t\r\n") {
		return "", errors.New("relay host must be a DNS hostname or IPv4 address, without URL scheme or port")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return "", errors.New("IPv6 relay addresses are not supported by this grant format")
		}
		return ip.To4().String(), nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return "", errors.New("relay hostname is invalid")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("relay hostname is invalid")
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') && character != '-' {
				return "", errors.New("relay hostname must use ASCII DNS characters")
			}
		}
	}
	return host, nil
}

func validTunnelIPv4(ip net.IP) bool {
	if len(ip) != net.IPv4len {
		return false
	}
	first := ip[0]
	if first == 0 || first == 127 || first >= 224 || (first == 169 && ip[1] == 254) {
		return false
	}
	if ip.Equal(net.IPv4bcast) {
		return false
	}
	return true
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}

func allZero(value []byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined == 0
}

func writeGrantFile(path, contents string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create output without overwrite: %w", err)
	}
	if _, err := file.WriteString(contents); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

func fail(message string, err error) {
	fmt.Fprintln(os.Stderr, message+":", err)
	os.Exit(1)
}
