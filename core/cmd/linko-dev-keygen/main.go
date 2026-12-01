package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

const (
	privateKeyFile = "ed25519-private.pem"
	publicKeyFile  = "ed25519-public.txt"
)

// generate creates a one-time development signing identity. It never
// overwrites existing key material and never prints or returns the private key.
func generate(directory string) (string, error) {
	if directory == "" {
		return "", errors.New("key directory is required")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", fmt.Errorf("create key directory: %w", err)
	}

	privatePath := filepath.Join(directory, privateKeyFile)
	publicPath := filepath.Join(directory, publicKeyFile)
	if _, err := os.Stat(privatePath); err == nil {
		return "", fmt.Errorf("private key already exists at %s; refusing to overwrite", privatePath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect private key path: %w", err)
	}
	if _, err := os.Stat(publicPath); err == nil {
		return "", fmt.Errorf("public key already exists at %s; refusing to overwrite", publicPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect public key path: %w", err)
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate Ed25519 key: %w", err)
	}
	defer clear(privateKey)

	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return "", fmt.Errorf("encode private key: %w", err)
	}
	defer clear(der)

	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(privatePEM)

	// O_EXCL is important: an existing key must never be silently replaced.
	privateFile, err := os.OpenFile(privatePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create private key file: %w", err)
	}
	if _, err = privateFile.Write(privatePEM); err != nil {
		_ = privateFile.Close()
		_ = os.Remove(privatePath)
		return "", fmt.Errorf("write private key file: %w", err)
	}
	if err = privateFile.Sync(); err != nil {
		_ = privateFile.Close()
		_ = os.Remove(privatePath)
		return "", fmt.Errorf("sync private key file: %w", err)
	}
	if err = privateFile.Close(); err != nil {
		_ = os.Remove(privatePath)
		return "", fmt.Errorf("close private key file: %w", err)
	}

	publicText := base64.RawStdEncoding.EncodeToString(publicKey) + "\n"
	publicFile, err := os.OpenFile(publicPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = os.Remove(privatePath)
		return "", fmt.Errorf("create public key file: %w", err)
	}
	if _, err = publicFile.WriteString(publicText); err != nil {
		_ = publicFile.Close()
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return "", fmt.Errorf("write public key file: %w", err)
	}
	if err = publicFile.Sync(); err != nil {
		_ = publicFile.Close()
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return "", fmt.Errorf("sync public key file: %w", err)
	}
	if err = publicFile.Close(); err != nil {
		_ = os.Remove(publicPath)
		_ = os.Remove(privatePath)
		return "", fmt.Errorf("close public key file: %w", err)
	}

	return base64.RawStdEncoding.EncodeToString(publicKey), nil
}

func main() {
	configDir, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot locate the current user's configuration directory:", err)
		os.Exit(1)
	}
	defaultDir := filepath.Join(configDir, "Linko", "dev-signing")
	outputDir := flag.String("out", defaultDir, "directory for the local development signing identity")
	flag.Parse()

	publicKey, err := generate(*outputDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Development signing identity was not created:", err)
		os.Exit(1)
	}

	fmt.Println("Development signing identity created.")
	fmt.Println("Private key: stored locally; never share or commit it.")
	fmt.Println("Public key (safe to share with the Linko development build):")
	fmt.Println(publicKey)
	fmt.Println("Directory:", *outputDir)
}
