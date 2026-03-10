// Package identity handles X25519 keypair generation, persistence, and the
// portavail1: secret encoding format.
package identity

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/curve25519"
)

const (
	// SecretPrefix is the version prefix for the connection secret.
	SecretPrefix = "portavail1:"
	// KeySize is the size of an X25519 key in bytes.
	KeySize = 32
)

// Keypair holds an X25519 private and public key.
type Keypair struct {
	Private [KeySize]byte
	Public  [KeySize]byte
}

// Generate creates a new random X25519 keypair.
func Generate() (*Keypair, error) {
	var kp Keypair
	if _, err := rand.Read(kp.Private[:]); err != nil {
		return nil, fmt.Errorf("generate keypair: %w", err)
	}
	pub, err := curve25519.X25519(kp.Private[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("derive public key: %w", err)
	}
	copy(kp.Public[:], pub)
	return &kp, nil
}

// Save writes the private key to a file with restrictive permissions.
func (kp *Keypair) Save(path string) error {
	return os.WriteFile(path, kp.Private[:], 0600)
}

// Load reads a private key from a file and derives the public key.
func Load(path string) (*Keypair, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	if len(data) != KeySize {
		return nil, fmt.Errorf("load key: expected %d bytes, got %d", KeySize, len(data))
	}
	var kp Keypair
	copy(kp.Private[:], data)
	pub, err := curve25519.X25519(kp.Private[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("derive public key: %w", err)
	}
	copy(kp.Public[:], pub)
	return &kp, nil
}

// LoadOrGenerate loads a keypair from path, or generates and saves a new one
// if the file does not exist.
func LoadOrGenerate(path string) (*Keypair, error) {
	kp, err := Load(path)
	if err == nil {
		return kp, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		// File exists but is corrupt/unreadable — don't silently overwrite.
		return nil, err
	}
	kp, err = Generate()
	if err != nil {
		return nil, err
	}
	if err := kp.Save(path); err != nil {
		return nil, err
	}
	return kp, nil
}

// EncodeSecret returns the connection secret string for the given public key.
func EncodeSecret(pub [KeySize]byte) string {
	return SecretPrefix + base64.RawStdEncoding.EncodeToString(pub[:])
}

// DecodeSecret parses a connection secret string and returns the 32-byte
// server public key.
func DecodeSecret(secret string) ([KeySize]byte, error) {
	var pub [KeySize]byte
	if len(secret) < len(SecretPrefix) || secret[:len(SecretPrefix)] != SecretPrefix {
		return pub, fmt.Errorf("invalid secret: expected prefix %q", SecretPrefix)
	}
	raw := secret[len(SecretPrefix):]
	decoded, err := base64.RawStdEncoding.DecodeString(raw)
	if err != nil {
		return pub, fmt.Errorf("invalid secret: bad base64: %w", err)
	}
	if len(decoded) != KeySize {
		return pub, fmt.Errorf("invalid secret: expected %d bytes, got %d", KeySize, len(decoded))
	}
	copy(pub[:], decoded)
	return pub, nil
}
