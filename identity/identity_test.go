package identity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateKeypair(t *testing.T) {
	kp, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if kp.Private == [KeySize]byte{} {
		t.Error("private key is all zeros")
	}
	if kp.Public == [KeySize]byte{} {
		t.Error("public key is all zeros")
	}
	if kp.Private == kp.Public {
		t.Error("private and public keys are identical")
	}
}

func TestGenerateKeypairUniqueness(t *testing.T) {
	kp1, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	kp2, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if kp1.Private == kp2.Private {
		t.Error("two generated keypairs have identical private keys")
	}
	if kp1.Public == kp2.Public {
		t.Error("two generated keypairs have identical public keys")
	}
}

func TestSaveLoadRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.key")

	kp, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := kp.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Private != kp.Private {
		t.Error("loaded private key doesn't match")
	}
	if loaded.Public != kp.Public {
		t.Error("loaded public key doesn't match")
	}
}

func TestSaveFilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.key")

	kp, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if err := kp.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	perm := info.Mode().Perm()
	if perm != 0600 {
		t.Errorf("expected permissions 0600, got %04o", perm)
	}
}

func TestLoadNonexistent(t *testing.T) {
	_, err := Load("/nonexistent/path/key.bin")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}

func TestLoadCorruptFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corrupt.key")

	// Too short.
	if err := os.WriteFile(path, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Error("expected error for short file")
	}

	// Too long.
	if err := os.WriteFile(path, make([]byte, 64), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(path)
	if err == nil {
		t.Error("expected error for oversized file")
	}
}

func TestLoadOrGenerate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auto.key")

	// First call: generates.
	kp1, err := LoadOrGenerate(path)
	if err != nil {
		t.Fatalf("LoadOrGenerate (new): %v", err)
	}
	if kp1.Public == [KeySize]byte{} {
		t.Error("generated key has zero public key")
	}

	// Second call: loads existing.
	kp2, err := LoadOrGenerate(path)
	if err != nil {
		t.Fatalf("LoadOrGenerate (existing): %v", err)
	}
	if kp1.Private != kp2.Private {
		t.Error("loaded key doesn't match generated key")
	}
}

func TestEncodeSecret(t *testing.T) {
	var pub [KeySize]byte
	for i := range pub {
		pub[i] = byte(i)
	}
	secret := EncodeSecret(pub)
	if len(secret) <= len(SecretPrefix) {
		t.Fatalf("secret too short: %q", secret)
	}
	if secret[:len(SecretPrefix)] != SecretPrefix {
		t.Errorf("missing prefix: %q", secret)
	}
}

func TestDecodeSecretRoundtrip(t *testing.T) {
	var pub [KeySize]byte
	for i := range pub {
		pub[i] = byte(i * 7)
	}
	secret := EncodeSecret(pub)
	decoded, err := DecodeSecret(secret)
	if err != nil {
		t.Fatalf("DecodeSecret: %v", err)
	}
	if decoded != pub {
		t.Error("roundtrip failed: decoded key doesn't match original")
	}
}

func TestDecodeSecretBadPrefix(t *testing.T) {
	cases := []string{
		"portavail2:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"garbage:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"",
		"portavail1",
	}
	for _, c := range cases {
		_, err := DecodeSecret(c)
		if err == nil {
			t.Errorf("expected error for %q", c)
		}
	}
}

func TestDecodeSecretBadBase64(t *testing.T) {
	_, err := DecodeSecret("portavail1:!!!invalid!!!")
	if err == nil {
		t.Error("expected error for bad base64")
	}
}

func TestDecodeSecretWrongLength(t *testing.T) {
	// Valid base64 but only 16 bytes.
	_, err := DecodeSecret("portavail1:AAAAAAAAAAAAAAAAAAAAAA")
	if err == nil {
		t.Error("expected error for wrong-length key")
	}
}
