package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestNewRawKeyProtectorRoundTripAndTamperRejection(t *testing.T) {
	if _, err := NewRawKeyProtector(nil); err == nil {
		t.Fatal("expected error for nil key")
	}
	if _, err := NewRawKeyProtector(make([]byte, 16)); err == nil {
		t.Fatal("expected error for 16-byte key")
	}

	keyA := make([]byte, 32)
	if _, err := rand.Read(keyA); err != nil {
		t.Fatal(err)
	}
	origKeyA := append([]byte(nil), keyA...)

	protA, err := NewRawKeyProtector(keyA)
	if err != nil {
		t.Fatalf("NewRawKeyProtector failed: %v", err)
	}
	// Mutating caller slice must not affect protector's copied key.
	clear(keyA)

	if !protA.IsMachineBound() || !protA.IsUserBound() || protA.EngineName() == "" {
		t.Fatal("unexpected protector metadata")
	}

	enc := NewEnvelopeCrypto(protA)
	secret := []byte(`{"version":6,"servers":[{"host":"10.0.0.1"}]}`)

	// Mode 0x01 (Keychain-only)
	blob1, err := enc.Seal(secret)
	if err != nil {
		t.Fatalf("Seal Mode 0x01 failed: %v", err)
	}
	opened1, err := enc.Open(blob1)
	if err != nil || !bytes.Equal(opened1, secret) {
		t.Fatalf("Open Mode 0x01 mismatch: err=%v", err)
	}

	// Mode 0x02 (Argon2id + Keychain dual-layer)
	blob2, err := enc.SealWithPassword(secret, "ios-master-pw")
	if err != nil {
		t.Fatalf("SealWithPassword Mode 0x02 failed: %v", err)
	}
	if _, err := enc.Open(blob2); !errors.Is(err, ErrPasswordRequired) {
		t.Fatalf("expected ErrPasswordRequired, got %v", err)
	}
	opened2, err := enc.OpenWithPassword(blob2, "ios-master-pw")
	if err != nil || !bytes.Equal(opened2, secret) {
		t.Fatalf("OpenWithPassword Mode 0x02 mismatch: err=%v", err)
	}

	// Different 32B device key must fail decryption even with the right user password!
	otherKey := append([]byte(nil), origKeyA...)
	otherKey[0] ^= 0xff
	protB, _ := NewRawKeyProtector(otherKey)
	encB := NewEnvelopeCrypto(protB)
	if _, err := encB.OpenWithPassword(blob2, "ios-master-pw"); err == nil {
		t.Fatal("expected decryption failure with wrong 32B Keychain key")
	}
}
