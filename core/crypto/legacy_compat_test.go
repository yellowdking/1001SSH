package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func sealLegacyV1ForTest(t *testing.T, p KeyProtector, plaintext []byte) []byte {
	t.Helper()
	masterKey := make([]byte, masterKeySize)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	wrappedKey, err := p.Protect(masterKey)
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		t.Fatalf("rand salt: %v", err)
	}
	dataKey, err := deriveLegacyDataKeyV1(masterKey, salt)
	if err != nil {
		t.Fatalf("deriveLegacyDataKeyV1: %v", err)
	}
	gcm, err := newAESGCM(dataKey)
	if err != nil {
		t.Fatalf("newAESGCM: %v", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatalf("rand nonce: %v", err)
	}
	headerLen := 4 + 4 + len(wrappedKey) + saltSize + nonceSize
	out := make([]byte, 0, headerLen+len(plaintext)+gcm.Overhead())
	out = append(out, vaultMagicV1...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(wrappedKey)))
	out = append(out, lenBuf[:]...)
	out = append(out, wrappedKey...)
	out = append(out, salt...)
	out = append(out, nonce...)
	return append(out, gcm.Seal(nil, nonce, plaintext, out[:headerLen])...)
}

func sealLegacyV2ForTest(t *testing.T, p KeyProtector, plaintext []byte, password string) []byte {
	t.Helper()
	mode := ModeDPAPI
	var pwSalt, pwKey []byte
	if password != "" {
		var err error
		pwKey, pwSalt, err = DerivePasswordKey(password, nil)
		if err != nil {
			t.Fatalf("DerivePasswordKey: %v", err)
		}
		mode = ModePasswordDPAPI
	}
	masterKey := make([]byte, masterKeySize)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		t.Fatalf("rand masterKey: %v", err)
	}
	wrappedKey, err := p.Protect(masterKey)
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		t.Fatalf("rand salt: %v", err)
	}
	keyMaterial := masterKey
	if mode == ModePasswordDPAPI {
		keyMaterial = xorKeyMaterial(masterKey, pwKey)
	}
	dataKey, err := deriveDataKeyV2WithPrefix(keyMaterial, salt, mode, "GravitySSH")
	if err != nil {
		t.Fatalf("deriveDataKeyV2WithPrefix: %v", err)
	}
	gcm, err := newAESGCM(dataKey)
	if err != nil {
		t.Fatalf("newAESGCM: %v", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatalf("rand nonce: %v", err)
	}
	headerLen := 4 + 1 + 1 + 4 + len(wrappedKey) + 1 + len(pwSalt) + saltSize + nonceSize
	out := make([]byte, 0, headerLen+len(plaintext)+gcm.Overhead())
	out = append(out, vaultMagicV2...)
	out = append(out, mode, 0x00)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(wrappedKey)))
	out = append(out, lenBuf[:]...)
	out = append(out, wrappedKey...)
	out = append(out, byte(len(pwSalt)))
	out = append(out, pwSalt...)
	out = append(out, salt...)
	out = append(out, nonce...)
	return append(out, gcm.Seal(nil, nonce, plaintext, out[:headerLen])...)
}

func TestLegacyGravitySSHVaultDecryptFallback(t *testing.T) {
	prot, err := NewRawKeyProtector(bytes.Repeat([]byte{0xab}, masterKeySize))
	if err != nil {
		t.Fatalf("NewRawKeyProtector: %v", err)
	}
	enc := NewEnvelopeCrypto(prot)
	want := []byte(`{"version":6,"servers":[{"name":"legacy"}]}`)

	v1 := sealLegacyV1ForTest(t, prot, want)
	gotV1, err := enc.Open(v1)
	if err != nil {
		t.Fatalf("Open(legacy v1) failed: %v", err)
	}
	if !bytes.Equal(gotV1, want) {
		t.Fatalf("legacy v1 mismatch: %q", gotV1)
	}

	v2NoPW := sealLegacyV2ForTest(t, prot, want, "")
	gotV2NoPW, err := enc.Open(v2NoPW)
	if err != nil {
		t.Fatalf("Open(legacy v2 no-pw) failed: %v", err)
	}
	if !bytes.Equal(gotV2NoPW, want) {
		t.Fatalf("legacy v2 no-pw mismatch: %q", gotV2NoPW)
	}

	v2PW := sealLegacyV2ForTest(t, prot, want, "secret-123")
	if _, _, _, err := enc.OpenWithPasswordAndKey(v2PW, "wrong"); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("expected ErrWrongPassword, got %v", err)
	}
	gotV2PW, pwSalt, pwKey, err := enc.OpenWithPasswordAndKey(v2PW, "secret-123")
	if err != nil {
		t.Fatalf("OpenWithPasswordAndKey(legacy v2 pw) failed: %v", err)
	}
	if !bytes.Equal(gotV2PW, want) {
		t.Fatalf("legacy v2 pw mismatch: %q", gotV2PW)
	}
	gotCached, err := enc.OpenV2WithCachedKey(v2PW, pwSalt, pwKey)
	if err != nil || !bytes.Equal(gotCached, want) {
		t.Fatalf("OpenV2WithCachedKey(legacy v2 pw) failed: %v", err)
	}

	// Verify new seals use 1001SSH HKDF info rather than legacy GravitySSH info.
	freshV2, err := enc.Seal(want)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	wrappedLen := int(binary.BigEndian.Uint32(freshV2[6:10]))
	offset := 10
	wrapped := freshV2[offset : offset+wrappedLen]
	offset += wrappedLen
	pwSaltLen := int(freshV2[offset])
	offset += 1 + pwSaltLen
	salt := freshV2[offset : offset+saltSize]
	offset += saltSize
	nonce := freshV2[offset : offset+nonceSize]
	offset += nonceSize
	ciphertext := freshV2[offset:]
	mk, err := prot.Unprotect(wrapped)
	if err != nil {
		t.Fatalf("Unprotect: %v", err)
	}
	legacyKey, err := deriveDataKeyV2WithPrefix(mk, salt, ModeDPAPI, "GravitySSH")
	if err != nil {
		t.Fatalf("deriveDataKeyV2WithPrefix: %v", err)
	}
	gcm, _ := newAESGCM(legacyKey)
	if _, err := gcm.Open(nil, nonce, ciphertext, freshV2[:offset]); err == nil {
		t.Fatal("fresh Seal must NOT decrypt with legacy GravitySSH HKDF info")
	}
}
