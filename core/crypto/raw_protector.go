package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
)

type rawKeyProtector struct {
	key [masterKeySize]byte
}

// NewRawKeyProtector constructs an AES-256-GCM KeyProtector backed by a raw 32-byte key
// managed in the iOS Keychain (never persisted to disk by Go).
func NewRawKeyProtector(key32 []byte) (KeyProtector, error) {
	if len(key32) != masterKeySize {
		return nil, errors.New("raw key protector requires a 32-byte key")
	}
	var p rawKeyProtector
	copy(p.key[:], key32)
	return &p, nil
}

func (p *rawKeyProtector) Protect(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(p.key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, []byte("GSV1-WRAP")), nil
}

func (p *rawKeyProtector) Unprotect(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(p.key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("wrapped key too short")
	}
	nonce := ciphertext[:gcm.NonceSize()]
	return gcm.Open(nil, nonce, ciphertext[gcm.NonceSize():], []byte("GSV1-WRAP"))
}

func (p *rawKeyProtector) EngineName() string {
	return "Hardware Keystore + AES-256-GCM"
}

func (p *rawKeyProtector) IsMachineBound() bool { return true }
func (p *rawKeyProtector) IsUserBound() bool    { return true }
