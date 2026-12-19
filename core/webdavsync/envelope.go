package webdavsync

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	archiveVersion              byte = 0x01
	archiveFlagGzip             byte = 0x01
	argonSaltSize                    = 16
	hkdfSaltSize                     = 32
	nonceSize                        = 12
	keySize                          = 32
	headerSize                       = 4 + 1 + 1 + argonSaltSize + hkdfSaltSize + nonceSize
	maxUncompressedArchiveBytes      = 64 << 20 // 64 MiB
)

var (
	archiveMagic = []byte("GSVW")
	hkdfInfo     = []byte("1001SSH-WebDAV-AES256GCM-DataKey-v1")

	ErrEmptySyncPassword        = errors.New("请输入同步密码")
	ErrInvalidArchive           = errors.New("备份文件已损坏或非本软件格式")
	ErrBadSyncPasswordOrTampered = errors.New("同步密码不正确或文件已被篡改")
)

func deriveArchiveDataKey(syncPassword string, argonSalt, hkdfSalt []byte) ([]byte, error) {
	pwBytes := []byte(syncPassword)
	defer clear(pwBytes)

	argonKey := argon2.IDKey(pwBytes, argonSalt, 2, 64*1024, 2, keySize)
	defer clear(argonKey)

	r := hkdf.New(sha256.New, argonKey, hkdfSalt, hkdfInfo)
	dataKey := make([]byte, keySize)
	if _, err := io.ReadFull(r, dataKey); err != nil {
		clear(dataKey)
		return nil, err
	}
	return dataKey, nil
}

// SealArchive serializes, gzip-compresses, and encrypts payload into the exclusive
// GSVW binary envelope using Argon2id + HKDF-SHA256 + AES-256-GCM.
//
// Layout:
//
//	Magic(4:"GSVW") | Version(1) | Flags(1) | ArgonSalt(16) | HKDFSalt(32) | Nonce(12) | Ciphertext+GCMTag(16)
func SealArchive(payload models.WebDAVArchivePayload, syncPassword string) ([]byte, error) {
	if syncPassword == "" {
		return nil, ErrEmptySyncPassword
	}
	if payload.SchemaVersion == 0 {
		payload.SchemaVersion = 1
	}

	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal webdav archive: %w", err)
	}
	defer clear(rawJSON)

	var gzBuf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gzBuf, gzip.DefaultCompression)
	if err != nil {
		return nil, fmt.Errorf("init gzip writer: %w", err)
	}
	if _, err := zw.Write(rawJSON); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("compress webdav archive: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("finish gzip archive: %w", err)
	}
	compressed := gzBuf.Bytes()
	defer clear(compressed)

	argonSalt := make([]byte, argonSaltSize)
	if _, err := io.ReadFull(rand.Reader, argonSalt); err != nil {
		return nil, fmt.Errorf("generate argon salt: %w", err)
	}
	hkdfSalt := make([]byte, hkdfSaltSize)
	if _, err := io.ReadFull(rand.Reader, hkdfSalt); err != nil {
		return nil, fmt.Errorf("generate hkdf salt: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	dataKey, err := deriveArchiveDataKey(syncPassword, argonSalt, hkdfSalt)
	if err != nil {
		return nil, fmt.Errorf("derive archive key: %w", err)
	}
	defer clear(dataKey)

	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, headerSize+len(compressed)+gcm.Overhead())
	out = append(out, archiveMagic...)
	out = append(out, archiveVersion, archiveFlagGzip)
	out = append(out, argonSalt...)
	out = append(out, hkdfSalt...)
	out = append(out, nonce...)

	ciphertext := gcm.Seal(nil, nonce, compressed, out[:headerSize])
	return append(out, ciphertext...), nil
}

// OpenArchive authenticates and decrypts a GSVW binary envelope.
// Any single-byte modification in the header, ciphertext, or GCM tag fails closed.
func OpenArchive(blob []byte, syncPassword string) (models.WebDAVArchivePayload, error) {
	if syncPassword == "" {
		return models.WebDAVArchivePayload{}, ErrEmptySyncPassword
	}
	if len(blob) < headerSize+16 {
		return models.WebDAVArchivePayload{}, ErrInvalidArchive
	}
	if !bytes.Equal(blob[:4], archiveMagic) {
		return models.WebDAVArchivePayload{}, ErrInvalidArchive
	}
	if blob[4] != archiveVersion || blob[5] != archiveFlagGzip {
		return models.WebDAVArchivePayload{}, ErrInvalidArchive
	}

	offset := 6
	argonSalt := blob[offset : offset+argonSaltSize]
	offset += argonSaltSize
	hkdfSalt := blob[offset : offset+hkdfSaltSize]
	offset += hkdfSaltSize
	nonce := blob[offset : offset+nonceSize]
	offset += nonceSize
	ciphertext := blob[offset:]

	dataKey, err := deriveArchiveDataKey(syncPassword, argonSalt, hkdfSalt)
	if err != nil {
		return models.WebDAVArchivePayload{}, fmt.Errorf("derive archive key: %w", err)
	}
	defer clear(dataKey)

	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return models.WebDAVArchivePayload{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return models.WebDAVArchivePayload{}, err
	}

	compressed, err := gcm.Open(nil, nonce, ciphertext, blob[:headerSize])
	if err != nil {
		return models.WebDAVArchivePayload{}, ErrBadSyncPasswordOrTampered
	}
	defer clear(compressed)

	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return models.WebDAVArchivePayload{}, ErrInvalidArchive
	}
	defer zr.Close()

	rawJSON, err := io.ReadAll(io.LimitReader(zr, maxUncompressedArchiveBytes+1))
	if err != nil || len(rawJSON) > maxUncompressedArchiveBytes {
		clear(rawJSON)
		return models.WebDAVArchivePayload{}, ErrInvalidArchive
	}
	defer clear(rawJSON)

	var payload models.WebDAVArchivePayload
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return models.WebDAVArchivePayload{}, ErrInvalidArchive
	}
	if payload.SchemaVersion != 1 {
		return models.WebDAVArchivePayload{}, ErrInvalidArchive
	}
	return payload, nil
}
