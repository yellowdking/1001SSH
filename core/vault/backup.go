package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/crypto"
	"github.com/yellowdking/1001SSH/core/models"
)

const (
	BackupFormatV1     = "1001ssh.backup.v1"
	MaxBackupFileBytes = 16 << 20
	backupNonceSize    = 12
)

func zeroSyncBundle(b *models.SyncBundle) {
	if b == nil {
		return
	}
	clear(b.Servers)
	clear(b.SSHKeys)
	clear(b.Shortcuts)
	clear(b.Templates)
	clear(b.Tunnels)
	clear(b.Tombstones)
	*b = models.SyncBundle{}
}

type backupPayload struct {
	Bundle   models.SyncBundle   `json:"bundle"`
	Settings *models.AppSettings `json:"settings,omitempty"`
}

type backupEnvelope struct {
	Format     string              `json:"format"`
	ExportedAt string              `json:"exportedAt,omitempty"`
	Encrypted  bool                `json:"encrypted"`
	Bundle     *models.SyncBundle  `json:"bundle,omitempty"`
	Settings   *models.AppSettings `json:"settings,omitempty"`
	Salt       string              `json:"salt,omitempty"`
	Nonce      string              `json:"nonce,omitempty"`
	Ciphertext string              `json:"ciphertext,omitempty"`
}

func encryptBackupPayload(plain []byte, password string) (saltB64, nonceB64, ctB64 string, err error) {
	pwKey, pwSalt, err := crypto.DerivePasswordKey(password, nil)
	if err != nil {
		return "", "", "", err
	}
	defer clear(pwKey)

	block, err := aes.NewCipher(pwKey)
	if err != nil {
		return "", "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", "", err
	}
	nonce := make([]byte, backupNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", "", "", fmt.Errorf("generate backup nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plain, []byte(BackupFormatV1))
	return base64.StdEncoding.EncodeToString(pwSalt),
		base64.StdEncoding.EncodeToString(nonce),
		base64.StdEncoding.EncodeToString(ct),
		nil
}

func decryptBackupPayload(saltB64, nonceB64, ctB64, password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("需要输入备份密码")
	}
	salt, err := base64.StdEncoding.DecodeString(strings.TrimSpace(saltB64))
	if err != nil {
		return nil, errors.New("备份文件已损坏")
	}
	nonce, err := base64.StdEncoding.DecodeString(strings.TrimSpace(nonceB64))
	if err != nil || len(nonce) != backupNonceSize {
		return nil, errors.New("备份文件已损坏")
	}
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ctB64))
	if err != nil || len(ct) < 16 {
		return nil, errors.New("备份文件已损坏")
	}
	pwKey, _, err := crypto.DerivePasswordKey(password, salt)
	if err != nil {
		return nil, errors.New("备份文件已损坏")
	}
	defer clear(pwKey)

	block, err := aes.NewCipher(pwKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(BackupFormatV1))
	if err != nil {
		return nil, errors.New("备份密码错误或文件已损坏")
	}
	return plain, nil
}

// ExportBackupBytes serializes the unlocked vault configuration into a portable 1001ssh.backup.v1 JSON document.
// If password is non-empty, the inner bundle and settings are encrypted with Argon2id + AES-256-GCM.
func (s *Store) ExportBackupBytes(sourceDevice, password string) ([]byte, models.BackupExportResult, error) {
	bundle, err := s.ExportSyncBundle(sourceDevice)
	if err != nil {
		return nil, models.BackupExportResult{}, err
	}
	settings := s.GetSettings()
	settings.SyncRelayURL = ""

	res := models.BackupExportResult{
		Encrypted:     password != "",
		ServerCount:   len(bundle.Servers),
		KeyCount:      len(bundle.SSHKeys),
		ShortcutCount: len(bundle.Shortcuts),
		TemplateCount: len(bundle.Templates),
		TunnelCount:   len(bundle.Tunnels),
	}

	if password == "" {
		env := backupEnvelope{
			Format:     BackupFormatV1,
			ExportedAt: bundle.ExportedAt,
			Encrypted:  false,
			Bundle:     &bundle,
			Settings:   &settings,
		}
		raw, err := json.MarshalIndent(env, "", "  ")
		zeroSyncBundle(&bundle)
		if err != nil {
			return nil, models.BackupExportResult{}, fmt.Errorf("编码备份失败: %w", err)
		}
		return raw, res, nil
	}

	innerPlain, err := json.Marshal(backupPayload{
		Bundle:   bundle,
		Settings: &settings,
	})
	zeroSyncBundle(&bundle)
	if err != nil {
		return nil, models.BackupExportResult{}, fmt.Errorf("编码备份失败: %w", err)
	}
	defer clear(innerPlain)

	saltB64, nonceB64, ctB64, err := encryptBackupPayload(innerPlain, password)
	if err != nil {
		return nil, models.BackupExportResult{}, fmt.Errorf("加密备份失败: %w", err)
	}
	env := backupEnvelope{
		Format:     BackupFormatV1,
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Encrypted:  true,
		Salt:       saltB64,
		Nonce:      nonceB64,
		Ciphertext: ctB64,
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, models.BackupExportResult{}, fmt.Errorf("编码备份失败: %w", err)
	}
	return raw, res, nil
}

func decodeRawBackupEnvelope(raw []byte) (backupEnvelope, *models.SyncBundle, error) {
	if len(raw) == 0 {
		return backupEnvelope{}, nil, errors.New("备份文件为空")
	}
	if len(raw) > MaxBackupFileBytes {
		return backupEnvelope{}, nil, errors.New("备份文件超过 16 MiB 限制")
	}
	var env backupEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return backupEnvelope{}, nil, errors.New("备份文件不是有效的 JSON")
	}
	if env.Format == BackupFormatV1 {
		return env, nil, nil
	}
	var direct models.SyncBundle
	if err := json.Unmarshal(raw, &direct); err == nil && direct.SchemaVersion >= 1 && direct.SchemaVersion <= 2 &&
		(direct.Servers != nil || direct.SSHKeys != nil || direct.Shortcuts != nil || direct.Templates != nil || direct.Tunnels != nil) {
		return backupEnvelope{}, &direct, nil
	}
	return backupEnvelope{}, nil, errors.New("无效的备份文件格式")
}

// InspectBackupBytes validates a backup document and returns summary metadata without decrypting.
func InspectBackupBytes(raw []byte) (models.BackupInspectResult, error) {
	env, direct, err := decodeRawBackupEnvelope(raw)
	if err != nil {
		return models.BackupInspectResult{}, err
	}
	if direct != nil {
		res := models.BackupInspectResult{
			Encrypted:     false,
			ExportedAt:    direct.ExportedAt,
			SourceDevice:  direct.SourceDevice,
			ServerCount:   len(direct.Servers),
			KeyCount:      len(direct.SSHKeys),
			ShortcutCount: len(direct.Shortcuts),
			TemplateCount: len(direct.Templates),
			TunnelCount:   len(direct.Tunnels),
		}
		zeroSyncBundle(direct)
		return res, nil
	}
	if env.Encrypted {
		if strings.TrimSpace(env.Salt) == "" || strings.TrimSpace(env.Nonce) == "" || strings.TrimSpace(env.Ciphertext) == "" {
			return models.BackupInspectResult{}, errors.New("加密备份文件字段不完整")
		}
		return models.BackupInspectResult{
			Encrypted:  true,
			ExportedAt: env.ExportedAt,
		}, nil
	}
	if env.Bundle == nil {
		return models.BackupInspectResult{}, errors.New("备份文件缺少配置数据")
	}
	res := models.BackupInspectResult{
		Encrypted:     false,
		ExportedAt:    env.ExportedAt,
		SourceDevice:  env.Bundle.SourceDevice,
		ServerCount:   len(env.Bundle.Servers),
		KeyCount:      len(env.Bundle.SSHKeys),
		ShortcutCount: len(env.Bundle.Shortcuts),
		TemplateCount: len(env.Bundle.Templates),
		TunnelCount:   len(env.Bundle.Tunnels),
		HasSettings:   env.Settings != nil,
	}
	if res.ExportedAt == "" {
		res.ExportedAt = env.Bundle.ExportedAt
	}
	zeroSyncBundle(env.Bundle)
	return res, nil
}

// ImportBackupBytes decrypts (when needed) and imports a portable backup into the unlocked vault.
// Mode must be "merge" (default) or "overwrite".
func (s *Store) ImportBackupBytes(raw []byte, password, mode string) (models.SyncImportSummary, error) {
	s.mu.RLock()
	closed, locked := s.closed, s.locked
	s.mu.RUnlock()
	if closed {
		return models.SyncImportSummary{}, errVaultClosed
	}
	if locked {
		return models.SyncImportSummary{}, errVaultLocked
	}

	env, direct, err := decodeRawBackupEnvelope(raw)
	if err != nil {
		return models.SyncImportSummary{}, err
	}

	var payload backupPayload
	switch {
	case direct != nil:
		payload.Bundle = *direct
	case env.Encrypted:
		plain, err := decryptBackupPayload(env.Salt, env.Nonce, env.Ciphertext, password)
		if err != nil {
			return models.SyncImportSummary{}, err
		}
		defer clear(plain)
		if err := json.Unmarshal(plain, &payload); err != nil {
			return models.SyncImportSummary{}, errors.New("备份内容解析失败")
		}
	default:
		if env.Bundle == nil {
			return models.SyncImportSummary{}, errors.New("备份文件缺少配置数据")
		}
		payload.Bundle = *env.Bundle
		payload.Settings = env.Settings
	}
	defer zeroSyncBundle(&payload.Bundle)

	summary, err := s.ImportSyncBundle(payload.Bundle, mode)
	if err != nil {
		return models.SyncImportSummary{}, err
	}

	if strings.EqualFold(strings.TrimSpace(mode), "overwrite") && payload.Settings != nil {
		nextSettings := *payload.Settings
		nextSettings.Theme = models.ThemeJadeIce
		nextSettings.SyncRelayURL = ""
		if strings.TrimSpace(payload.Bundle.SourcePlatform) != "" &&
			!strings.EqualFold(strings.TrimSpace(payload.Bundle.SourcePlatform), currentSyncPlatform()) {
			nextSettings.TerminalFontFamily = s.GetSettings().TerminalFontFamily
		}
		if _, err := s.SaveSettings(nextSettings); err != nil {
			return models.SyncImportSummary{}, err
		}
	}
	return summary, nil
}
