package vault

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
)

const maxSSHKeyNameRunes = 128

func sanitizeSSHKeyName(raw string) string {
	cleaned := strings.NewReplacer("\x00", "", "\r", "", "\n", "").Replace(raw)
	cleaned = strings.TrimSpace(cleaned)
	if runes := []rune(cleaned); len(runes) > maxSSHKeyNameRunes {
		cleaned = strings.TrimSpace(string(runes[:maxSSHKeyNameRunes]))
	}
	return cleaned
}

func keyTypeBaseName(keyType string) string {
	kt := strings.ToLower(strings.TrimSpace(keyType))
	switch {
	case strings.Contains(kt, "ed25519"):
		return "ed25519"
	case strings.Contains(kt, "ecdsa"):
		return "ecdsa"
	case strings.Contains(kt, "rsa"):
		return "rsa"
	case strings.Contains(kt, "dss"), strings.Contains(kt, "dsa"):
		return "dsa"
	default:
		kt = strings.TrimPrefix(kt, "ssh-")
		if kt == "" {
			return "ed25519"
		}
		return kt
	}
}

func defaultGeneratedKeyName(keyType string, existingKeys []models.SSHKeyRecord) string {
	base := keyTypeBaseName(keyType)
	used := make(map[string]bool, len(existingKeys))
	for _, k := range existingKeys {
		if n := strings.ToLower(strings.TrimSpace(k.Name)); n != "" {
			used[n] = true
		}
	}
	if !used[strings.ToLower(base)] {
		return base
	}
	for i := 2; ; i++ {
		candidate := fmt.Sprintf("%s-%d", base, i)
		if !used[strings.ToLower(candidate)] {
			return candidate
		}
	}
}

func isServerUsingKey(srv models.ServerConfig, keyID string) (mainUsed, jumpUsed bool) {
	if keyID == "" {
		return false, false
	}
	mainUsed = srv.AuthType != models.AuthPassword && srv.SSHKeyID == keyID
	jumpUsed = srv.JumpHost.Mode == models.JumpCustom && srv.JumpHost.AuthType != models.AuthPassword && srv.JumpHost.SSHKeyID == keyID
	return mainUsed, jumpUsed
}

func (s *Store) boundServerNamesLocked(keyID string) []string {
	if keyID == "" {
		return nil
	}
	var names []string
	for _, srv := range s.data.Servers {
		mainUsed, jumpUsed := isServerUsingKey(srv, keyID)
		if !mainUsed && !jumpUsed {
			continue
		}
		label := strings.TrimSpace(srv.Name)
		if label == "" {
			label = strings.TrimSpace(srv.Host)
		}
		if label == "" {
			label = srv.ID
		}
		names = append(names, label)
	}
	return names
}

func formatBoundServers(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, "、")
	}
	return fmt.Sprintf("%s 等 %d 台", strings.Join(names[:3], "、"), len(names))
}

func (s *Store) ListSSHKeys() []models.SSHKeyMeta {
	s.mu.RLock()
	defer s.mu.RUnlock()

	usage := make(map[string]int)
	for _, srv := range s.data.Servers {
		if srv.SSHKeyID != "" {
			if mainUsed, _ := isServerUsingKey(srv, srv.SSHKeyID); mainUsed {
				usage[srv.SSHKeyID]++
			}
		}
		if srv.JumpHost.SSHKeyID != "" {
			if _, jumpUsed := isServerUsingKey(srv, srv.JumpHost.SSHKeyID); jumpUsed {
				usage[srv.JumpHost.SSHKeyID]++
			}
		}
	}

	out := make([]models.SSHKeyMeta, 0, len(s.data.SSHKeys))
	for _, k := range s.data.SSHKeys {
		out = append(out, keyMetaFromRecord(k, usage[k.ID]))
	}
	return out
}

func (s *Store) GetSSHKeyInternal(id string) (*models.SSHKeyRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, errVaultClosed
	}
	if s.locked {
		return nil, errVaultLocked
	}
	for _, k := range s.data.SSHKeys {
		if k.ID == id {
			cp := k
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("SSH 密钥不存在: %s", id)
}

func (s *Store) ImportSSHKey(name, pemContent, passphrase, comment string) (models.SSHKeyMeta, error) {
	if s.isClosed() {
		return models.SSHKeyMeta{}, errVaultClosed
	}
	if s.IsLocked() {
		return models.SSHKeyMeta{}, errVaultLocked
	}
	parsed, err := sshkey.ParsePrivateKey(pemContent, passphrase)
	if err != nil {
		return models.SSHKeyMeta{}, err
	}
	cleanName := sanitizeSSHKeyName(name)
	cleanComment := sshkey.SanitizeComment(comment)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.SSHKeyMeta{}, errVaultClosed
	}
	if s.locked {
		return models.SSHKeyMeta{}, errVaultLocked
	}
	if cleanName == "" {
		cleanName = defaultGeneratedKeyName(parsed.KeyType, s.data.SSHKeys)
	}
	rec := models.SSHKeyRecord{
		ID:            uuid.NewString(),
		Name:          cleanName,
		KeyType:       parsed.KeyType,
		Fingerprint:   parsed.Fingerprint,
		PublicKey:     parsed.PublicKey,
		PrivateKeyPEM: strings.TrimSpace(pemContent),
		Passphrase:    passphrase,
		Comment:       cleanComment,
		CreatedAt:     time.Now(),
	}
	prevKeys := cloneSSHKeys(s.data.SSHKeys)
	s.data.SSHKeys = append(s.data.SSHKeys, rec)
	if err := s.saveLocked(); err != nil {
		s.data.SSHKeys = prevKeys
		return models.SSHKeyMeta{}, err
	}
	s.resetAutoSnapshotThrottleLocked()
	recInfo("key-import", time.Time{}, "type="+rec.KeyType)
	return keyMetaFromRecord(rec, 0), nil
}

func (s *Store) GenerateSSHKey(name, algorithm, passphrase, comment string) (models.SSHKeyMeta, error) {
	if s.isClosed() {
		return models.SSHKeyMeta{}, errVaultClosed
	}
	if s.IsLocked() {
		return models.SSHKeyMeta{}, errVaultLocked
	}
	cleanName := sanitizeSSHKeyName(name)
	cleanComment := sshkey.SanitizeComment(comment)

	pemStr, parsed, err := sshkey.GenerateKeyPair(algorithm, cleanComment, passphrase)
	if err != nil {
		return models.SSHKeyMeta{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.SSHKeyMeta{}, errVaultClosed
	}
	if s.locked {
		return models.SSHKeyMeta{}, errVaultLocked
	}
	if cleanName == "" {
		cleanName = defaultGeneratedKeyName(parsed.KeyType, s.data.SSHKeys)
	}
	rec := models.SSHKeyRecord{
		ID:            uuid.NewString(),
		Name:          cleanName,
		KeyType:       parsed.KeyType,
		Fingerprint:   parsed.Fingerprint,
		PublicKey:     parsed.PublicKey,
		PrivateKeyPEM: pemStr,
		Passphrase:    passphrase,
		Comment:       cleanComment,
		CreatedAt:     time.Now(),
	}
	prevKeys := cloneSSHKeys(s.data.SSHKeys)
	s.data.SSHKeys = append(s.data.SSHKeys, rec)
	if err := s.saveLocked(); err != nil {
		s.data.SSHKeys = prevKeys
		return models.SSHKeyMeta{}, err
	}
	s.resetAutoSnapshotThrottleLocked()
	recInfo("key-generate", time.Time{}, "type="+rec.KeyType)
	return keyMetaFromRecord(rec, 0), nil
}

func (s *Store) RenameSSHKey(id, newName string) (models.SSHKeyMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.SSHKeyMeta{}, errVaultClosed
	}
	if s.locked {
		return models.SSHKeyMeta{}, errVaultLocked
	}
	id = strings.TrimSpace(id)
	cleanName := sanitizeSSHKeyName(newName)
	if cleanName == "" {
		return models.SSHKeyMeta{}, errors.New("密钥名称不能为空")
	}
	idx := -1
	for i, k := range s.data.SSHKeys {
		if k.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return models.SSHKeyMeta{}, fmt.Errorf("SSH 密钥不存在: %s", id)
	}
	if bound := s.boundServerNamesLocked(id); len(bound) > 0 {
		return models.SSHKeyMeta{}, fmt.Errorf("密钥已关联服务器（%s），已锁定，禁止修改", formatBoundServers(bound))
	}

	prevKeys := cloneSSHKeys(s.data.SSHKeys)
	s.data.SSHKeys[idx].Name = cleanName
	if err := s.saveLocked(); err != nil {
		s.data.SSHKeys = prevKeys
		return models.SSHKeyMeta{}, err
	}
	recInfo("key-rename", time.Time{}, "renamed")
	return keyMetaFromRecord(s.data.SSHKeys[idx], 0), nil
}

func keyMetaFromRecord(rec models.SSHKeyRecord, usageCount int) models.SSHKeyMeta {
	return models.SSHKeyMeta{
		ID:            rec.ID,
		Name:          rec.Name,
		KeyType:       rec.KeyType,
		Fingerprint:   rec.Fingerprint,
		PublicKey:     rec.PublicKey,
		HasPassphrase: rec.Passphrase != "",
		Comment:       rec.Comment,
		UsageCount:    usageCount,
		CreatedAt:     rec.CreatedAt,
	}
}

func (s *Store) DeleteSSHKey(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	for i, k := range s.data.SSHKeys {
		if k.ID == id {
			if bound := s.boundServerNamesLocked(id); len(bound) > 0 {
				return fmt.Errorf("密钥已关联服务器（%s），已锁定，禁止删除", formatBoundServers(bound))
			}
			s.autoSnapshotBeforeMutationLocked("删除密钥前备份")
			prevKeys := cloneSSHKeys(s.data.SSHKeys)
			prevServers := cloneServers(s.data.Servers)
			s.data.SSHKeys = append(s.data.SSHKeys[:i], s.data.SSHKeys[i+1:]...)
			for j := range s.data.Servers {
				if s.data.Servers[j].SSHKeyID == id {
					s.data.Servers[j].SSHKeyID = ""
					if s.data.Servers[j].AuthType == models.AuthKey || s.data.Servers[j].AuthType == models.AuthBoth {
						s.data.Servers[j].AuthType = models.AuthPassword
					}
				}
				if s.data.Servers[j].JumpHost.SSHKeyID == id {
					s.data.Servers[j].JumpHost.SSHKeyID = ""
					if s.data.Servers[j].JumpHost.AuthType == models.AuthKey || s.data.Servers[j].JumpHost.AuthType == models.AuthBoth {
						s.data.Servers[j].JumpHost.AuthType = models.AuthPassword
					}
				}
			}
			if err := s.saveLocked(); err != nil {
				s.data.SSHKeys = prevKeys
				s.data.Servers = prevServers
				return err
			}
			recInfo("key-delete", time.Time{}, "deleted")
			return nil
		}
	}
	return nil
}
