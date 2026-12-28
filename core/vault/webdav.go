package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/schema"
)

func vaultSyncableDigestLocked(d models.VaultData) string {
	type canonical struct {
		Servers       []models.ServerConfig               `json:"servers"`
		SSHKeys       []models.SSHKeyRecord               `json:"sshKeys"`
		Shortcuts     []models.CommandShortcut            `json:"shortcuts"`
		Templates     []models.BuiltinTemplate            `json:"templates"`
		Tunnels       []models.TunnelRule                 `json:"tunnels,omitempty"`
		Tombstones    map[string]string                   `json:"tombstones,omitempty"`
		SetipProfiles map[string]models.SetipServerConfig `json:"setipProfiles,omitempty"`
		SetipCombos   []models.SetipComboPreset           `json:"setipCombos,omitempty"`
		Settings      models.AppSettings                  `json:"settings"`
	}
	servers := cloneServers(d.Servers)
	for i := range servers {
		servers[i].LastConnectedAt = nil
	}
	shortcuts := cloneShortcuts(d.Shortcuts)
	for i := range shortcuts {
		shortcuts[i].UseCount = 0
	}
	raw, err := json.Marshal(canonical{
		Servers:       servers,
		SSHKeys:       d.SSHKeys,
		Shortcuts:     shortcuts,
		Templates:     d.Templates,
		Tunnels:       d.Tunnels,
		Tombstones:    d.Tombstones,
		SetipProfiles: d.SetipProfiles,
		SetipCombos:   d.SetipCombos,
		Settings:      d.Settings,
	})
	if err != nil {
		return ""
	}
	defer clear(raw)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func validateWebDAVURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("请输入 WebDAV 地址")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", errors.New("WebDAV 地址格式无效")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", errors.New("WebDAV 地址格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("WebDAV 地址需使用 http 或 https")
	}
	return trimmed, nil
}

func webDAVViewFromConfig(cfg models.WebDAVSyncConfig) models.WebDAVSyncView {
	hasURL := strings.TrimSpace(cfg.URL) != ""
	hasSyncPw := cfg.SyncPassword != ""
	return models.WebDAVSyncView{
		Configured:         hasURL && hasSyncPw,
		Enabled:            cfg.Enabled,
		HasURL:             hasURL,
		HasUsername:        strings.TrimSpace(cfg.Username) != "",
		HasPassword:        cfg.Password != "",
		HasSyncPassword:    hasSyncPw,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
		LastSyncAt:         strings.TrimSpace(cfg.LastSyncAt),
	}
}

func (s *Store) ContentSyncDigest() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return "", errVaultClosed
	}
	if s.locked {
		return "", errVaultLocked
	}
	return vaultSyncableDigestLocked(s.data), nil
}

func (s *Store) GetWebDAVConfig() (models.WebDAVSyncConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return models.WebDAVSyncConfig{}, errVaultClosed
	}
	if s.locked {
		return models.WebDAVSyncConfig{}, errVaultLocked
	}
	return s.data.WebDAV, nil
}

func (s *Store) GetWebDAVView() (models.WebDAVSyncView, error) {
	cfg, err := s.GetWebDAVConfig()
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	return webDAVViewFromConfig(cfg), nil
}

func (s *Store) resolveWebDAVRequestLocked(req models.WebDAVSyncSaveRequest) models.WebDAVSyncConfig {
	existing := s.data.WebDAV
	urlStr := strings.TrimSpace(req.URL)
	if urlStr == "" && req.KeepExistingURL {
		urlStr = strings.TrimSpace(existing.URL)
	}
	username := strings.TrimSpace(req.Username)
	if username == "" && req.KeepExistingUsername {
		username = strings.TrimSpace(existing.Username)
	}
	password := req.Password
	if password == "" && req.KeepExistingPassword {
		password = existing.Password
	}
	syncPassword := req.SyncPassword
	if syncPassword == "" && req.KeepExistingSyncPassword {
		syncPassword = existing.SyncPassword
	}
	return models.WebDAVSyncConfig{
		Enabled:            req.Enabled,
		URL:                urlStr,
		Username:           username,
		Password:           password,
		SyncPassword:       syncPassword,
		InsecureSkipVerify: req.InsecureSkipVerify,
		LastSyncAt:         existing.LastSyncAt,
		LastSyncDigest:     existing.LastSyncDigest,
	}
}

func (s *Store) ResolveWebDAVRequest(req models.WebDAVSyncSaveRequest) (models.WebDAVSyncConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return models.WebDAVSyncConfig{}, errVaultClosed
	}
	if s.locked {
		return models.WebDAVSyncConfig{}, errVaultLocked
	}
	return s.resolveWebDAVRequestLocked(req), nil
}

func (s *Store) SaveWebDAVConfig(req models.WebDAVSyncSaveRequest) (models.WebDAVSyncConfig, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.WebDAVSyncConfig{}, false, errVaultClosed
	}
	if s.locked {
		return models.WebDAVSyncConfig{}, false, errVaultLocked
	}

	next := s.resolveWebDAVRequestLocked(req)
	if next.Enabled || next.URL != "" {
		cleanURL, err := validateWebDAVURL(next.URL)
		if err != nil {
			return models.WebDAVSyncConfig{}, false, err
		}
		next.URL = cleanURL
	}
	if next.Enabled && next.SyncPassword == "" {
		return models.WebDAVSyncConfig{}, false, errors.New("请设置同步密码")
	}

	prev := s.data.WebDAV
	prevGen := s.webdavTargetGen
	if next.URL != prev.URL || next.Username != prev.Username || next.SyncPassword != prev.SyncPassword {
		next.LastSyncDigest = ""
		next.LastSyncAt = ""
		s.webdavTargetGen++
	}
	s.data.WebDAV = next
	if err := s.saveLockedInternal(false); err != nil {
		s.data.WebDAV = prev
		s.webdavTargetGen = prevGen
		return models.WebDAVSyncConfig{}, false, err
	}

	shouldSync := next.Enabled && next.URL != "" && next.SyncPassword != "" &&
		vaultSyncableDigestLocked(s.data) != next.LastSyncDigest
	return next, shouldSync, nil
}

func (s *Store) ClearWebDAVConfig() (models.WebDAVSyncView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.WebDAVSyncView{}, errVaultClosed
	}
	if s.locked {
		return models.WebDAVSyncView{}, errVaultLocked
	}
	prev := s.data.WebDAV
	prevGen := s.webdavTargetGen
	s.data.WebDAV = models.WebDAVSyncConfig{}
	s.webdavTargetGen++
	if err := s.saveLockedInternal(false); err != nil {
		s.data.WebDAV = prev
		s.webdavTargetGen = prevGen
		return models.WebDAVSyncView{}, err
	}
	return webDAVViewFromConfig(s.data.WebDAV), nil
}

func (s *Store) WebDAVTargetGen() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.webdavTargetGen
}

func (s *Store) UpdateWebDAVSyncMeta(lastSyncAt, lastSyncDigest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	prev := s.data.WebDAV
	s.data.WebDAV.LastSyncAt = strings.TrimSpace(lastSyncAt)
	s.data.WebDAV.LastSyncDigest = strings.TrimSpace(lastSyncDigest)
	if err := s.saveLockedInternal(false); err != nil {
		s.data.WebDAV = prev
		return err
	}
	return nil
}

func (s *Store) UpdateWebDAVSyncMetaIfMatching(expectedGen uint64, expectedCfg models.WebDAVSyncConfig, lastSyncAt, lastSyncDigest string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, errVaultClosed
	}
	if s.locked {
		return false, errVaultLocked
	}
	cur := s.data.WebDAV
	if s.webdavTargetGen != expectedGen ||
		cur.URL != expectedCfg.URL ||
		cur.Username != expectedCfg.Username ||
		cur.SyncPassword != expectedCfg.SyncPassword {
		return false, nil
	}
	prev := s.data.WebDAV
	s.data.WebDAV.LastSyncAt = strings.TrimSpace(lastSyncAt)
	s.data.WebDAV.LastSyncDigest = strings.TrimSpace(lastSyncDigest)
	if err := s.saveLockedInternal(false); err != nil {
		s.data.WebDAV = prev
		return false, err
	}
	return true, nil
}

func (s *Store) ExportWebDAVArchive(appVersion string) (models.WebDAVArchivePayload, models.WebDAVSyncConfig, string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return models.WebDAVArchivePayload{}, models.WebDAVSyncConfig{}, "", errVaultClosed
	}
	if s.locked {
		return models.WebDAVArchivePayload{}, models.WebDAVSyncConfig{}, "", errVaultLocked
	}
	payload := models.WebDAVArchivePayload{
		SchemaVersion: 1,
		AppVersion:    strings.TrimSpace(appVersion),
		ExportedAt:    time.Now().UTC().Format(time.RFC3339),
		Servers:       cloneServers(s.data.Servers),
		SSHKeys:       cloneSSHKeys(s.data.SSHKeys),
		Shortcuts:     cloneShortcuts(s.data.Shortcuts),
		Templates:     cloneTemplates(s.data.Templates),
		Tunnels:       cloneTunnels(s.data.Tunnels),
		Tombstones:    cloneTombstones(s.data.Tombstones),
		SetipProfiles: cloneSetipProfiles(s.data.SetipProfiles),
		SetipCombos:   cloneSetipCombos(s.data.SetipCombos),
		Settings:      s.data.Settings,
	}
	digest := vaultSyncableDigestLocked(s.data)
	return payload, s.data.WebDAV, digest, nil
}

func (s *Store) ApplyWebDAVRestore(payload models.WebDAVArchivePayload, cfg models.WebDAVSyncConfig, syncedAt string) (models.WebDAVRestoreResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.WebDAVRestoreResult{}, errVaultClosed
	}
	if s.locked {
		return models.WebDAVRestoreResult{}, errVaultLocked
	}
	if payload.SchemaVersion != 1 {
		return models.WebDAVRestoreResult{}, fmt.Errorf("不支持的备份格式版本: %d", payload.SchemaVersion)
	}

	if err := s.ensurePreRestoreSnapshotLocked("WebDAV 恢复前备份"); err != nil {
		return models.WebDAVRestoreResult{}, fmt.Errorf("恢复前创建本地备份失败，已保留原数据: %w", err)
	}

	prev := cloneVaultData(s.data)

	nextSettings := schema.SanitizeSettings(payload.Settings)
	nextSettings.SyncRelayURL = ""

	keys, keyMap, validKeyIDs := sanitizeKeysWithMap(payload.SSHKeys)
	servers, srvIDMap, validSrvIDs := sanitizeServersWithMapsAndIDs(payload.Servers, nextSettings.DefaultKeepAliveSeconds, keyMap, validKeyIDs)
	shortcuts := sanitizeShortcuts(payload.Shortcuts)
	templates := sanitizeTemplates(payload.Templates)
	tunnels := sanitizeTunnelsWithServerMap(payload.Tunnels, srvIDMap, validSrvIDs)

	remappedSetip := make(map[string]models.SetipServerConfig, len(payload.SetipProfiles))
	for rawID, prof := range payload.SetipProfiles {
		id := remapID(srvIDMap, strings.TrimSpace(rawID))
		if id == "" {
			id = remapID(srvIDMap, strings.TrimSpace(prof.ServerID))
		}
		if id == "" || !validSrvIDs[id] {
			continue
		}
		prof.ServerID = id
		remappedSetip[id] = normalizeSetipServerConfig(prof)
	}

	next := models.VaultData{
		Version:       vaultSchemaVersion,
		Servers:       servers,
		SSHKeys:       keys,
		Shortcuts:     shortcuts,
		Templates:     templates,
		Tunnels:       tunnels,
		Tombstones:    cloneTombstones(payload.Tombstones),
		History:       cloneHistory(s.data.History),
		Settings:      nextSettings,
		Sync:          cloneVaultSyncState(s.data.Sync),
		WebDAV:        cfg,
		SetipProfiles: remappedSetip,
		SetipCombos:   cloneSetipCombos(payload.SetipCombos),
	}
	normalizeVault(&next)

	if strings.TrimSpace(syncedAt) == "" {
		syncedAt = time.Now().UTC().Format(time.RFC3339)
	}
	next.WebDAV.LastSyncAt = strings.TrimSpace(syncedAt)
	next.WebDAV.LastSyncDigest = vaultSyncableDigestLocked(next)

	prevGen := s.webdavTargetGen
	s.data = next
	s.webdavTargetGen++
	if err := s.saveLockedInternal(false); err != nil {
		s.data = prev
		s.webdavTargetGen = prevGen
		return models.WebDAVRestoreResult{}, err
	}
	s.lastSnapDigest = vaultContentDigest(s.data)
	s.resetAutoSnapshotThrottleLocked()

	return models.WebDAVRestoreResult{
		ServerCount:   len(s.data.Servers),
		KeyCount:      len(s.data.SSHKeys),
		ShortcutCount: len(s.data.Shortcuts),
		TemplateCount: len(s.data.Templates),
		TunnelCount:   len(s.data.Tunnels),
		SyncedAt:      next.WebDAV.LastSyncAt,
	}, nil
}
