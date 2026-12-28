package vault

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

func syncPlatformForGOOS(goos string) string {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "darwin":
		return "macos"
	case "ios":
		return "ios"
	case "android":
		return "android"
	case "linux":
		return "linux"
	case "windows":
		return "windows"
	default:
		if goos != "" {
			return strings.ToLower(strings.TrimSpace(goos))
		}
		return "windows"
	}
}

func currentSyncPlatform() string {
	return syncPlatformForGOOS(runtime.GOOS)
}

// ExportSyncBundle exports a decrypted portable copy of servers, SSH keys,
// shortcuts, and ops templates for multi-device zero-knowledge sync.
func (s *Store) ExportSyncBundle(sourceDevice string) (models.SyncBundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return models.SyncBundle{}, errVaultClosed
	}
	if s.locked {
		return models.SyncBundle{}, errors.New("配置文件已锁定，请先解锁后再同步")
	}
	servers := make([]models.ServerConfig, len(s.data.Servers))
	for i, srv := range s.data.Servers {
		if srv.LastConnectedAt != nil {
			t := *srv.LastConnectedAt
			srv.LastConnectedAt = &t
		}
		servers[i] = srv
	}
	keys := make([]models.SSHKeyRecord, len(s.data.SSHKeys))
	copy(keys, s.data.SSHKeys)
	shortcuts := make([]models.CommandShortcut, len(s.data.Shortcuts))
	copy(shortcuts, s.data.Shortcuts)
	templates := make([]models.BuiltinTemplate, len(s.data.Templates))
	copy(templates, s.data.Templates)
	tunnels := cloneTunnels(s.data.Tunnels)
	tombstones := cloneTombstones(s.data.Tombstones)

	return models.SyncBundle{
		SchemaVersion:  1,
		ExportedAt:     time.Now().UTC().Format(time.RFC3339),
		SourcePlatform: currentSyncPlatform(),
		SourceDevice:   strings.TrimSpace(sourceDevice),
		Servers:        servers,
		SSHKeys:        keys,
		Shortcuts:      shortcuts,
		Templates:      templates,
		Tunnels:        tunnels,
		Tombstones:     tombstones,
	}, nil
}

// ImportSyncBundle applies a received SyncBundle using either "merge" (default)
// or "overwrite" mode while keeping local settings, sync state, and vault password intact.
func (s *Store) ImportSyncBundle(bundle models.SyncBundle, mode string) (models.SyncImportSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.SyncImportSummary{}, errVaultClosed
	}
	if s.locked {
		return models.SyncImportSummary{}, errors.New("配置文件已锁定，请先解锁后再同步")
	}
	if bundle.SchemaVersion < 1 || bundle.SchemaVersion > 2 {
		return models.SyncImportSummary{}, errors.New("版本不兼容，请将两端升级至最新版本")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "merge"
	}
	if mode != "merge" && mode != "overwrite" {
		return models.SyncImportSummary{}, fmt.Errorf("无效的同步模式: %s", mode)
	}

	if mode == "overwrite" {
		if err := s.ensurePreRestoreSnapshotLocked("同步导入前备份"); err != nil {
			return models.SyncImportSummary{}, fmt.Errorf("覆盖导入前创建本地备份失败，已保留原数据: %w", err)
		}
	} else {
		s.autoSnapshotBeforeMutationLocked("同步导入前备份")
	}
	prevServers := cloneServers(s.data.Servers)
	prevKeys := cloneSSHKeys(s.data.SSHKeys)
	prevShortcuts := cloneShortcuts(s.data.Shortcuts)
	prevTemplates := cloneTemplates(s.data.Templates)
	prevTunnels := cloneTunnels(s.data.Tunnels)
	prevTombstones := cloneTombstones(s.data.Tombstones)
	prevSync := cloneVaultSyncState(s.data.Sync)
	var summary models.SyncImportSummary
	summary.Mode = mode

	if mode == "overwrite" {
		keys, keyMap, validKeyIDs := sanitizeKeysWithMap(bundle.SSHKeys)
		servers, srvIDMap, validSrvIDs := sanitizeServersWithMapsAndIDs(bundle.Servers, s.data.Settings.DefaultKeepAliveSeconds, keyMap, validKeyIDs)
		s.data.SSHKeys = keys
		s.data.Servers = servers
		s.data.Shortcuts = sanitizeShortcuts(bundle.Shortcuts)
		s.data.Templates = sanitizeTemplates(bundle.Templates)
		s.data.Tunnels = sanitizeTunnelsWithServerMap(bundle.Tunnels, srvIDMap, validSrvIDs)
		s.data.Tombstones = cloneTombstones(bundle.Tombstones)
		s.data.Sync = prevSync
		summary.KeysAdded = len(s.data.SSHKeys)
		summary.ServersAdded = len(s.data.Servers)
		summary.ShortcutsAdded = len(s.data.Shortcuts)
		summary.TemplatesAdded = len(s.data.Templates)
		summary.TunnelsAdded = len(s.data.Tunnels)
	} else {
		keyMap := s.mergeSSHKeys(bundle.SSHKeys, &summary)
		srvIDMap := s.mergeServers(bundle.Servers, keyMap, &summary)
		s.mergeShortcuts(bundle.Shortcuts, &summary)
		s.mergeTemplates(bundle.Templates, &summary)
		s.mergeTunnels(bundle.Tunnels, bundle.Tombstones, srvIDMap, &summary)
	}

	if err := s.saveLocked(); err != nil {
		s.data.Servers = prevServers
		s.data.SSHKeys = prevKeys
		s.data.Shortcuts = prevShortcuts
		s.data.Templates = prevTemplates
		s.data.Tunnels = prevTunnels
		s.data.Tombstones = prevTombstones
		s.data.Sync = prevSync
		return models.SyncImportSummary{}, err
	}
	s.resetAutoSnapshotThrottleLocked()
	return summary, nil
}
