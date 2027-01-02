package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/1001SSH/core/crypto"
	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

const (
	vaultSchemaVersion      = 7
	defaultRecordFlushDelay = 1500 * time.Millisecond
	maxFlushRetryDelay      = 60 * time.Second
)

var (
	errVaultLocked = diag.New(diag.ErrVaultLocked, diagDomain, "state", "配置文件处于锁定状态，请先输入密码解锁")
	errVaultClosed = diag.New(diag.ErrNotReady, diagDomain, "state", "配置文件存储已关闭")
)

type Store struct {
	mu                 sync.RWMutex
	filePath           string
	enc                *crypto.EnvelopeCrypto
	data               models.VaultData
	locked             bool
	hasPassword        bool
	pwSalt             []byte
	pwKey              []byte
	dirty              bool
	closed             bool
	flushTimer         *time.Timer
	flushDelay         time.Duration
	maxRetryDelay      time.Duration
	flushFailures      int
	syncKS             *VaultSyncKeyStore
	lastAutoSnapAt     time.Time
	lastAutoSnapReason string
	lastSnapDigest     [32]byte
	onConfigMutated    func()
}

// SetConfigMutationHook registers a callback invoked asynchronously whenever
// syncable vault configuration is modified and persisted while WebDAV auto-sync is enabled.
func (s *Store) SetConfigMutationHook(fn func()) {
	s.mu.Lock()
	s.onConfigMutated = fn
	s.mu.Unlock()
}

func vaultBackupPath(targetPath string) string {
	return targetPath + ".bak"
}

func Open(filePath string, protector crypto.KeyProtector) (*Store, error) {
	if filePath == "" {
		var err error
		filePath, err = DefaultVaultPath()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
		return nil, fmt.Errorf("create vault directory: %w", err)
	}

	s := &Store{
		filePath:   filePath,
		enc:        crypto.NewEnvelopeCrypto(protector),
		flushDelay: defaultRecordFlushDelay,
		data: models.VaultData{
			Version:   vaultSchemaVersion,
			Servers:   []models.ServerConfig{},
			SSHKeys:   []models.SSHKeyRecord{},
			Shortcuts: []models.CommandShortcut{},
			Templates: []models.BuiltinTemplate{},
			Tunnels:   []models.TunnelRule{},
			History:   []models.CommandRecord{},
			Settings:  models.DefaultSettings(),
			Sync: models.VaultSyncState{
				Devices:  map[string]envelope.DeviceCard{},
				SeenMsgs: map[string]envelope.SeenMsgEntry{},
			},
			SetipProfiles: map[string]models.SetipServerConfig{},
			SetipCombos:   []models.SetipComboPreset{},
		},
	}
	s.syncKS = newVaultSyncKeyStore(s)
	openStart := time.Now()

	bakPath := vaultBackupPath(filePath)
	raw, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			bakRaw, bakErr := os.ReadFile(bakPath)
			if bakErr == nil {
				if len(bakRaw) == 0 {
					return nil, fmt.Errorf("vault file missing and backup %s is empty", bakPath)
				}
				if recErr := s.loadRawLocked(bakRaw); recErr != nil {
					return nil, fmt.Errorf("vault file missing and backup %s could not be recovered: %w", bakPath, recErr)
				}
				if renameErr := os.Rename(bakPath, filePath); renameErr != nil {
					if writeErr := writeFileAtomic(filePath, bakRaw); writeErr != nil {
						return nil, fmt.Errorf("restore vault backup: %w", writeErr)
					}
				}
				recInfo("corrupt-recover", openStart, "vault file missing; restored from backup")
				return s, nil
			}
			if !errors.Is(bakErr, os.ErrNotExist) {
				return nil, fmt.Errorf("read vault backup: %w", bakErr)
			}
			s.data.Shortcuts = defaultShortcuts()
			s.data.Templates = BuiltinOpsTemplates()
			if err := s.saveLocked(); err != nil {
				return nil, recErr("create", openStart, fmt.Errorf("initialize encrypted vault: %w", err))
			}
			recInfo("create", openStart, "new vault initialized")
			return s, nil
		}
		return nil, fmt.Errorf("read vault file: %w", err)
	}

	if err := s.loadRawLocked(raw); err != nil {
		if bakRaw, bakErr := os.ReadFile(bakPath); bakErr == nil && len(bakRaw) > 0 {
			if recErr := s.loadRawLocked(bakRaw); recErr == nil {
				if writeErr := writeFileAtomic(filePath, bakRaw); writeErr != nil {
					return nil, fmt.Errorf("recover corrupted vault from backup: %w", writeErr)
				}
				recInfo("corrupt-recover", openStart, "vault corrupted; restored from backup")
				return s, nil
			}
		}
		return nil, recErr("open", openStart, diag.Wrap(diag.ErrVaultCorrupt, diagDomain, "open", "", err))
	}
	if s.locked {
		recInfo("open", openStart, "vault locked")
	} else {
		recInfo("open", openStart, "vault opened")
	}
	return s, nil
}

func (s *Store) loadRawLocked(raw []byte) error {
	isPw, err := s.enc.IsPasswordProtected(raw)
	if err != nil {
		return err
	}
	if isPw {
		s.locked = true
		s.hasPassword = true
		if s.syncKS != nil {
			s.syncKS.ClearRAMCaches()
		}
		return nil
	}

	plain, err := s.enc.OpenWithPassword(raw, "")
	if err != nil {
		return err
	}
	defer clear(plain)

	loaded := models.VaultData{
		Settings: models.AppSettings{
			AutoHealthCheck: true,
		},
	}
	if err := json.Unmarshal(plain, &loaded); err != nil {
		return fmt.Errorf("decode vault json: %w", err)
	}
	fromVer := loaded.Version
	normalizeVault(&loaded)
	if fromVer < vaultSchemaVersion {
		recInfo("migrate", time.Time{}, fmt.Sprintf("schema v%d -> v%d", fromVer, vaultSchemaVersion))
	}
	s.data = loaded
	s.locked = false
	s.hasPassword = false
	if s.syncKS != nil {
		s.syncKS.ResetMinSeenAtCache()
	}
	return nil
}

func normalizeVault(v *models.VaultData) {
	if v.Version < 3 {
		v.Settings.MonitorBarEnabled = true
		v.Settings.SFTPFollowTerminal = true
		v.Settings.PasteGuardEnabled = true
		v.Settings.KeywordHighlightEnabled = true
		v.Settings.CheckUpdatesOnStartup = true
	}
	if v.Version < 4 && v.Templates == nil {
		v.Templates = BuiltinOpsTemplates()
	}
	if v.Version < 5 {
		v.Settings.AutoSwitchEnglishIME = true
	}
	if v.Version < 7 && runtime.GOOS == "windows" {
		v.Settings.CloseToTray = true
	}
	if v.Version < vaultSchemaVersion {
		v.Version = vaultSchemaVersion
	}
	if v.Servers == nil {
		v.Servers = []models.ServerConfig{}
	}
	if v.SSHKeys == nil {
		v.SSHKeys = []models.SSHKeyRecord{}
	}
	if v.Shortcuts == nil {
		v.Shortcuts = []models.CommandShortcut{}
	}
	if v.Templates == nil {
		v.Templates = []models.BuiltinTemplate{}
	}
	if v.Tunnels == nil {
		v.Tunnels = []models.TunnelRule{}
	}
	if v.SetipProfiles == nil {
		v.SetipProfiles = map[string]models.SetipServerConfig{}
	} else {
		cleaned := make(map[string]models.SetipServerConfig, len(v.SetipProfiles))
		for k, prof := range v.SetipProfiles {
			id := strings.TrimSpace(k)
			if id == "" {
				id = strings.TrimSpace(prof.ServerID)
			}
			if id == "" {
				continue
			}
			prof.ServerID = id
			cleaned[id] = normalizeSetipServerConfig(prof)
		}
		v.SetipProfiles = cleaned
	}
	if v.SetipCombos == nil {
		v.SetipCombos = []models.SetipComboPreset{}
	}
	if v.History == nil {
		v.History = []models.CommandRecord{}
	} else if len(v.History) >= 2 && v.History[0].ExecutedAt.After(v.History[len(v.History)-1].ExecutedAt) {
		// Migrate legacy newest-first history to chronological tail-append order.
		for i, j := 0, len(v.History)-1; i < j; i, j = i+1, j-1 {
			v.History[i], v.History[j] = v.History[j], v.History[i]
		}
	}
	d := models.DefaultSettings()
	v.Settings.Theme = models.NormalizeTheme(v.Settings.Theme)
	if v.Settings.TerminalFontFamily == "" {
		v.Settings.TerminalFontFamily = d.TerminalFontFamily
	}
	if v.Settings.TerminalFontSize <= 0 {
		v.Settings.TerminalFontSize = d.TerminalFontSize
	}
	if v.Settings.DefaultKeepAliveSeconds <= 0 {
		v.Settings.DefaultKeepAliveSeconds = d.DefaultKeepAliveSeconds
	}
	if v.Settings.MaxHistoryEntries <= 0 {
		v.Settings.MaxHistoryEntries = d.MaxHistoryEntries
	}
	v.WebDAV.URL = strings.TrimSpace(v.WebDAV.URL)
	v.WebDAV.Username = strings.TrimSpace(v.WebDAV.Username)
	v.WebDAV.LastSyncAt = strings.TrimSpace(v.WebDAV.LastSyncAt)
	v.WebDAV.LastSyncDigest = strings.TrimSpace(v.WebDAV.LastSyncDigest)
	normalizeSyncState(&v.Sync)
	// Migrate legacy Settings.SyncRelayURL -> VaultData.Sync.CustomRelay (if valid synctool://relay URI)
	// and unconditionally clear Settings.SyncRelayURL so bare v1.4.3 URLs fall back to default relay.
	if v.Settings.SyncRelayURL != "" {
		if prof, err := envelope.ParseRelayURI(strings.TrimSpace(v.Settings.SyncRelayURL)); err == nil && prof != nil {
			if v.Sync.CustomRelay == nil {
				v.Sync.CustomRelay = prof
			}
		}
		v.Settings.SyncRelayURL = ""
	}
}

func cloneServers(src []models.ServerConfig) []models.ServerConfig {
	if src == nil {
		return nil
	}
	out := make([]models.ServerConfig, len(src))
	for i, srv := range src {
		if srv.LastConnectedAt != nil {
			t := *srv.LastConnectedAt
			srv.LastConnectedAt = &t
		}
		out[i] = srv
	}
	return out
}

func cloneSSHKeys(src []models.SSHKeyRecord) []models.SSHKeyRecord {
	if src == nil {
		return nil
	}
	out := make([]models.SSHKeyRecord, len(src))
	copy(out, src)
	return out
}

func cloneShortcuts(src []models.CommandShortcut) []models.CommandShortcut {
	if src == nil {
		return nil
	}
	out := make([]models.CommandShortcut, len(src))
	copy(out, src)
	return out
}

func cloneTemplates(src []models.BuiltinTemplate) []models.BuiltinTemplate {
	if src == nil {
		return nil
	}
	out := make([]models.BuiltinTemplate, len(src))
	copy(out, src)
	return out
}

func cloneHistory(src []models.CommandRecord) []models.CommandRecord {
	if src == nil {
		return nil
	}
	out := make([]models.CommandRecord, len(src))
	copy(out, src)
	return out
}

func cloneVaultData(d models.VaultData) models.VaultData {
	out := d
	out.Servers = cloneServers(d.Servers)
	out.SSHKeys = cloneSSHKeys(d.SSHKeys)
	out.Shortcuts = cloneShortcuts(d.Shortcuts)
	out.Templates = cloneTemplates(d.Templates)
	out.Tunnels = cloneTunnels(d.Tunnels)
	out.Tombstones = cloneTombstones(d.Tombstones)
	out.History = cloneHistory(d.History)
	out.Sync = cloneVaultSyncState(d.Sync)
	out.SetipProfiles = cloneSetipProfiles(d.SetipProfiles)
	out.SetipCombos = cloneSetipCombos(d.SetipCombos)
	return out
}

func defaultShortcuts() []models.CommandShortcut {
	now := time.Now()
	return []models.CommandShortcut{
		{
			ID:          uuid.NewString(),
			Name:        "系统资源总览",
			Command:     "uname -a && free -h && df -h",
			Description: "查看内核、内存和磁盘占用",
			Category:    "系统监控",
			AutoExecute: true,
			Pinned:      true,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          uuid.NewString(),
			Name:        "查看监听端口",
			Command:     "ss -tulpn",
			Description: "列出当前 TCP/UDP 监听端口及进程",
			Category:    "网络排查",
			AutoExecute: true,
			Pinned:      true,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          uuid.NewString(),
			Name:        "Docker 容器状态",
			Command:     "docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'",
			Description: "以简洁表格查看所有 Docker 容器状态",
			Category:    "Docker",
			AutoExecute: true,
			Pinned:      false,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
}

func (s *Store) isClosed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.closed
}
