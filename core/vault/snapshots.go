package vault

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
)

const (
	maxVaultSnapshots       = 10
	autoSnapshotMinInterval = 2 * time.Second
	snapshotTimeLayout      = "2006-01-02T15:04:05.000Z"
)

var snapshotIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{4,80}$`)

type vaultSnapshotEnvelope struct {
	models.VaultData
	SnapshotID        string `json:"snapshotId,omitempty"`
	SnapshotCreatedAt string `json:"snapshotCreatedAt,omitempty"`
	SnapshotReason    string `json:"snapshotReason,omitempty"`
}

func (s *Store) snapshotsDirLocked() string {
	return filepath.Join(filepath.Dir(s.filePath), "snapshots")
}

func validateSnapshotID(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if !snapshotIDPattern.MatchString(clean) {
		return "", diag.New(diag.ErrVaultSnapshot, diagDomain, "snapshot-id", "无效的快照 ID")
	}
	return clean, nil
}

func sanitizeSnapshotReason(reason string) string {
	r := strings.TrimSpace(strings.NewReplacer("\x00", "", "\r", " ", "\n", " ").Replace(reason))
	if r == "" {
		return "手动快照"
	}
	if runes := []rune(r); len(runes) > 80 {
		return strings.TrimSpace(string(runes[:80]))
	}
	return r
}

func vaultContentDigest(d models.VaultData) [32]byte {
	type canonical struct {
		Servers    []models.ServerConfig    `json:"servers"`
		SSHKeys    []models.SSHKeyRecord    `json:"sshKeys"`
		Shortcuts  []models.CommandShortcut `json:"shortcuts"`
		Templates  []models.BuiltinTemplate `json:"templates"`
		Tunnels    []models.TunnelRule      `json:"tunnels,omitempty"`
		Tombstones map[string]string        `json:"tombstones,omitempty"`
	}
	raw, err := json.Marshal(canonical{
		Servers:    d.Servers,
		SSHKeys:    d.SSHKeys,
		Shortcuts:  d.Shortcuts,
		Templates:  d.Templates,
		Tunnels:    d.Tunnels,
		Tombstones: d.Tombstones,
	})
	if err != nil {
		return [32]byte{}
	}
	sum := sha256.Sum256(raw)
	clear(raw)
	return sum
}

func (s *Store) sealSnapshotBytesLocked(plain []byte) ([]byte, error) {
	if s.hasPassword {
		if len(s.pwSalt) == 0 || len(s.pwKey) == 0 {
			return nil, errors.New("加密密钥状态异常，请重新解锁配置文件")
		}
		return s.enc.SealV2WithCachedKey(plain, s.pwSalt, s.pwKey)
	}
	return s.enc.SealV2WithCachedKey(plain, nil, nil)
}

func (s *Store) openSnapshotBytesLocked(sealed []byte) ([]byte, error) {
	if s.hasPassword {
		return s.enc.OpenV2WithCachedKey(sealed, s.pwSalt, s.pwKey)
	}
	return s.enc.OpenV2WithCachedKey(sealed, nil, nil)
}

func (s *Store) resetAutoSnapshotThrottleLocked() {
	s.lastAutoSnapReason = ""
	s.lastAutoSnapAt = time.Time{}
}

func (s *Store) autoSnapshotBeforeMutationLocked(reason string) {
	if s.closed || s.locked {
		return
	}
	digest := vaultContentDigest(s.data)
	if digest != ([32]byte{}) && digest == s.lastSnapDigest {
		return
	}
	now := time.Now()
	if !s.lastAutoSnapAt.IsZero() && now.Sub(s.lastAutoSnapAt) < autoSnapshotMinInterval && s.lastAutoSnapReason == reason {
		return
	}
	if _, err := s.createSnapshotLocked(reason); err == nil {
		s.lastAutoSnapAt = now
		s.lastAutoSnapReason = reason
	}
}

func (s *Store) CreateSnapshot(reason string) (models.VaultSnapshotInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.VaultSnapshotInfo{}, errVaultClosed
	}
	if s.locked {
		return models.VaultSnapshotInfo{}, errVaultLocked
	}
	return s.createSnapshotLocked(reason)
}

func (s *Store) createSnapshotLocked(reason string) (models.VaultSnapshotInfo, error) {
	start := time.Now()
	snapDir := s.snapshotsDirLocked()
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		return models.VaultSnapshotInfo{}, recErr("snapshot-create", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-create", "创建快照目录失败", err))
	}

	now := time.Now().UTC()
	shortUID := strings.ReplaceAll(uuid.NewString(), "-", "")[:8]
	id := fmt.Sprintf("snap_%s_%s", now.Format("20060102_150405_000"), shortUID)
	createdAt := now.Format(snapshotTimeLayout)
	cleanReason := sanitizeSnapshotReason(reason)

	env := vaultSnapshotEnvelope{
		VaultData:         s.data,
		SnapshotID:        id,
		SnapshotCreatedAt: createdAt,
		SnapshotReason:    cleanReason,
	}
	if env.Version < vaultSchemaVersion {
		env.Version = vaultSchemaVersion
	}

	plain, err := json.Marshal(env)
	if err != nil {
		return models.VaultSnapshotInfo{}, recErr("snapshot-create", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-create", "序列化快照失败", err))
	}
	defer clear(plain)

	sealed, err := s.sealSnapshotBytesLocked(plain)
	if err != nil {
		return models.VaultSnapshotInfo{}, recErr("snapshot-create", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-create", "加密快照失败", err))
	}

	snapPath := filepath.Join(snapDir, id+".gsv")
	if err := writeFileAtomic(snapPath, sealed); err != nil {
		return models.VaultSnapshotInfo{}, recErr("snapshot-create", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-create", "写入快照失败", err))
	}

	s.lastSnapDigest = vaultContentDigest(s.data)
	s.pruneSnapshotsLocked("")
	recInfo("snapshot-create", start, fmt.Sprintf("id=%s servers=%d keys=%d", id, len(s.data.Servers), len(s.data.SSHKeys)))

	return models.VaultSnapshotInfo{
		ID:            id,
		CreatedAt:     createdAt,
		Reason:        cleanReason,
		SizeBytes:     int64(len(sealed)),
		ServerCount:   len(s.data.Servers),
		KeyCount:      len(s.data.SSHKeys),
		ShortcutCount: len(s.data.Shortcuts),
		TemplateCount: len(s.data.Templates),
		TunnelCount:   len(s.data.Tunnels),
	}, nil
}

func (s *Store) readSnapshotFileLocked(snapPath, fallbackID string, sizeBytes int64, modTime time.Time) (vaultSnapshotEnvelope, models.VaultSnapshotInfo, error) {
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		return vaultSnapshotEnvelope{}, models.VaultSnapshotInfo{}, err
	}
	plain, err := s.openSnapshotBytesLocked(raw)
	if err != nil {
		return vaultSnapshotEnvelope{}, models.VaultSnapshotInfo{}, err
	}
	defer clear(plain)

	var env vaultSnapshotEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return vaultSnapshotEnvelope{}, models.VaultSnapshotInfo{}, err
	}
	id := strings.TrimSpace(env.SnapshotID)
	if id == "" {
		id = fallbackID
	}
	createdAt := strings.TrimSpace(env.SnapshotCreatedAt)
	if createdAt == "" {
		createdAt = modTime.UTC().Format(snapshotTimeLayout)
	}
	reason := strings.TrimSpace(env.SnapshotReason)
	if reason == "" {
		reason = "自动快照"
	}
	info := models.VaultSnapshotInfo{
		ID:            id,
		CreatedAt:     createdAt,
		Reason:        reason,
		SizeBytes:     sizeBytes,
		ServerCount:   len(env.Servers),
		KeyCount:      len(env.SSHKeys),
		ShortcutCount: len(env.Shortcuts),
		TemplateCount: len(env.Templates),
		TunnelCount:   len(env.Tunnels),
	}
	return env, info, nil
}

func (s *Store) listSnapshotsInternalLocked() ([]models.VaultSnapshotInfo, []string) {
	snapDir := s.snapshotsDirLocked()
	ents, err := os.ReadDir(snapDir)
	if err != nil {
		return []models.VaultSnapshotInfo{}, nil
	}
	type item struct {
		info models.VaultSnapshotInfo
		path string
		ts   time.Time
	}
	var items []item
	for _, ent := range ents {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".gsv") {
			continue
		}
		baseID := strings.TrimSuffix(ent.Name(), ".gsv")
		if _, vErr := validateSnapshotID(baseID); vErr != nil {
			continue
		}
		fi, fErr := ent.Info()
		if fErr != nil || !fi.Mode().IsRegular() {
			continue
		}
		fullPath := filepath.Join(snapDir, ent.Name())
		_, info, rErr := s.readSnapshotFileLocked(fullPath, baseID, fi.Size(), fi.ModTime())
		if rErr != nil {
			continue
		}
		info.ID = baseID
		ts := parseTunnelTime(info.CreatedAt)
		if ts.IsZero() {
			ts = fi.ModTime().UTC()
		}
		items = append(items, item{info: info, path: fullPath, ts: ts})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].ts.Equal(items[j].ts) {
			return items[i].ts.After(items[j].ts)
		}
		return items[i].info.ID > items[j].info.ID
	})
	infos := make([]models.VaultSnapshotInfo, len(items))
	paths := make([]string, len(items))
	for i, it := range items {
		infos[i] = it.info
		paths[i] = it.path
	}
	return infos, paths
}

func (s *Store) pruneSnapshotsLocked(preserveID string) {
	infos, paths := s.listSnapshotsInternalLocked()
	if len(infos) <= maxVaultSnapshots {
		return
	}
	kept := 0
	for i := range infos {
		if infos[i].ID == preserveID {
			kept++
			continue
		}
		if kept < maxVaultSnapshots {
			kept++
			continue
		}
		_ = os.Remove(paths[i])
	}
}

func (s *Store) ListSnapshots() ([]models.VaultSnapshotInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, errVaultClosed
	}
	if s.locked {
		return nil, errVaultLocked
	}
	infos, _ := s.listSnapshotsInternalLocked()
	if infos == nil {
		infos = []models.VaultSnapshotInfo{}
	}
	return infos, nil
}

func (s *Store) hasSnapshotableUserDataLocked() bool {
	return len(s.data.Servers) > 0 ||
		len(s.data.SSHKeys) > 0 ||
		len(s.data.Tunnels) > 0 ||
		len(s.data.Shortcuts) > 0 ||
		len(s.data.Templates) > 0 ||
		len(s.data.SetipProfiles) > 0 ||
		len(s.data.SetipCombos) > 0
}

func (s *Store) hasReadableIdenticalSnapshotLocked() bool {
	curDigest := vaultContentDigest(s.data)
	if curDigest == ([32]byte{}) {
		return false
	}
	infos, paths := s.listSnapshotsInternalLocked()
	if len(infos) == 0 || len(paths) == 0 {
		return false
	}
	fi, err := os.Stat(paths[0])
	if err != nil {
		return false
	}
	env, _, err := s.readSnapshotFileLocked(paths[0], infos[0].ID, fi.Size(), fi.ModTime())
	if err != nil {
		return false
	}
	loaded := env.VaultData
	normalizeVault(&loaded)
	latestDigest := vaultContentDigest(loaded)
	s.lastSnapDigest = latestDigest
	return curDigest == latestDigest
}

func (s *Store) ensurePreRestoreSnapshotLocked(reason string) error {
	if !s.hasSnapshotableUserDataLocked() {
		return nil
	}
	if s.hasReadableIdenticalSnapshotLocked() {
		return nil
	}
	_, err := s.createSnapshotLocked(reason)
	return err
}

func (s *Store) isIdenticalToLatestSnapshotLocked() bool {
	curDigest := vaultContentDigest(s.data)
	if curDigest == ([32]byte{}) {
		return false
	}
	if curDigest == s.lastSnapDigest {
		return true
	}
	return s.hasReadableIdenticalSnapshotLocked()
}

func (s *Store) RestoreSnapshot(id string) (models.VaultSnapshotInfo, error) {
	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.VaultSnapshotInfo{}, errVaultClosed
	}
	if s.locked {
		return models.VaultSnapshotInfo{}, errVaultLocked
	}
	cleanID, err := validateSnapshotID(id)
	if err != nil {
		return models.VaultSnapshotInfo{}, recErr("snapshot-restore", start, err)
	}
	snapPath := filepath.Join(s.snapshotsDirLocked(), cleanID+".gsv")
	fi, err := os.Stat(snapPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return models.VaultSnapshotInfo{}, recErr("snapshot-restore", start, diag.New(diag.ErrVaultSnapshot, diagDomain, "snapshot-restore", "目标快照不存在"))
		}
		return models.VaultSnapshotInfo{}, recErr("snapshot-restore", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-restore", "读取快照失败", err))
	}

	env, info, err := s.readSnapshotFileLocked(snapPath, cleanID, fi.Size(), fi.ModTime())
	if err != nil {
		return models.VaultSnapshotInfo{}, recErr("snapshot-restore", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-restore", "解密或解析快照失败", err))
	}
	info.ID = cleanID

	if err := s.ensurePreRestoreSnapshotLocked("恢复前备份"); err != nil {
		return models.VaultSnapshotInfo{}, recErr("snapshot-restore", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-restore", "恢复前创建本地备份失败，已保留原数据", err))
	}

	liveSync := cloneVaultSyncState(s.data.Sync)
	liveWebDAV := s.data.WebDAV
	liveRelayURL := strings.TrimSpace(s.data.Settings.SyncRelayURL)

	restored := env.VaultData
	restoredRawRelayURL := strings.TrimSpace(restored.Settings.SyncRelayURL)
	normalizeVault(&restored)
	if !syncStateEmpty(liveSync) {
		mergedSync := liveSync
		if mergedSync.MasterSeedB64U == "" && restored.Sync.MasterSeedB64U != "" {
			mergedSync.MasterSeedB64U = restored.Sync.MasterSeedB64U
		}
		if mergedSync.DeviceID == "" && restored.Sync.DeviceID != "" {
			mergedSync.DeviceID = restored.Sync.DeviceID
		}
		if mergedSync.DeviceName == "" && restored.Sync.DeviceName != "" {
			mergedSync.DeviceName = restored.Sync.DeviceName
		}
		if mergedSync.LocalLabel == "" && restored.Sync.LocalLabel != "" {
			mergedSync.LocalLabel = restored.Sync.LocalLabel
		}
		if !mergedSync.OfficialRelayUnlocked && restored.Sync.OfficialRelayUnlocked {
			mergedSync.OfficialRelayUnlocked = true
		}
		if mergedSync.CustomRelay == nil && !mergedSync.OfficialRelayUnlocked && restored.Sync.CustomRelay != nil {
			mergedSync.CustomRelay = cloneRelayProfilePtr(restored.Sync.CustomRelay)
		}
		for devID, card := range restored.Sync.Devices {
			if _, exists := mergedSync.Devices[devID]; !exists {
				mergedSync.Devices[devID] = card
			}
		}
		for msgID, seen := range restored.Sync.SeenMsgs {
			if _, exists := mergedSync.SeenMsgs[msgID]; !exists {
				mergedSync.SeenMsgs[msgID] = seen
			}
		}
		mergedSync.ReplayWatermarkTS = max(liveSync.ReplayWatermarkTS, restored.Sync.ReplayWatermarkTS)
		normalizeSyncState(&mergedSync)
		restored.Sync = mergedSync
	} else if liveSync.ReplayWatermarkTS > restored.Sync.ReplayWatermarkTS {
		restored.Sync.ReplayWatermarkTS = liveSync.ReplayWatermarkTS
	}
	if liveRelayURL != "" && restoredRawRelayURL == "" && restored.Settings.SyncRelayURL == "" {
		restored.Settings.SyncRelayURL = liveRelayURL
	}
	if strings.TrimSpace(liveWebDAV.URL) != "" || liveWebDAV.SyncPassword != "" {
		restored.WebDAV = liveWebDAV
	}

	prev := cloneVaultData(s.data)
	s.data = restored
	if err := s.saveLocked(); err != nil {
		s.data = prev
		if s.syncKS != nil {
			s.syncKS.ResetMinSeenAtCache()
		}
		return models.VaultSnapshotInfo{}, recErr("snapshot-restore", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-restore", "写入恢复数据失败", err))
	}
	if s.syncKS != nil {
		s.syncKS.ResetMinSeenAtCache()
	}
	s.lastSnapDigest = vaultContentDigest(s.data)
	s.resetAutoSnapshotThrottleLocked()
	s.pruneSnapshotsLocked("")
	recInfo("snapshot-restore", start, fmt.Sprintf("id=%s servers=%d keys=%d", cleanID, len(s.data.Servers), len(s.data.SSHKeys)))
	return info, nil
}

func (s *Store) DeleteSnapshot(id string) error {
	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	cleanID, err := validateSnapshotID(id)
	if err != nil {
		return recErr("snapshot-delete", start, err)
	}
	snapDir := s.snapshotsDirLocked()
	snapPath := filepath.Join(snapDir, cleanID+".gsv")
	if filepath.Dir(snapPath) != snapDir {
		return recErr("snapshot-delete", start, diag.New(diag.ErrVaultSnapshot, diagDomain, "snapshot-delete", "无效的快照路径"))
	}
	if err := os.Remove(snapPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return recErr("snapshot-delete", start, diag.New(diag.ErrVaultSnapshot, diagDomain, "snapshot-delete", "快照不存在"))
		}
		return recErr("snapshot-delete", start, diag.Wrap(diag.ErrVaultSnapshot, diagDomain, "snapshot-delete", "删除快照失败", err))
	}
	recInfo("snapshot-delete", start, "id="+cleanID)
	return nil
}

// reencryptSnapshotsLocked re-seals existing GSV2 snapshots when SetPassword changes
// or removes the user's vault password so snapshots remain decryptable.
func (s *Store) reencryptSnapshotsLocked(prevHasPw bool, prevSalt, prevKey []byte) {
	snapDir := s.snapshotsDirLocked()
	ents, err := os.ReadDir(snapDir)
	if err != nil {
		return
	}
	for _, ent := range ents {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".gsv") {
			continue
		}
		baseID := strings.TrimSuffix(ent.Name(), ".gsv")
		if _, vErr := validateSnapshotID(baseID); vErr != nil {
			continue
		}
		fullPath := filepath.Join(snapDir, ent.Name())
		raw, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		var plain []byte
		if prevHasPw {
			plain, rErr = s.enc.OpenV2WithCachedKey(raw, prevSalt, prevKey)
		} else {
			plain, rErr = s.enc.OpenV2WithCachedKey(raw, nil, nil)
		}
		if rErr != nil {
			continue
		}
		resealed, sErr := s.sealSnapshotBytesLocked(plain)
		clear(plain)
		if sErr == nil {
			_ = writeFileAtomic(fullPath, resealed)
		}
	}
}
