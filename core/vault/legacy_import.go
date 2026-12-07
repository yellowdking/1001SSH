package vault

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/schema"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

// legacyImportCounts is a secret-free summary used for diagnostics.
type legacyImportCounts struct {
	servers, keys, shortcuts, templates, tunnels, history int
	settings, sync                                        bool
}

func (c legacyImportCounts) String() string {
	return fmt.Sprintf("servers=%d keys=%d shortcuts=%d templates=%d tunnels=%d history=%d settings=%t sync=%t",
		c.servers, c.keys, c.shortcuts, c.templates, c.tunnels, c.history, c.settings, c.sync)
}

// ImportLegacyData merges decrypted legacy Android data into the unlocked vault.
// Existing IDs are never overwritten, secrets are kept as plaintext inside the
// (encrypted) vault, and the result is persisted once atomically; on failure the
// in-memory state is rolled back.
func (s *Store) ImportLegacyData(req models.LegacyAndroidImportRequest) error {
	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}

	prev := cloneVaultData(s.data)
	var cnt legacyImportCounts

	isFreshStore := len(prev.Servers) == 0 && len(prev.SSHKeys) == 0

	keyMap := s.legacyImportKeys(req.SSHKeys, &cnt)
	srvMap := s.legacyImportServers(req.Servers, keyMap, &cnt)
	s.legacyImportShortcuts(req.Shortcuts, &cnt)
	s.legacyImportTemplates(req.Templates, &cnt)
	s.legacyImportTunnels(req.Tunnels, srvMap, &cnt)
	s.legacyImportHistory(req.History, &cnt)

	var importedRelayURI string
	if req.Settings != nil {
		importedRelayURI = strings.TrimSpace(req.Settings.SyncRelayURL)
		st := schema.SanitizeSettings(*req.Settings)
		if importedRelayURI != "" {
			st.SyncRelayURL = importedRelayURI
		} else if prev.Settings.SyncRelayURL != "" {
			st.SyncRelayURL = prev.Settings.SyncRelayURL
		}
		s.data.Settings = st
		cnt.settings = true
	}
	eligibleSyncAdopt := syncStateEmpty(prev.Sync) ||
		(isFreshStore && len(prev.Sync.Devices) == 0 && !prev.Sync.OfficialRelayUnlocked && prev.Sync.CustomRelay == nil && len(prev.Sync.PendingTokenDeletes) == 0)
	if req.Sync != nil && eligibleSyncAdopt {
		st := cloneVaultSyncState(*req.Sync)
		if st.ReplayWatermarkTS < prev.Sync.ReplayWatermarkTS {
			st.ReplayWatermarkTS = prev.Sync.ReplayWatermarkTS
		}
		if st.MasterSeedB64U == "" && prev.Sync.MasterSeedB64U != "" {
			st.MasterSeedB64U = prev.Sync.MasterSeedB64U
		}
		normalizeSyncState(&st)
		s.data.Sync = st
		cnt.sync = true
	}
	if importedRelayURI != "" && s.data.Sync.CustomRelay == nil {
		if prof, pErr := envelope.ParseRelayURI(importedRelayURI); pErr == nil && prof != nil {
			s.data.Sync.CustomRelay = prof
		}
	}

	if err := s.saveLocked(); err != nil {
		s.data = prev
		if s.syncKS != nil {
			s.syncKS.ResetMinSeenAtCache()
		}
		return recErr("legacy-import", start, fmt.Errorf("persist legacy import: %w", err))
	}
	if s.syncKS != nil {
		s.syncKS.ResetMinSeenAtCache()
	}
	recInfo("legacy-import", start, cnt.String())
	return nil
}

func syncStateEmpty(st models.VaultSyncState) bool {
	return st.MasterSeedB64U == "" && st.DeviceID == "" && st.DeviceName == "" &&
		st.LocalLabel == "" && !st.OfficialRelayUnlocked &&
		st.CustomRelay == nil && len(st.Devices) == 0 && len(st.PendingTokenDeletes) == 0 &&
		len(st.SeenMsgs) == 0 && st.ReplayWatermarkTS == 0
}

// legacyImportKeys merges SSH keys and returns legacy-ID -> vault-ID remapping
// (including keys deduplicated onto an existing local fingerprint).
func (s *Store) legacyImportKeys(in []models.SSHKeyRecord, cnt *legacyImportCounts) map[string]string {
	keyMap := make(map[string]string, len(in))
	usedID := make(map[string]bool, len(s.data.SSHKeys)+len(in))
	byFP := make(map[string]string, len(s.data.SSHKeys)+len(in))
	for _, k := range s.data.SSHKeys {
		usedID[k.ID] = true
		if k.Fingerprint != "" {
			byFP[k.Fingerprint] = k.ID
		}
	}
	for _, raw := range in {
		k := raw
		origID := strings.TrimSpace(k.ID)
		if origID != "" && usedID[origID] {
			keyMap[origID] = origID
			continue
		}
		k.Name = sanitizeSSHKeyName(k.Name)
		k.Comment = sshkey.SanitizeComment(k.Comment)
		k.PrivateKeyPEM = strings.TrimSpace(k.PrivateKeyPEM)
		k.Fingerprint = strings.TrimSpace(k.Fingerprint)
		k.PublicKey = strings.TrimSpace(k.PublicKey)
		k.KeyType = strings.TrimSpace(k.KeyType)

		if k.PrivateKeyPEM != "" {
			parsed, err := sshkey.ParsePrivateKey(k.PrivateKeyPEM, k.Passphrase)
			switch {
			case err == nil:
				k.Fingerprint = parsed.Fingerprint
				if k.KeyType == "" {
					k.KeyType = parsed.KeyType
				}
				if k.PublicKey == "" {
					k.PublicKey = formatAuthorizedPubKey(parsed.PublicKey, k.Comment)
				}
			case k.Fingerprint == "":
				continue // unusable key without any identity
			}
		} else if k.PublicKey != "" {
			kt, fp, pub, ok := parseStrictPublicKey(k.PublicKey, k.Comment)
			if !ok {
				continue
			}
			k.KeyType, k.Fingerprint, k.PublicKey = kt, fp, pub
		} else {
			continue
		}

		if existing, dup := byFP[k.Fingerprint]; dup && k.Fingerprint != "" {
			if origID != "" {
				keyMap[origID] = existing
			}
			continue
		}
		if origID == "" {
			k.ID = uuid.NewString()
		} else {
			k.ID = origID
		}
		if k.Name == "" {
			k.Name = defaultGeneratedKeyName(k.KeyType, s.data.SSHKeys)
		}
		if k.CreatedAt.IsZero() {
			k.CreatedAt = time.Now()
		}
		s.data.SSHKeys = append(s.data.SSHKeys, k)
		usedID[k.ID] = true
		if k.Fingerprint != "" {
			byFP[k.Fingerprint] = k.ID
		}
		if origID != "" {
			keyMap[origID] = k.ID
		}
		cnt.keys++
	}
	return keyMap
}

func (s *Store) legacyImportServers(in []models.ServerConfig, keyMap map[string]string, cnt *legacyImportCounts) map[string]string {
	srvMap := make(map[string]string, len(in))
	validKeys := make(map[string]bool, len(s.data.SSHKeys))
	for _, k := range s.data.SSHKeys {
		validKeys[k.ID] = true
	}
	usedID := make(map[string]bool, len(s.data.Servers)+len(in))
	for _, srv := range s.data.Servers {
		usedID[srv.ID] = true
	}
	var addedIdx []int
	for _, raw := range in {
		srv := raw
		origID := strings.TrimSpace(srv.ID)
		if origID != "" && usedID[origID] {
			srvMap[origID] = origID
			continue
		}
		if origID == "" {
			srv.ID = uuid.NewString()
		} else {
			srv.ID = origID
		}
		if !normalizeServerConfig(&srv, s.data.Settings.DefaultKeepAliveSeconds) {
			continue
		}
		srv.SSHKeyID = remapID(keyMap, srv.SSHKeyID)
		srv.JumpHost.SSHKeyID = remapID(keyMap, srv.JumpHost.SSHKeyID)
		if srv.SSHKeyID != "" && !validKeys[srv.SSHKeyID] {
			srv.SSHKeyID = ""
			if srv.AuthType == models.AuthKey || srv.AuthType == models.AuthBoth {
				srv.AuthType = models.AuthPassword
			}
		}
		if srv.JumpHost.SSHKeyID != "" && !validKeys[srv.JumpHost.SSHKeyID] {
			srv.JumpHost.SSHKeyID = ""
			if srv.JumpHost.AuthType == models.AuthKey || srv.JumpHost.AuthType == models.AuthBoth {
				srv.JumpHost.AuthType = models.AuthPassword
			}
		}
		now := time.Now()
		if srv.CreatedAt.IsZero() {
			srv.CreatedAt = now
		}
		if srv.UpdatedAt.IsZero() {
			srv.UpdatedAt = srv.CreatedAt
		}
		usedID[srv.ID] = true
		if origID != "" {
			srvMap[origID] = srv.ID
		}
		s.data.Servers = append(s.data.Servers, srv)
		addedIdx = append(addedIdx, len(s.data.Servers)-1)
		cnt.servers++
	}
	// Drop jump references to servers that do not exist, then break cycles.
	for _, i := range addedIdx {
		jh := &s.data.Servers[i].JumpHost
		if jh.Mode == models.JumpServer && !usedID[jh.ServerID] {
			jh.Mode = models.JumpNone
			jh.ServerID = ""
		}
	}
	breakJumpCycles(s.data.Servers, addedIdx)
	return srvMap
}

func (s *Store) legacyImportTunnels(in []models.TunnelRule, srvMap map[string]string, cnt *legacyImportCounts) {
	if len(in) == 0 {
		return
	}
	validServers := make(map[string]bool, len(s.data.Servers))
	for _, srv := range s.data.Servers {
		validServers[srv.ID] = true
	}
	usedID := make(map[string]bool, len(s.data.Tunnels)+len(in))
	for _, t := range s.data.Tunnels {
		usedID[t.ID] = true
	}
	nowStr := formatTunnelNow()
	for _, raw := range in {
		r := raw
		origID := strings.TrimSpace(r.ID)
		if origID != "" && usedID[origID] {
			continue
		}
		r.ServerID = remapID(srvMap, strings.TrimSpace(r.ServerID))
		if err := schema.NormalizeAndValidateTunnel(&r); err != nil {
			continue
		}
		if !validServers[r.ServerID] {
			continue
		}
		if origID == "" {
			r.ID = uuid.NewString()
		} else {
			r.ID = origID
		}
		if r.CreatedAt == "" {
			r.CreatedAt = nowStr
		}
		if r.UpdatedAt == "" {
			r.UpdatedAt = r.CreatedAt
		}
		usedID[r.ID] = true
		s.data.Tunnels = append(s.data.Tunnels, r)
		cnt.tunnels++
	}
}

func (s *Store) legacyImportShortcuts(in []models.CommandShortcut, cnt *legacyImportCounts) {
	used := make(map[string]bool, len(s.data.Shortcuts))
	for _, sc := range s.data.Shortcuts {
		used[sc.ID] = true
	}
	for _, raw := range in {
		sc := raw
		sc.Command = strings.TrimSpace(sc.Command)
		if sc.Command == "" {
			continue
		}
		sc.ID = strings.TrimSpace(sc.ID)
		if sc.ID != "" && used[sc.ID] {
			continue
		}
		if sc.ID == "" {
			sc.ID = uuid.NewString()
		}
		sc.Name = strings.TrimSpace(sc.Name)
		if sc.Name == "" {
			sc.Name = sc.Command
		}
		sc.Category = strings.TrimSpace(sc.Category)
		sc.Description = strings.TrimSpace(sc.Description)
		if sc.CreatedAt.IsZero() {
			sc.CreatedAt = time.Now()
		}
		if sc.UpdatedAt.IsZero() {
			sc.UpdatedAt = sc.CreatedAt
		}
		used[sc.ID] = true
		s.data.Shortcuts = append(s.data.Shortcuts, sc)
		cnt.shortcuts++
	}
}

func (s *Store) legacyImportTemplates(in []models.BuiltinTemplate, cnt *legacyImportCounts) {
	used := make(map[string]bool, len(s.data.Templates))
	presets := make(map[string]bool, len(s.data.Templates))
	for _, t := range s.data.Templates {
		used[t.ID] = true
		if t.PresetID != "" {
			presets[t.PresetID] = true
		}
	}
	for _, tpl := range sanitizeTemplates(in) {
		if used[tpl.ID] || (tpl.PresetID != "" && presets[tpl.PresetID]) {
			continue
		}
		used[tpl.ID] = true
		s.data.Templates = append(s.data.Templates, tpl)
		cnt.templates++
	}
}

func (s *Store) legacyImportHistory(in []models.CommandRecord, cnt *legacyImportCounts) {
	if len(in) == 0 {
		return
	}
	used := make(map[string]bool, len(s.data.History))
	for _, h := range s.data.History {
		used[h.ID] = true
	}
	for _, raw := range in {
		h := raw
		h.Command = strings.TrimSpace(h.Command)
		if h.Command == "" {
			continue
		}
		h.ID = strings.TrimSpace(h.ID)
		if h.ID != "" && used[h.ID] {
			continue
		}
		if h.ID == "" {
			h.ID = uuid.NewString()
		}
		if h.ExecutedAt.IsZero() {
			h.ExecutedAt = time.Now()
		}
		used[h.ID] = true
		s.data.History = append(s.data.History, h)
		cnt.history++
	}
	if cnt.history == 0 {
		return
	}
	// History is chronological (oldest first); keep the newest MaxHistoryEntries.
	sort.SliceStable(s.data.History, func(i, j int) bool {
		return s.data.History[i].ExecutedAt.Before(s.data.History[j].ExecutedAt)
	})
	maxEntries := s.data.Settings.MaxHistoryEntries
	if maxEntries <= 0 {
		maxEntries = 2000
	}
	if excess := len(s.data.History) - maxEntries; excess > 0 {
		s.data.History = append([]models.CommandRecord(nil), s.data.History[excess:]...)
	}
}
