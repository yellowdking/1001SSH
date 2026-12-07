package vault

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/schema"
)

const (
	tunnelTimestampLayout = "2006-01-02T15:04:05.000Z"
	maxTombstoneEntries   = 1024
)

func formatTunnelNow() string {
	return time.Now().UTC().Format(tunnelTimestampLayout)
}

func parseTunnelTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func cloneTunnels(src []models.TunnelRule) []models.TunnelRule {
	if src == nil {
		return nil
	}
	out := make([]models.TunnelRule, len(src))
	copy(out, src)
	return out
}

func cloneTombstones(src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func (s *Store) serverExistsLocked(serverID string) bool {
	if serverID == "" {
		return false
	}
	for _, srv := range s.data.Servers {
		if srv.ID == serverID {
			return true
		}
	}
	return false
}

func (s *Store) recordTombstoneLocked(id string, at time.Time) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	if s.data.Tombstones == nil {
		s.data.Tombstones = make(map[string]string)
	}
	s.data.Tombstones[id] = at.UTC().Format(tunnelTimestampLayout)
	s.pruneTombstonesLocked()
}

func (s *Store) pruneTombstonesLocked() {
	if len(s.data.Tombstones) <= maxTombstoneEntries {
		return
	}
	type item struct {
		id string
		ts time.Time
	}
	all := make([]item, 0, len(s.data.Tombstones))
	for k, v := range s.data.Tombstones {
		all = append(all, item{id: k, ts: parseTunnelTime(v)})
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].ts.After(all[j].ts)
	})
	for _, old := range all[maxTombstoneEntries:] {
		delete(s.data.Tombstones, old.id)
	}
}

func (s *Store) ListTunnels(serverID string) []models.TunnelRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	filter := strings.TrimSpace(serverID)
	out := make([]models.TunnelRule, 0, len(s.data.Tunnels))
	for _, r := range s.data.Tunnels {
		if filter == "" || r.ServerID == filter {
			out = append(out, r)
		}
	}
	return out
}

func (s *Store) GetTunnel(id string) (*models.TunnelRule, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, errVaultClosed
	}
	if s.locked {
		return nil, errVaultLocked
	}
	cleanID := strings.TrimSpace(id)
	for _, r := range s.data.Tunnels {
		if r.ID == cleanID {
			cp := r
			return &cp, nil
		}
	}
	return nil, diag.New(diag.ErrSSHTunnel, diagDomain, "tunnel-get", fmt.Sprintf("端口转发规则不存在: %s", cleanID))
}

func (s *Store) SaveTunnel(rule models.TunnelRule) (models.TunnelRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.TunnelRule{}, errVaultClosed
	}
	if s.locked {
		return models.TunnelRule{}, errVaultLocked
	}
	if err := schema.NormalizeAndValidateTunnel(&rule); err != nil {
		return models.TunnelRule{}, err
	}
	if !s.serverExistsLocked(rule.ServerID) {
		return models.TunnelRule{}, diag.New(diag.ErrSchemaInvalid, diagDomain, "serverId", "关联服务器不存在")
	}

	nowStr := formatTunnelNow()
	prevTunnels := cloneTunnels(s.data.Tunnels)
	prevTombstones := cloneTombstones(s.data.Tombstones)

	idx := -1
	if rule.ID != "" {
		for i, cur := range s.data.Tunnels {
			if cur.ID == rule.ID {
				idx = i
				break
			}
		}
	}
	if idx >= 0 {
		existing := s.data.Tunnels[idx]
		if existing.CreatedAt != "" {
			rule.CreatedAt = existing.CreatedAt
		} else if rule.CreatedAt == "" {
			rule.CreatedAt = nowStr
		}
		rule.UpdatedAt = nowStr
		s.data.Tunnels[idx] = rule
	} else {
		if rule.ID == "" {
			rule.ID = uuid.NewString()
		}
		if rule.CreatedAt == "" {
			rule.CreatedAt = nowStr
		}
		rule.UpdatedAt = nowStr
		s.data.Tunnels = append(s.data.Tunnels, rule)
	}
	if s.data.Tombstones != nil {
		delete(s.data.Tombstones, rule.ID)
	}

	if err := s.saveLocked(); err != nil {
		s.data.Tunnels = prevTunnels
		s.data.Tombstones = prevTombstones
		return models.TunnelRule{}, err
	}
	s.resetAutoSnapshotThrottleLocked()
	return rule, nil
}

func (s *Store) DeleteTunnel(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	cleanID := strings.TrimSpace(id)
	for i, cur := range s.data.Tunnels {
		if cur.ID == cleanID {
			s.autoSnapshotBeforeMutationLocked("删除端口转发前备份")
			prevTunnels := cloneTunnels(s.data.Tunnels)
			prevTombstones := cloneTombstones(s.data.Tombstones)
			s.data.Tunnels = append(s.data.Tunnels[:i], s.data.Tunnels[i+1:]...)
			s.recordTombstoneLocked(cleanID, time.Now().UTC())
			if err := s.saveLocked(); err != nil {
				s.data.Tunnels = prevTunnels
				s.data.Tombstones = prevTombstones
				return err
			}
			return nil
		}
	}
	return nil
}

func tunnelNaturalKey(r models.TunnelRule) string {
	if r.ListenPort == 0 {
		return fmt.Sprintf("%s|%s|%s|0|%s|%d", r.ServerID, r.Mode, strings.ToLower(r.BindHost), strings.ToLower(r.TargetHost), r.TargetPort)
	}
	return fmt.Sprintf("%s|%s|%s|%d", r.ServerID, r.Mode, strings.ToLower(r.BindHost), r.ListenPort)
}

func sanitizeTunnelsWithServerMap(in []models.TunnelRule, srvIDMap map[string]string, validServers map[string]bool) []models.TunnelRule {
	if len(in) == 0 {
		return []models.TunnelRule{}
	}
	out := make([]models.TunnelRule, 0, len(in))
	seenID := make(map[string]bool, len(in))
	nowStr := formatTunnelNow()
	for _, raw := range in {
		r := raw
		if srvIDMap != nil {
			r.ServerID = remapID(srvIDMap, strings.TrimSpace(r.ServerID))
		}
		if err := schema.NormalizeAndValidateTunnel(&r); err != nil {
			continue
		}
		if validServers != nil && !validServers[r.ServerID] {
			continue
		}
		r.ID = recordIDOrNew(r.ID)
		if seenID[r.ID] {
			r.ID = uuid.NewString()
		}
		seenID[r.ID] = true
		if r.CreatedAt == "" {
			r.CreatedAt = nowStr
		}
		if r.UpdatedAt == "" {
			r.UpdatedAt = r.CreatedAt
		}
		out = append(out, r)
	}
	return out
}

func (s *Store) mergeTunnels(incoming []models.TunnelRule, incomingTombstones map[string]string, srvIDMap map[string]string, sum *models.SyncImportSummary) {
	if len(incomingTombstones) > 0 {
		if s.data.Tombstones == nil {
			s.data.Tombstones = make(map[string]string, len(incomingTombstones))
		}
		for rawID, delAtStr := range incomingTombstones {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			inDelAt := parseTunnelTime(delAtStr)
			if inDelAt.IsZero() {
				continue
			}
			curDelAt := parseTunnelTime(s.data.Tombstones[id])
			if curDelAt.IsZero() || inDelAt.After(curDelAt) {
				s.data.Tombstones[id] = inDelAt.Format(tunnelTimestampLayout)
			}
			if idx := slices.IndexFunc(s.data.Tunnels, func(t models.TunnelRule) bool { return t.ID == id }); idx >= 0 {
				localUpd := parseTunnelTime(s.data.Tunnels[idx].UpdatedAt)
				if localUpd.IsZero() || !localUpd.After(inDelAt) {
					s.data.Tunnels = append(s.data.Tunnels[:idx], s.data.Tunnels[idx+1:]...)
				}
			}
		}
		s.pruneTombstonesLocked()
	}

	if len(incoming) == 0 {
		return
	}

	validServers := make(map[string]bool, len(s.data.Servers))
	for _, srv := range s.data.Servers {
		validServers[srv.ID] = true
	}

	nowStr := formatTunnelNow()
	for _, raw := range incoming {
		r := raw
		r.ServerID = remapID(srvIDMap, strings.TrimSpace(r.ServerID))
		if err := schema.NormalizeAndValidateTunnel(&r); err != nil {
			continue
		}
		if !validServers[r.ServerID] {
			continue
		}
		r.ID = recordIDOrNew(r.ID)
		if r.CreatedAt == "" {
			r.CreatedAt = nowStr
		}
		if r.UpdatedAt == "" {
			r.UpdatedAt = r.CreatedAt
		}
		inUpd := parseTunnelTime(r.UpdatedAt)

		if delStr, tombstoned := s.data.Tombstones[r.ID]; tombstoned {
			delAt := parseTunnelTime(delStr)
			if !delAt.IsZero() && (inUpd.IsZero() || !inUpd.After(delAt)) {
				continue
			}
			delete(s.data.Tombstones, r.ID)
		}

		natKey := tunnelNaturalKey(r)
		idx := slices.IndexFunc(s.data.Tunnels, func(cur models.TunnelRule) bool {
			return cur.ID == r.ID || tunnelNaturalKey(cur) == natKey
		})
		if idx >= 0 {
			local := s.data.Tunnels[idx]
			localUpd := parseTunnelTime(local.UpdatedAt)
			if !localUpd.IsZero() && !inUpd.IsZero() && inUpd.Before(localUpd) {
				continue
			}
			r.ID = local.ID
			if local.CreatedAt != "" {
				r.CreatedAt = local.CreatedAt
			}
			s.data.Tunnels[idx] = r
			if sum != nil {
				sum.TunnelsUpdated++
			}
		} else {
			s.data.Tunnels = append(s.data.Tunnels, r)
			if sum != nil {
				sum.TunnelsAdded++
			}
		}
	}
}
