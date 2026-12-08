package vault

import (
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/GravitySSH/core/models"
)

func cloneSetipServerConfig(cfg models.SetipServerConfig) models.SetipServerConfig {
	out := cfg
	if cfg.Rules != nil {
		out.Rules = make([]models.SetipRuleSpec, len(cfg.Rules))
		copy(out.Rules, cfg.Rules)
	} else {
		out.Rules = []models.SetipRuleSpec{}
	}
	if cfg.Forwards != nil {
		out.Forwards = make([]models.SetipPortForwardSpec, len(cfg.Forwards))
		copy(out.Forwards, cfg.Forwards)
	}
	if cfg.NPMGroups != nil {
		out.NPMGroups = make([]string, len(cfg.NPMGroups))
		copy(out.NPMGroups, cfg.NPMGroups)
	}
	return out
}

func cloneSetipProfiles(src map[string]models.SetipServerConfig) map[string]models.SetipServerConfig {
	if src == nil {
		return nil
	}
	out := make(map[string]models.SetipServerConfig, len(src))
	for k, v := range src {
		out[k] = cloneSetipServerConfig(v)
	}
	return out
}

func cloneSetipCombo(c models.SetipComboPreset) models.SetipComboPreset {
	out := c
	if c.Regions != nil {
		out.Regions = make([]string, len(c.Regions))
		copy(out.Regions, c.Regions)
	} else {
		out.Regions = []string{}
	}
	return out
}

func cloneSetipCombos(src []models.SetipComboPreset) []models.SetipComboPreset {
	if src == nil {
		return nil
	}
	out := make([]models.SetipComboPreset, len(src))
	for i, c := range src {
		out[i] = cloneSetipCombo(c)
	}
	return out
}

func normalizeSetipServerConfig(cfg models.SetipServerConfig) models.SetipServerConfig {
	cfg.ServerID = strings.TrimSpace(cfg.ServerID)
	mode := models.SetipRunMode(strings.ToLower(strings.TrimSpace(string(cfg.Mode))))
	if mode != models.SetipModeServer {
		mode = models.SetipModeLocal
	}
	cfg.Mode = mode
	cfg.WhitelistV4 = strings.TrimSpace(cfg.WhitelistV4)
	cfg.WhitelistV6 = strings.TrimSpace(cfg.WhitelistV6)
	cfg.LastPushedListAt = strings.TrimSpace(cfg.LastPushedListAt)
	cfg.LastPushedScriptVersion = strings.TrimSpace(cfg.LastPushedScriptVersion)
	cfg.LastAppliedAt = strings.TrimSpace(cfg.LastAppliedAt)

	cleanRules := make([]models.SetipRuleSpec, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		r.Ports = strings.TrimSpace(r.Ports)
		r.Regions = strings.TrimSpace(r.Regions)
		r.Label = strings.TrimSpace(r.Label)
		if r.Ports == "" || r.Regions == "" {
			continue
		}
		cleanRules = append(cleanRules, r)
	}
	cfg.Rules = cleanRules

	cleanFwds := make([]models.SetipPortForwardSpec, 0, len(cfg.Forwards))
	for _, f := range cfg.Forwards {
		f.ListenPort = strings.TrimSpace(f.ListenPort)
		f.TargetHost = strings.TrimSpace(f.TargetHost)
		f.TargetPort = strings.TrimSpace(f.TargetPort)
		f.Proto = strings.ToLower(strings.TrimSpace(f.Proto))
		f.GeoIP = strings.TrimSpace(f.GeoIP)
		f.Label = strings.TrimSpace(f.Label)
		if f.ListenPort == "" || f.TargetHost == "" {
			continue
		}
		if f.Proto != "udp" && f.Proto != "both" {
			f.Proto = "tcp"
		}
		if f.TargetPort == "" {
			if strings.Contains(f.ListenPort, "-") {
				f.TargetPort = "same"
			} else {
				f.TargetPort = f.ListenPort
			}
		}
		cleanFwds = append(cleanFwds, f)
	}
	cfg.Forwards = cleanFwds

	if len(cfg.NPMGroups) > 0 {
		seen := make(map[string]bool, len(cfg.NPMGroups))
		groups := make([]string, 0, len(cfg.NPMGroups))
		for _, g := range cfg.NPMGroups {
			g = strings.TrimSpace(g)
			if g == "" {
				continue
			}
			key := strings.ToLower(g)
			if !seen[key] {
				seen[key] = true
				groups = append(groups, g)
			}
		}
		cfg.NPMGroups = groups
	} else {
		cfg.NPMGroups = nil
	}

	return cfg
}

func canonicalComboKeyFromRegions(regions []string) ([]string, string) {
	seen := make(map[string]bool, len(regions))
	clean := make([]string, 0, len(regions))
	for _, raw := range regions {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == '_' || r == ' ' || r == '\t' || r == '，' || r == '、' || r == ';' || r == '；'
		}) {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			clean = append(clean, t)
		}
	}
	return clean, strings.Join(clean, "_")
}

func (s *Store) GetSetipConfig(serverID string) (models.SetipServerConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id := strings.TrimSpace(serverID)
	if id == "" || s.closed || s.locked || s.data.SetipProfiles == nil {
		return models.SetipServerConfig{}, false
	}
	cfg, ok := s.data.SetipProfiles[id]
	if !ok {
		return models.SetipServerConfig{}, false
	}
	return cloneSetipServerConfig(cfg), true
}

func (s *Store) SaveSetipConfig(cfg models.SetipServerConfig) (models.SetipServerConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.SetipServerConfig{}, errVaultClosed
	}
	if s.locked {
		return models.SetipServerConfig{}, errVaultLocked
	}
	norm := normalizeSetipServerConfig(cfg)
	if norm.ServerID == "" {
		return models.SetipServerConfig{}, errors.New("服务器 ID 不能为空")
	}

	prev := cloneSetipProfiles(s.data.SetipProfiles)
	if s.data.SetipProfiles == nil {
		s.data.SetipProfiles = make(map[string]models.SetipServerConfig)
	}
	s.data.SetipProfiles[norm.ServerID] = cloneSetipServerConfig(norm)
	if err := s.saveLocked(); err != nil {
		s.data.SetipProfiles = prev
		return models.SetipServerConfig{}, err
	}
	return cloneSetipServerConfig(norm), nil
}

func (s *Store) ListSetipCombos() []models.SetipComboPreset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.locked || len(s.data.SetipCombos) == 0 {
		return []models.SetipComboPreset{}
	}
	return cloneSetipCombos(s.data.SetipCombos)
}

func (s *Store) SaveSetipCombo(combo models.SetipComboPreset) (models.SetipComboPreset, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.SetipComboPreset{}, errVaultClosed
	}
	if s.locked {
		return models.SetipComboPreset{}, errVaultLocked
	}

	combo.ID = strings.TrimSpace(combo.ID)
	combo.Name = strings.TrimSpace(combo.Name)
	combo.ComboKey = strings.ToLower(strings.TrimSpace(combo.ComboKey))

	regions, derivedKey := canonicalComboKeyFromRegions(combo.Regions)
	if len(regions) == 0 && combo.ComboKey != "" {
		regions, derivedKey = canonicalComboKeyFromRegions([]string{combo.ComboKey})
	}
	if len(regions) == 0 {
		return models.SetipComboPreset{}, errors.New("地区组合不能为空")
	}
	combo.Regions = regions
	if combo.ComboKey == "" {
		combo.ComboKey = derivedKey
	}
	if combo.Name == "" {
		combo.Name = combo.ComboKey
	}
	combo.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	prev := cloneSetipCombos(s.data.SetipCombos)
	idx := -1
	for i, cur := range s.data.SetipCombos {
		if (combo.ID != "" && cur.ID == combo.ID) || strings.EqualFold(cur.ComboKey, combo.ComboKey) {
			idx = i
			break
		}
	}
	if idx >= 0 {
		combo.ID = s.data.SetipCombos[idx].ID
		s.data.SetipCombos[idx] = cloneSetipCombo(combo)
	} else {
		if combo.ID == "" {
			combo.ID = uuid.NewString()
		}
		s.data.SetipCombos = append(s.data.SetipCombos, cloneSetipCombo(combo))
	}

	if err := s.saveLocked(); err != nil {
		s.data.SetipCombos = prev
		return models.SetipComboPreset{}, err
	}
	return cloneSetipCombo(combo), nil
}

func (s *Store) DeleteSetipCombo(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return nil
	}
	for i, cur := range s.data.SetipCombos {
		if cur.ID == cleanID || strings.EqualFold(cur.ComboKey, cleanID) {
			prev := cloneSetipCombos(s.data.SetipCombos)
			s.data.SetipCombos = append(s.data.SetipCombos[:i], s.data.SetipCombos[i+1:]...)
			if err := s.saveLocked(); err != nil {
				s.data.SetipCombos = prev
				return err
			}
			return nil
		}
	}
	return nil
}
