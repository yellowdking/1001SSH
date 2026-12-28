package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/setip"
	"github.com/yellowdking/1001SSH/core/vault"
)

func collectAllSetipActiveRegions(store *vault.Store) []string {
	if store == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		val := strings.TrimSpace(raw)
		if val == "" || seen[val] {
			return
		}
		seen[val] = true
		out = append(out, val)
	}
	for _, srv := range store.ListServers() {
		cfg, ok := store.GetSetipConfig(srv.ID)
		if !ok {
			continue
		}
		for _, r := range cfg.Rules {
			add(r.Regions)
		}
		for _, f := range cfg.Forwards {
			add(f.GeoIP)
		}
		for _, g := range cfg.NPMGroups {
			g = strings.TrimSpace(g)
			if g == "" {
				continue
			}
			parts := strings.Split(g, "|")
			if len(parts) >= 2 {
				p0 := strings.TrimSpace(parts[0])
				p1 := strings.TrimSpace(parts[1])
				if _, _, err := setip.NormalizeRegionTokens(p1); err == nil {
					add(p1)
				} else if _, _, err2 := setip.NormalizeRegionTokens(p0); err2 == nil {
					add(p0)
				}
			} else if _, _, err := setip.NormalizeRegionTokens(g); err == nil {
				add(g)
			}
		}
	}
	return out
}

func (a *App) rebuildSetipCombosIfCached(store *vault.Store) {
	if store == nil {
		return
	}
	cacheDir := a.setipCacheDir()
	if cacheDir == "" {
		return
	}
	rawInfo, rawErr := os.Stat(filepath.Join(cacheDir, "raw"))
	combosInfo, combosErr := os.Stat(filepath.Join(cacheDir, "combos"))
	if (rawErr == nil && rawInfo.IsDir()) || (combosErr == nil && combosInfo.IsDir()) {
		_, _ = setip.RebuildAllComboFiles(cacheDir, store.ListSetipCombos(), collectAllSetipActiveRegions(store))
	}
}

func (a *App) SetipGetCacheStatus() (models.SetipListCacheStatus, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipListCacheStatus{}, err
	}
	return setip.GetCacheStatus(a.setipCacheDir(), store.ListSetipCombos()), nil
}

func (a *App) SetipRefreshLists() (models.SetipListCacheStatus, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipListCacheStatus{}, err
	}
	activeRuleRegions := collectAllSetipActiveRegions(store)
	ctx, cancel := context.WithTimeout(a.bgContext(), 2*time.Minute)
	defer cancel()
	return setip.RefreshLocalLists(
		ctx,
		store.GetSettings().EffectiveAppProxy(),
		a.setipCacheDir(),
		store.ListSetipCombos(),
		activeRuleRegions,
	)
}

func (a *App) SetipSaveCombo(combo models.SetipComboPreset) (models.SetipComboPreset, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipComboPreset{}, err
	}
	rawRegions := strings.Join(combo.Regions, ",")
	if strings.TrimSpace(rawRegions) == "" {
		rawRegions = combo.ComboKey
	}
	tokens, derivedKey, err := setip.NormalizeRegionTokens(rawRegions)
	if err != nil {
		return models.SetipComboPreset{}, err
	}
	combo.Regions = tokens
	combo.ComboKey = derivedKey
	saved, err := store.SaveSetipCombo(combo)
	if err != nil {
		return models.SetipComboPreset{}, err
	}
	a.rebuildSetipCombosIfCached(store)
	return saved, nil
}

func (a *App) SetipDeleteCombo(id string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	if err := store.DeleteSetipCombo(id); err != nil {
		return err
	}
	a.rebuildSetipCombosIfCached(store)
	return nil
}

func (a *App) SetipGetServerConfig(serverID string) (models.SetipServerConfig, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	srvID := strings.TrimSpace(serverID)
	if cfg, ok := store.GetSetipConfig(srvID); ok {
		if cfg.Rules == nil {
			cfg.Rules = []models.SetipRuleSpec{}
		}
		return cfg, nil
	}
	return models.SetipServerConfig{
		ServerID: srvID,
		Mode:     models.SetipModeLocal,
		Rules:    []models.SetipRuleSpec{},
	}, nil
}

func (a *App) SetipSaveServerConfig(cfg models.SetipServerConfig) (models.SetipServerConfig, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	saved, err := store.SaveSetipConfig(cfg)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	a.rebuildSetipCombosIfCached(store)
	return saved, nil
}

func (a *App) SetipInspect(sessionID, serverID string) (models.SetipInspectResult, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipInspectResult{}, err
	}
	sid := strings.TrimSpace(sessionID)
	srvID := strings.TrimSpace(serverID)
	if srvID == "" && sid != "" {
		srvID = sshMgr.GetSessionServerID(sid)
	}
	savedCfg, ok := store.GetSetipConfig(srvID)
	if !ok {
		savedCfg = models.SetipServerConfig{
			ServerID: srvID,
			Rules:    []models.SetipRuleSpec{},
		}
	}
	localStatus := setip.GetCacheStatus(a.setipCacheDir(), store.ListSetipCombos())
	return setip.InspectRemote(a.bgContext(), sshMgr, sid, savedCfg, localStatus)
}

func (a *App) SetipApply(sessionID string, cfg models.SetipServerConfig) (models.SetipServerConfig, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	sid := strings.TrimSpace(sessionID)
	if strings.TrimSpace(cfg.ServerID) == "" && sid != "" {
		cfg.ServerID = sshMgr.GetSessionServerID(sid)
	}
	updated, err := setip.ApplyConfig(
		a.bgContext(),
		sshMgr,
		sid,
		store.GetSettings().EffectiveAppProxy(),
		a.setipCacheDir(),
		cfg,
		store.ListSetipCombos(),
	)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	if strings.TrimSpace(updated.ServerID) != "" {
		saved, sErr := store.SaveSetipConfig(updated)
		if sErr != nil {
			return models.SetipServerConfig{}, sErr
		}
		updated = saved
	}
	return updated, nil
}

func (a *App) SetipPushLists(sessionID, serverID string) (models.SetipServerConfig, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	sid := strings.TrimSpace(sessionID)
	srvID := strings.TrimSpace(serverID)
	if srvID == "" && sid != "" {
		srvID = sshMgr.GetSessionServerID(sid)
	}
	cfg, ok := store.GetSetipConfig(srvID)
	if !ok {
		cfg = models.SetipServerConfig{
			ServerID: srvID,
			Mode:     models.SetipModeLocal,
			Rules:    []models.SetipRuleSpec{},
		}
	}
	if cfg.Mode == "" {
		cfg.Mode = models.SetipModeLocal
	}
	updated, err := setip.PushLatestListsOnly(
		a.bgContext(),
		sshMgr,
		sid,
		store.GetSettings().EffectiveAppProxy(),
		a.setipCacheDir(),
		cfg,
		store.ListSetipCombos(),
	)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	if strings.TrimSpace(updated.ServerID) != "" {
		saved, sErr := store.SaveSetipConfig(updated)
		if sErr != nil {
			return models.SetipServerConfig{}, sErr
		}
		updated = saved
	}
	return updated, nil
}

func (a *App) SetipTogglePause(sessionID string, pause bool) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return setip.TogglePause(a.bgContext(), sshMgr, strings.TrimSpace(sessionID), pause)
}
