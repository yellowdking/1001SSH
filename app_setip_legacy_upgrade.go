package main

import (
	"strings"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/setip"
)

// Windows-only legacy v1/v2 -> v3 upgrade Wails bindings (removable once servers are migrated).

func (a *App) SetipPreviewLegacyUpgrade(sessionID, serverID string) (models.SetipLegacyUpgradePlan, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipLegacyUpgradePlan{}, err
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
	return setip.PreviewLegacyUpgradeWithCache(a.bgContext(), sshMgr, sid, a.setipCacheDir(), savedCfg)
}

func (a *App) SetipRunLegacyUpgrade(sessionID, serverID, mode string) (models.SetipLegacyUpgradeResult, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipLegacyUpgradeResult{}, err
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
	runMode := models.SetipRunMode(strings.ToLower(strings.TrimSpace(mode)))
	res, err := setip.RunLegacyUpgrade(
		a.bgContext(),
		sshMgr,
		sid,
		store.GetSettings().EffectiveAppProxy(),
		a.setipCacheDir(),
		savedCfg,
		runMode,
		store.ListSetipCombos(),
		func(ev models.SetipLegacyUpgradeProgressEvent) {
			a.emitEvent("setip:legacy-upgrade-progress", ev)
		},
	)
	if err != nil {
		return models.SetipLegacyUpgradeResult{}, err
	}
	if strings.TrimSpace(res.Config.ServerID) != "" {
		saved, sErr := store.SaveSetipConfig(res.Config)
		if sErr != nil {
			return models.SetipLegacyUpgradeResult{}, sErr
		}
		res.Config = saved
	}
	return res, nil
}
