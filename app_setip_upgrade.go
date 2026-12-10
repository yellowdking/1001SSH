package main

import (
	"strings"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/setip"
)

// Windows-only setip server upgrade bindings (temporary helper; removable after all servers are migrated).

func (a *App) SetipPreviewUpgrade(sessionID, serverID string) (models.SetipUpgradePlan, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipUpgradePlan{}, err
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
	return setip.PreviewSetipUpgradeWithCache(a.bgContext(), sshMgr, sid, a.setipCacheDir(), savedCfg)
}

func (a *App) SetipRunUpgrade(sessionID, serverID, mode string) (models.SetipUpgradeResult, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SetipUpgradeResult{}, err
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
	res, err := setip.RunSetipUpgrade(
		a.bgContext(),
		sshMgr,
		sid,
		store.GetSettings().EffectiveAppProxy(),
		a.setipCacheDir(),
		savedCfg,
		runMode,
		store.ListSetipCombos(),
		func(ev models.SetipUpgradeProgressEvent) {
			a.emitEvent("setip:upgrade-progress", ev)
		},
	)
	if err != nil {
		return models.SetipUpgradeResult{}, err
	}
	if strings.TrimSpace(res.Config.ServerID) != "" {
		saved, sErr := store.SaveSetipConfig(res.Config)
		if sErr != nil {
			return models.SetipUpgradeResult{}, sErr
		}
		res.Config = saved
	}
	return res, nil
}
