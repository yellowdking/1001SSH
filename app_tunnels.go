package main

import (
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/schema"
)

func (a *App) ListTunnels(serverID string) ([]models.TunnelView, error) {
	store, sshMgr, _, err := a.readyDeps()
	if err != nil {
		return nil, err
	}
	if a.isAppLocked(store) {
		return []models.TunnelView{}, nil
	}
	list := sshMgr.ListTunnels(serverID)
	if list == nil {
		list = []models.TunnelView{}
	}
	return list, nil
}

func (a *App) SaveTunnel(rule models.TunnelRule) (models.TunnelView, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.TunnelView{}, err
	}
	if err := schema.NormalizeAndValidateTunnel(&rule); err != nil {
		return models.TunnelView{}, err
	}
	if rule.ID != "" {
		if prev, pErr := store.GetTunnel(rule.ID); pErr == nil && prev != nil {
			if prev.ServerID != rule.ServerID || prev.Mode != rule.Mode ||
				prev.BindHost != rule.BindHost || prev.ListenPort != rule.ListenPort ||
				prev.TargetHost != rule.TargetHost || prev.TargetPort != rule.TargetPort {
				_ = sshMgr.StopTunnel(rule.ID)
			}
		}
	}
	saved, err := store.SaveTunnel(rule)
	if err != nil {
		return models.TunnelView{}, err
	}
	return sshMgr.TunnelViewForRule(saved), nil
}

func (a *App) DeleteTunnel(id string) error {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	_ = sshMgr.StopTunnel(id)
	return store.DeleteTunnel(id)
}

func (a *App) StartTunnel(id string) (models.TunnelView, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.TunnelView{}, err
	}
	return sshMgr.StartTunnel(a.bgContext(), id)
}

func (a *App) StopTunnel(id string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return sshMgr.StopTunnel(id)
}
