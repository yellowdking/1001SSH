package main

import (
	"strings"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/vault"
)

func liveEffectiveAppProxyGetter(store *vault.Store) func() models.ProxyConfig {
	return func() models.ProxyConfig {
		if store == nil || store.IsLocked() {
			return models.ProxyConfig{Type: models.ProxyNone}
		}
		return store.GetSettings().EffectiveAppProxy()
	}
}

func isSettingsAppProxyActive(store *vault.Store) bool {
	if store == nil || store.IsLocked() {
		return false
	}
	settings := store.GetSettings()
	eff := settings.EffectiveAppProxy()
	return settings.AppProxyEnabled && strings.TrimSpace(eff.Host) != "" && eff.Port > 0 && eff.Type != models.ProxyNone
}

func (a *App) SessionProxyGetStatus(sessionID string) (models.RemoteProxyStatus, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.RemoteProxyStatus{}, err
	}
	st := sshMgr.GetSessionRemoteProxyStatus(strings.TrimSpace(sessionID))
	st.ViaAppProxy = isSettingsAppProxyActive(store)
	return st, nil
}

func (a *App) SessionProxySetEnabled(sessionID string, enabled bool, injectEnv bool) (models.RemoteProxyStatus, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.RemoteProxyStatus{}, err
	}
	sid := strings.TrimSpace(sessionID)
	if enabled {
		st, err := sshMgr.StartSessionRemoteProxy(
			a.bgContext(),
			sid,
			injectEnv,
			liveEffectiveAppProxyGetter(store),
		)
		if err != nil {
			return models.RemoteProxyStatus{}, err
		}
		st.ViaAppProxy = isSettingsAppProxyActive(store)
		return st, nil
	}
	st, err := sshMgr.StopSessionRemoteProxy(sid, injectEnv)
	if err != nil {
		return models.RemoteProxyStatus{}, err
	}
	st.ViaAppProxy = isSettingsAppProxyActive(store)
	return st, nil
}

func (a *App) SessionProxySystemUpdate(sessionID string, mode string) (models.RemoteProxyStatus, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.RemoteProxyStatus{}, err
	}
	st, err := sshMgr.RunProxySystemUpdate(
		a.bgContext(),
		strings.TrimSpace(sessionID),
		mode,
		liveEffectiveAppProxyGetter(store),
	)
	if err != nil {
		return models.RemoteProxyStatus{}, err
	}
	st.ViaAppProxy = isSettingsAppProxyActive(store)
	return st, nil
}

func (a *App) SessionProxyDownload(req models.ProxyDownloadRequest) (models.ProxyDownloadResult, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.ProxyDownloadResult{}, err
	}
	return sshMgr.ProxyDownloadToServer(
		a.bgContext(),
		strings.TrimSpace(req.SessionID),
		req,
		liveEffectiveAppProxyGetter(store),
		func(ev models.ProxyDownloadProgressEvent) {
			a.emitEvent("proxy:download-progress", ev)
		},
	)
}
