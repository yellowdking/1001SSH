package engine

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

func (e *Engine) dispatchV250RPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "sessionProxyGetStatus":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		st := sshMgr.GetSessionRemoteProxyStatus(strings.TrimSpace(req.SessionID))
		st.ViaAppProxy = isSettingsAppProxyActive(store)
		return st, true, nil

	case "sessionProxySetEnabled":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Enabled   bool   `json:"enabled"`
			InjectEnv bool   `json:"injectEnv"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		if req.Enabled {
			st, err := sshMgr.StartSessionRemoteProxy(
				e.bgContext(),
				sid,
				req.InjectEnv,
				liveEffectiveAppProxyGetter(store),
			)
			if err != nil {
				return nil, true, err
			}
			st.ViaAppProxy = isSettingsAppProxyActive(store)
			return st, true, nil
		}
		st, err := sshMgr.StopSessionRemoteProxy(sid, req.InjectEnv)
		if err != nil {
			return nil, true, err
		}
		st.ViaAppProxy = isSettingsAppProxyActive(store)
		return st, true, nil

	case "sessionProxySystemUpdate":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Mode      string `json:"mode"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		st, err := sshMgr.RunProxySystemUpdate(
			e.bgContext(),
			strings.TrimSpace(req.SessionID),
			req.Mode,
			liveEffectiveAppProxyGetter(store),
		)
		if err != nil {
			return nil, true, err
		}
		st.ViaAppProxy = isSettingsAppProxyActive(store)
		return st, true, nil

	case "sessionProxyDownload":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req models.ProxyDownloadRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		res, err := sshMgr.ProxyDownloadToServer(
			e.bgContext(),
			strings.TrimSpace(req.SessionID),
			req,
			liveEffectiveAppProxyGetter(store),
			func(ev models.ProxyDownloadProgressEvent) {
				e.events.push("proxy:download-progress", ev)
			},
		)
		if err != nil {
			return nil, true, err
		}
		return res, true, nil

	default:
		return nil, false, nil
	}
}
