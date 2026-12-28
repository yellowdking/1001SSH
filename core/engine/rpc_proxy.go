package engine

import (
	"context"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/netproxy"
	"github.com/yellowdking/1001SSH/core/vault"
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

func (e *Engine) dispatchProxyRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "testAppProxy":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		var cfg models.ProxyConfig
		if err := decodePayload(payloadJSON, &cfg); err != nil {
			return nil, true, err
		}
		if strings.TrimSpace(cfg.Host) == "" {
			cfg = store.GetSettings().EffectiveAppProxy()
		}
		ctx, cancel := context.WithTimeout(e.bgContext(), 12*time.Second)
		defer cancel()
		return netproxy.TestConnectivity(ctx, cfg, ""), true, nil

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
