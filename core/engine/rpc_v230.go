package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/dockerproxy"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/netproxy"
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
				a := strings.TrimSpace(parts[0])
				b := strings.TrimSpace(parts[1])
				if _, _, err := setip.NormalizeRegionTokens(b); err == nil {
					add(b)
				} else if _, _, err2 := setip.NormalizeRegionTokens(a); err2 == nil {
					add(a)
				}
			} else if _, _, err := setip.NormalizeRegionTokens(g); err == nil {
				add(g)
			}
		}
	}
	return out
}

func (e *Engine) rebuildSetipCombosIfCached(store *vault.Store) {
	if store == nil {
		return
	}
	cacheDir := e.setipCacheDir()
	if cacheDir == "" {
		return
	}
	rawInfo, rawErr := os.Stat(filepath.Join(cacheDir, "raw"))
	combosInfo, combosErr := os.Stat(filepath.Join(cacheDir, "combos"))
	if (rawErr == nil && rawInfo.IsDir()) || (combosErr == nil && combosInfo.IsDir()) {
		_, _ = setip.RebuildAllComboFiles(cacheDir, store.ListSetipCombos(), collectAllSetipActiveRegions(store))
	}
}

func (e *Engine) dispatchV230RPC(method, payloadJSON string) (any, bool, error) {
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

	case "setipGetCacheStatus":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		return setip.GetCacheStatus(e.setipCacheDir(), store.ListSetipCombos()), true, nil

	case "setipRefreshLists":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		activeRuleRegions := collectAllSetipActiveRegions(store)
		ctx, cancel := context.WithTimeout(e.bgContext(), 2*time.Minute)
		defer cancel()
		status, err := setip.RefreshLocalLists(
			ctx,
			store.GetSettings().EffectiveAppProxy(),
			e.setipCacheDir(),
			store.ListSetipCombos(),
			activeRuleRegions,
		)
		return status, true, err

	case "setipSaveCombo":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		var combo models.SetipComboPreset
		if err := decodePayload(payloadJSON, &combo); err != nil {
			return nil, true, err
		}
		rawRegions := strings.Join(combo.Regions, ",")
		if strings.TrimSpace(rawRegions) == "" {
			rawRegions = combo.ComboKey
		}
		tokens, derivedKey, err := setip.NormalizeRegionTokens(rawRegions)
		if err != nil {
			return nil, true, err
		}
		combo.Regions = tokens
		combo.ComboKey = derivedKey
		saved, err := store.SaveSetipCombo(combo)
		if err != nil {
			return nil, true, err
		}
		e.rebuildSetipCombosIfCached(store)
		return saved, true, nil

	case "setipDeleteCombo":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if err := store.DeleteSetipCombo(req.ID); err != nil {
			return nil, true, err
		}
		e.rebuildSetipCombosIfCached(store)
		return true, true, nil

	case "setipGetServerConfig":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			ServerID string `json:"serverId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		srvID := strings.TrimSpace(req.ServerID)
		if cfg, ok := store.GetSetipConfig(srvID); ok {
			if cfg.Rules == nil {
				cfg.Rules = []models.SetipRuleSpec{}
			}
			return cfg, true, nil
		}
		return models.SetipServerConfig{
			ServerID: srvID,
			Mode:     models.SetipModeLocal,
			Rules:    []models.SetipRuleSpec{},
		}, true, nil

	case "setipSaveServerConfig":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		var cfg models.SetipServerConfig
		if err := decodePayload(payloadJSON, &cfg); err != nil {
			return nil, true, err
		}
		saved, err := store.SaveSetipConfig(cfg)
		if err != nil {
			return nil, true, err
		}
		e.rebuildSetipCombosIfCached(store)
		return saved, true, nil

	case "setipInspect":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			ServerID  string `json:"serverId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		srvID := strings.TrimSpace(req.ServerID)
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
		localStatus := setip.GetCacheStatus(e.setipCacheDir(), store.ListSetipCombos())
		res, err := setip.InspectRemote(e.bgContext(), sshMgr, sid, savedCfg, localStatus)
		return res, true, err

	case "setipApply":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string                   `json:"sessionId"`
			Config    models.SetipServerConfig `json:"config"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		if strings.TrimSpace(req.Config.ServerID) == "" && sid != "" {
			req.Config.ServerID = sshMgr.GetSessionServerID(sid)
		}
		updated, err := setip.ApplyConfig(
			e.bgContext(),
			sshMgr,
			sid,
			store.GetSettings().EffectiveAppProxy(),
			e.setipCacheDir(),
			req.Config,
			store.ListSetipCombos(),
		)
		if err != nil {
			return nil, true, err
		}
		if strings.TrimSpace(updated.ServerID) != "" {
			saved, sErr := store.SaveSetipConfig(updated)
			if sErr != nil {
				return nil, true, sErr
			}
			updated = saved
		}
		return updated, true, nil

	case "setipPushLists":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			ServerID  string `json:"serverId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		srvID := strings.TrimSpace(req.ServerID)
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
			e.bgContext(),
			sshMgr,
			sid,
			store.GetSettings().EffectiveAppProxy(),
			e.setipCacheDir(),
			cfg,
			store.ListSetipCombos(),
		)
		if err != nil {
			return nil, true, err
		}
		if strings.TrimSpace(updated.ServerID) != "" {
			saved, sErr := store.SaveSetipConfig(updated)
			if sErr != nil {
				return nil, true, sErr
			}
			updated = saved
		}
		return updated, true, nil

	case "setipTogglePause":
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Pause     bool   `json:"pause"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if err := setip.TogglePause(e.bgContext(), sshMgr, strings.TrimSpace(req.SessionID), req.Pause); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "composeCheckDir":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Dir       string `json:"dir"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		dir := strings.TrimSpace(req.Dir)
		if dir == "" && sid != "" {
			dir = sshMgr.GetSessionCWD(sid)
		}
		e.clearComposeThrottle(sid, dir)

		srvID := ""
		if sid != "" {
			srvID = sshMgr.GetSessionServerID(sid)
		}
		entries := sshMgr.PeekCachedDirEntries(sid, dir)
		checkCtx, cancel := context.WithTimeout(e.bgContext(), 45*time.Second)
		defer cancel()

		prompt, err := dockerproxy.CheckComposeDirUpdates(
			checkCtx,
			sshMgr,
			sid,
			srvID,
			dir,
			entries,
			store.GetSettings().EffectiveAppProxy(),
		)
		if err != nil {
			return nil, true, err
		}
		if prompt != nil && len(prompt.Images) > 0 {
			e.events.push("compose:update-available", *prompt)
			return prompt, true, nil
		}
		return models.ComposeUpdatePrompt{
			SessionID: sid,
			ServerID:  srvID,
			Dir:       cleanComposeWatchDir(dir),
			Images:    []models.ComposeImageUpdateItem{},
		}, true, nil

	case "composeRunUpdate":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string   `json:"sessionId"`
			Dir       string   `json:"dir"`
			Mode      string   `json:"mode"`
			Images    []string `json:"images"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		dir := strings.TrimSpace(req.Dir)
		if dir == "" && sid != "" {
			dir = sshMgr.GetSessionCWD(sid)
		}
		err = dockerproxy.RunComposeUpdate(
			e.bgContext(),
			sshMgr,
			sid,
			dir,
			req.Mode,
			req.Images,
			store.GetSettings().EffectiveAppProxy(),
			func(ev models.ComposeUpdateProgressEvent) {
				e.events.push("compose:update-progress", ev)
			},
		)
		if err != nil {
			return nil, true, err
		}
		e.clearComposeThrottle(sid, dir)
		e.events.push("compose:update-cleared", map[string]string{
			"sessionId": sid,
			"dir":       cleanComposeWatchDir(dir),
		})
		return true, true, nil

	case "checkDockerUpdates":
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
		sid := strings.TrimSpace(req.SessionID)
		srvID := ""
		if sid != "" {
			srvID = sshMgr.GetSessionServerID(sid)
		}
		checkCtx, cancel := context.WithTimeout(e.bgContext(), 45*time.Second)
		defer cancel()
		summary, err := dockerproxy.CheckServerDockerUpdates(
			checkCtx,
			sshMgr,
			sid,
			srvID,
			store.GetSettings().EffectiveAppProxy(),
		)
		return summary, true, err

	case "dockerProxyPullImage":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Image     string `json:"image"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		res, err := dockerproxy.UpdateImageAndContainersViaProxy(
			e.bgContext(),
			sshMgr,
			sid,
			req.Image,
			store.GetSettings().EffectiveAppProxy(),
			func(stage string, percent int, msg string) {
				e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
					SessionID: sid,
					Dir:       "",
					Mode:      "proxy",
					Stage:     stage,
					Percent:   percent,
					Message:   msg,
					Done:      false,
				})
			},
		)
		if err != nil {
			e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
				SessionID: sid,
				Dir:       "",
				Mode:      "proxy",
				Stage:     "error",
				Percent:   0,
				Message:   "镜像传输失败",
				Done:      true,
				Error:     err.Error(),
			})
			return nil, true, err
		}
		doneMsg := res.Message
		if strings.TrimSpace(doneMsg) == "" {
			doneMsg = "镜像已导入"
		}
		e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
			SessionID: sid,
			Dir:       "",
			Mode:      "proxy",
			Stage:     "done",
			Percent:   100,
			Message:   doneMsg,
			Done:      true,
			Warning:   res.Warning,
		})
		return true, true, nil

	case "dockerDirectPullImage":
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Image     string `json:"image"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		res, err := dockerproxy.UpdateImageAndContainersDirect(
			e.bgContext(),
			sshMgr,
			sid,
			req.Image,
			func(stage string, percent int, msg string) {
				e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
					SessionID: sid,
					Dir:       "",
					Mode:      "direct",
					Stage:     stage,
					Percent:   percent,
					Message:   msg,
					Done:      false,
				})
			},
		)
		if err != nil {
			e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
				SessionID: sid,
				Dir:       "",
				Mode:      "direct",
				Stage:     "error",
				Percent:   0,
				Message:   "更新失败",
				Done:      true,
				Error:     err.Error(),
			})
			return nil, true, err
		}
		doneMsg := res.Message
		if strings.TrimSpace(doneMsg) == "" {
			doneMsg = "镜像已拉取"
		}
		e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
			SessionID: sid,
			Dir:       "",
			Mode:      "direct",
			Stage:     "done",
			Percent:   100,
			Message:   doneMsg,
			Done:      true,
			Warning:   res.Warning,
		})
		return true, true, nil

	default:
		return nil, false, nil
	}
}
