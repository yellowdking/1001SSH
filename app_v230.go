package main

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/dockerproxy"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/netproxy"
	"github.com/yellowdking/1001SSH/core/setip"
	"github.com/yellowdking/1001SSH/core/vault"
)

const composeCheckTTL = 3 * time.Minute

func cleanComposeWatchDir(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return ""
	}
	return path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
}

func (a *App) resetComposeThrottle() {
	a.composeCheckMu.Lock()
	a.composeChecked = make(map[string]time.Time)
	a.composeCheckMu.Unlock()
}

func (a *App) clearComposeThrottle(sessionID, dir string) {
	sid := strings.TrimSpace(sessionID)
	rawDir := strings.TrimSpace(dir)
	cleanDir := cleanComposeWatchDir(dir)
	a.composeCheckMu.Lock()
	if a.composeChecked != nil {
		delete(a.composeChecked, sid+"|"+rawDir)
		delete(a.composeChecked, sid+"|"+cleanDir)
	}
	a.composeCheckMu.Unlock()
}

func (a *App) tryAcquireComposeThrottle(sessionID, dir string) bool {
	sid := strings.TrimSpace(sessionID)
	cleanDir := cleanComposeWatchDir(dir)
	if sid == "" || cleanDir == "" {
		return false
	}
	key := sid + "|" + cleanDir
	now := time.Now()

	a.composeCheckMu.Lock()
	defer a.composeCheckMu.Unlock()
	if a.composeChecked == nil {
		a.composeChecked = make(map[string]time.Time)
	}
	if last, ok := a.composeChecked[key]; ok && now.Sub(last) < composeCheckTTL {
		return false
	}
	if len(a.composeChecked) > 256 {
		for k, ts := range a.composeChecked {
			if now.Sub(ts) >= composeCheckTTL {
				delete(a.composeChecked, k)
			}
		}
	}
	a.composeChecked[key] = now
	return true
}

func hasComposeFileInEntries(entries []models.SFTPFileEntry) bool {
	for _, ent := range entries {
		if ent.IsDir {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(ent.Name)) {
		case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
			return true
		}
	}
	return false
}

func (a *App) onSessionConnectedHook(sessionID, serverID string) {
	bgCtx := a.bgContext()
	if bgCtx.Err() != nil {
		return
	}
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return
	}
	go func() {
		checkCtx, cancel := context.WithTimeout(bgCtx, 45*time.Second)
		defer cancel()
		summary, sErr := dockerproxy.CheckServerDockerUpdates(
			checkCtx,
			sshMgr,
			sessionID,
			serverID,
			store.GetSettings().EffectiveAppProxy(),
		)
		a.mu.RLock()
		closing := a.closing
		a.mu.RUnlock()
		if sErr == nil && checkCtx.Err() == nil && !closing && !store.IsLocked() && summary.DockerAvailable && summary.TotalChecked > 0 {
			a.emitEvent("docker:update-summary", summary)
		}
	}()

	cfg, ok := store.GetSetipConfig(serverID)
	if !ok || cfg.Mode != models.SetipModeLocal {
		return
	}
	cacheDir := a.setipCacheDir()
	combos := store.ListSetipCombos()
	localStatus := setip.GetCacheStatus(cacheDir, combos)

	var upstreamManifestAt string
	if localStatus.Ready && setip.IsUpstreamCheckDue(cacheDir, 10*time.Minute) {
		proxyCfg := store.GetSettings().EffectiveAppProxy()
		upCtx, cancelUp := context.WithTimeout(bgCtx, 5*time.Second)
		_, updated, _ := setip.CheckUpstreamSetipVersion(upCtx, proxyCfg, cacheDir)
		upstreamManifestAt, _ = setip.FetchUpstreamIPDataManifestAt(upCtx, proxyCfg)
		cancelUp()
		setip.TouchUpstreamCheckedAt(cacheDir)
		if updated {
			localStatus = setip.GetCacheStatus(cacheDir, combos)
		}
	}

	targetVer := setip.NormalizeSetipVersion(localStatus.ScriptVersion)
	if setip.IsSetipVersionOutdated(targetVer, setip.LatestKnownSetipVersion) {
		targetVer = setip.LatestKnownSetipVersion
	}

	serverVer := setip.NormalizeSetipVersion(cfg.LastPushedScriptVersion)
	if sshMgr != nil && strings.TrimSpace(sessionID) != "" {
		inspectCtx, cancelInspect := context.WithTimeout(bgCtx, 5*time.Second)
		installed, probedVer, pErr := setip.ProbeRemoteSetipVersion(inspectCtx, sshMgr, sessionID, 5*time.Second)
		cancelInspect()
		if pErr == nil {
			if installed && probedVer != "" {
				serverVer = probedVer
			} else if !installed {
				serverVer = ""
			}
		}
	}

	var srvName string
	for _, srv := range store.ListServers() {
		if srv.ID == serverID {
			srvName = srv.Name
			if strings.TrimSpace(srvName) == "" {
				srvName = srv.Host
			}
			break
		}
	}
	a.mu.RLock()
	closing := a.closing
	a.mu.RUnlock()
	if closing || bgCtx.Err() != nil || store.IsLocked() {
		return
	}
	effectiveLocalListAt := localStatus.UpdatedAt
	if upstreamManifestAt != "" && setip.IsTimestampNewer(upstreamManifestAt, effectiveLocalListAt) {
		effectiveLocalListAt = upstreamManifestAt
	}
	listsOutdated := setip.CacheListsNeedUpgrade(cacheDir) ||
		(upstreamManifestAt != "" && setip.IsTimestampNewer(upstreamManifestAt, cfg.LastPushedListAt))
	needsScriptUpgrade := setip.IsSetipVersionOutdated(serverVer, targetVer)
	needsListRefresh := !localStatus.Ready || cfg.LastPushedListAt == "" ||
		setip.IsTimestampNewer(effectiveLocalListAt, cfg.LastPushedListAt) ||
		listsOutdated || needsScriptUpgrade
	a.emitEvent("setip:sync-prompt", models.SetipSyncPromptEvent{
		SessionID:           sessionID,
		ServerID:            serverID,
		ServerName:          srvName,
		ServerListAt:        cfg.LastPushedListAt,
		LocalListAt:         effectiveLocalListAt,
		ServerScriptVersion: serverVer,
		LocalScriptVersion:  targetVer,
		NeedsScriptUpgrade:  needsScriptUpgrade,
		NeedsListRefresh:    needsListRefresh,
	})
}

func (a *App) onCWDDiscoveredHook(sessionID, serverID, dir string, entries []models.SFTPFileEntry) {
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(dir) == "" {
		return
	}
	if !hasComposeFileInEntries(entries) {
		a.emitEvent("compose:update-cleared", map[string]string{
			"sessionId": sessionID,
			"dir":       dir,
		})
		return
	}
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return
	}
	if !a.tryAcquireComposeThrottle(sessionID, dir) {
		return
	}
	checkCtx, cancel := context.WithTimeout(a.bgContext(), 20*time.Second)
	defer cancel()

	prompt, err := dockerproxy.CheckComposeDirUpdates(
		checkCtx,
		sshMgr,
		sessionID,
		serverID,
		dir,
		entries,
		store.GetSettings().EffectiveAppProxy(),
	)
	a.mu.RLock()
	closing := a.closing
	a.mu.RUnlock()
	if err != nil || checkCtx.Err() != nil || closing || store.IsLocked() {
		return
	}
	if prompt != nil && len(prompt.Images) > 0 && cleanComposeWatchDir(sshMgr.GetSessionCWD(sessionID)) == cleanComposeWatchDir(dir) {
		a.emitEvent("compose:update-available", *prompt)
	}
}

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

func (a *App) TestAppProxy(cfg models.ProxyConfig) (models.ProxyTestResult, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.ProxyTestResult{}, err
	}
	if strings.TrimSpace(cfg.Host) == "" {
		cfg = store.GetSettings().EffectiveAppProxy()
	}
	ctx, cancel := context.WithTimeout(a.bgContext(), 12*time.Second)
	defer cancel()
	return netproxy.TestConnectivity(ctx, cfg, ""), nil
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

func (a *App) ComposeCheckDir(sessionID, dir string) (models.ComposeUpdatePrompt, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.ComposeUpdatePrompt{}, err
	}
	sid := strings.TrimSpace(sessionID)
	cleanInputDir := strings.TrimSpace(dir)
	if cleanInputDir == "" && sid != "" {
		cleanInputDir = sshMgr.GetSessionCWD(sid)
	}
	a.clearComposeThrottle(sid, cleanInputDir)

	srvID := ""
	if sid != "" {
		srvID = sshMgr.GetSessionServerID(sid)
	}
	entries := sshMgr.PeekCachedDirEntries(sid, cleanInputDir)
	checkCtx, cancel := context.WithTimeout(a.bgContext(), 45*time.Second)
	defer cancel()

	prompt, err := dockerproxy.CheckComposeDirUpdates(
		checkCtx,
		sshMgr,
		sid,
		srvID,
		cleanInputDir,
		entries,
		store.GetSettings().EffectiveAppProxy(),
	)
	if err != nil {
		return models.ComposeUpdatePrompt{}, err
	}
	if prompt != nil && len(prompt.Images) > 0 {
		a.emitEvent("compose:update-available", *prompt)
		return *prompt, nil
	}
	return models.ComposeUpdatePrompt{
		SessionID: sid,
		ServerID:  srvID,
		Dir:       cleanComposeWatchDir(cleanInputDir),
		Images:    []models.ComposeImageUpdateItem{},
	}, nil
}

func (a *App) ComposeRunUpdate(sessionID, dir, mode string, images []string) error {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	sid := strings.TrimSpace(sessionID)
	targetDir := strings.TrimSpace(dir)
	if targetDir == "" && sid != "" {
		targetDir = sshMgr.GetSessionCWD(sid)
	}
	err = dockerproxy.RunComposeUpdate(
		a.bgContext(),
		sshMgr,
		sid,
		targetDir,
		mode,
		images,
		store.GetSettings().EffectiveAppProxy(),
		func(ev models.ComposeUpdateProgressEvent) {
			a.emitEvent("compose:update-progress", ev)
		},
	)
	if err != nil {
		return err
	}
	a.clearComposeThrottle(sid, targetDir)
	a.emitEvent("compose:update-cleared", map[string]string{
		"sessionId": sid,
		"dir":       cleanComposeWatchDir(targetDir),
	})
	return nil
}

func (a *App) CheckDockerContainersUpdates(sessionID string) (models.DockerUpdateSummary, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.DockerUpdateSummary{}, err
	}
	sid := strings.TrimSpace(sessionID)
	srvID := ""
	if sid != "" {
		srvID = sshMgr.GetSessionServerID(sid)
	}
	checkCtx, cancel := context.WithTimeout(a.bgContext(), 45*time.Second)
	defer cancel()
	return dockerproxy.CheckServerDockerUpdates(
		checkCtx,
		sshMgr,
		sid,
		srvID,
		store.GetSettings().EffectiveAppProxy(),
	)
}

func (a *App) DockerProxyPullImage(sessionID, image string) error {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	sid := strings.TrimSpace(sessionID)
	res, err := dockerproxy.UpdateImageAndContainersViaProxy(
		a.bgContext(),
		sshMgr,
		sid,
		image,
		store.GetSettings().EffectiveAppProxy(),
		func(stage string, percent int, msg string) {
			a.emitEvent("compose:update-progress", models.ComposeUpdateProgressEvent{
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
		a.emitEvent("compose:update-progress", models.ComposeUpdateProgressEvent{
			SessionID: sid,
			Dir:       "",
			Mode:      "proxy",
			Stage:     "error",
			Percent:   0,
			Message:   "镜像传输失败",
			Done:      true,
			Error:     err.Error(),
		})
		return err
	}
	doneMsg := res.Message
	if strings.TrimSpace(doneMsg) == "" {
		doneMsg = "镜像已导入"
	}
	a.emitEvent("compose:update-progress", models.ComposeUpdateProgressEvent{
		SessionID: sid,
		Dir:       "",
		Mode:      "proxy",
		Stage:     "done",
		Percent:   100,
		Message:   doneMsg,
		Done:      true,
		Warning:   res.Warning,
	})
	return nil
}

func (a *App) DockerDirectPullImage(sessionID, image string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	sid := strings.TrimSpace(sessionID)
	res, err := dockerproxy.UpdateImageAndContainersDirect(
		a.bgContext(),
		sshMgr,
		sid,
		image,
		func(stage string, percent int, msg string) {
			a.emitEvent("compose:update-progress", models.ComposeUpdateProgressEvent{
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
		a.emitEvent("compose:update-progress", models.ComposeUpdateProgressEvent{
			SessionID: sid,
			Dir:       "",
			Mode:      "direct",
			Stage:     "error",
			Percent:   0,
			Message:   "更新失败",
			Done:      true,
			Error:     err.Error(),
		})
		return err
	}
	doneMsg := res.Message
	if strings.TrimSpace(doneMsg) == "" {
		doneMsg = "镜像已拉取"
	}
	a.emitEvent("compose:update-progress", models.ComposeUpdateProgressEvent{
		SessionID: sid,
		Dir:       "",
		Mode:      "direct",
		Stage:     "done",
		Percent:   100,
		Message:   doneMsg,
		Done:      true,
		Warning:   res.Warning,
	})
	return nil
}
