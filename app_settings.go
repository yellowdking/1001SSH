package main

import (
	"net/url"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshclient"
	"github.com/yellowdking/1001SSH/core/updater"
)

func (a *App) GetAppVersion() string {
	return AppVersion
}

func (a *App) CheckForUpdates() (models.UpdateCheckResult, error) {
	proxyCfg := models.ProxyConfig{Type: models.ProxyNone}
	if store, _, _, err := a.readyDeps(); err == nil && store != nil && !a.isAppLocked(store) {
		proxyCfg = store.GetSettings().EffectiveAppProxy()
	}
	return updater.CheckLatestReleaseWithProxy(a.bgContext(), AppVersion, proxyCfg)
}

func (a *App) OpenExternalURL(rawURL string) {
	ctx := a.appContext()
	if ctx == nil {
		return
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return
	}
	runtime.BrowserOpenURL(ctx, u.String())
}

func (a *App) GetSettings() (models.AppSettings, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return models.AppSettings{}, err
	}
	if a.isAppLocked(store) {
		return models.DefaultSettings(), nil
	}
	return store.GetSettings(), nil
}

func (a *App) SaveSettings(settings models.AppSettings) (models.AppSettings, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.AppSettings{}, err
	}
	a.TouchUserActivity()
	saved, err := store.SaveSettings(settings)
	if err != nil {
		return models.AppSettings{}, err
	}
	a.syncCachedSettings(store)
	return saved, nil
}

func (a *App) GetSSHCacheInfo() (sshclient.SSHCacheInfo, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return sshclient.SSHCacheInfo{}, err
	}
	return sshMgr.GetSSHCacheInfo(), nil
}

func (a *App) ClearSSHHostCache(host string, port int) (sshclient.SSHCacheClearResult, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return sshclient.SSHCacheClearResult{}, err
	}
	return sshMgr.ClearSSHHostCache(host, port)
}

func (a *App) ClearAllSSHCache() (sshclient.SSHCacheClearResult, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return sshclient.SSHCacheClearResult{}, err
	}
	return sshMgr.ClearAllSSHCache()
}
