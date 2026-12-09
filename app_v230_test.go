package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/setip"
)

// Compile-time verification of all v2.3.0 Wails App bindings.
var (
	_ func(*App, models.ProxyConfig) (models.ProxyTestResult, error)               = (*App).TestAppProxy
	_ func(*App) (models.SetipListCacheStatus, error)                              = (*App).SetipGetCacheStatus
	_ func(*App) (models.SetipListCacheStatus, error)                              = (*App).SetipRefreshLists
	_ func(*App, models.SetipComboPreset) (models.SetipComboPreset, error)         = (*App).SetipSaveCombo
	_ func(*App, string) error                                                     = (*App).SetipDeleteCombo
	_ func(*App, string) (models.SetipServerConfig, error)                         = (*App).SetipGetServerConfig
	_ func(*App, models.SetipServerConfig) (models.SetipServerConfig, error)       = (*App).SetipSaveServerConfig
	_ func(*App, string, string) (models.SetipInspectResult, error)                = (*App).SetipInspect
	_ func(*App, string, models.SetipServerConfig) (models.SetipServerConfig, error) = (*App).SetipApply
	_ func(*App, string, string) (models.SetipServerConfig, error)                 = (*App).SetipPushLists
	_ func(*App, string, bool) error                                               = (*App).SetipTogglePause
	_ func(*App, string, string) (models.ComposeUpdatePrompt, error)               = (*App).ComposeCheckDir
	_ func(*App, string, string, string, []string) error                           = (*App).ComposeRunUpdate
	_ func(*App, string, string) error                                             = (*App).DockerProxyPullImage
)

func TestDesktopV230SuggestCommandsLimit8DiversityShortcutsAndServerHosts(t *testing.T) {
	app, store := newTestAppWithVault(t)

	srv1, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "edge-hk-01",
		Host:     "203.0.113.10",
		Port:     22,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatalf("SaveServer 1 failed: %v", err)
	}
	if _, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "Prod With Spaces",
		Host:     "198.51.100.88",
		Port:     22,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	}); err != nil {
		t.Fatalf("SaveServer 2 failed: %v", err)
	}

	if _, err := app.SaveShortcut(models.CommandShortcut{
		Name:        "DockerPruneAll",
		Command:     "dcleanup --all --volumes",
		Description: "清理容器镜像",
		Pinned:      true,
	}); err != nil {
		t.Fatalf("SaveShortcut failed: %v", err)
	}

	scItems, err := app.SuggestCommandsForSession("dclean", "", "")
	if err != nil {
		t.Fatalf("SuggestCommandsForSession('dclean') failed: %v", err)
	}
	foundShortcut := false
	for _, it := range scItems {
		if it.Source == "shortcut" && strings.Contains(it.Command, "dcleanup --all --volumes") {
			foundShortcut = true
			break
		}
	}
	if !foundShortcut {
		t.Fatalf("expected user shortcut in SuggestCommandsForSession('dclean'), got %+v", scItems)
	}

	for i := 0; i < 10; i++ {
		cmd := fmt.Sprintf("docker custom-hist-cmd-%02d --flag", i)
		for rep := 0; rep < 3; rep++ {
			if _, rErr := store.RecordCommand(srv1.ID, srv1.Name, "sess-1", cmd); rErr != nil {
				t.Fatal(rErr)
			}
		}
	}

	dockerItems, err := app.SuggestCommandsForSession("docker ", srv1.ID, "")
	if err != nil {
		t.Fatalf("SuggestCommandsForSession('docker ') failed: %v", err)
	}
	if len(dockerItems) != 8 {
		t.Fatalf("expected Limit=8 suggestions for 'docker ', got %d: %+v", len(dockerItems), dockerItems)
	}
	histCount, smartCount := 0, 0
	for _, it := range dockerItems {
		if it.Source == "history" || it.Source == "history_local" {
			histCount++
		} else {
			smartCount++
		}
	}
	if histCount > 2 || smartCount < 6 {
		t.Fatalf("expected diversity guard (hist<=2, smart>=6 out of 8), got hist=%d smart=%d", histCount, smartCount)
	}

	pingItems, err := app.SuggestCommandsForSession("ping edge-", "", "")
	if err != nil {
		t.Fatalf("SuggestCommandsForSession('ping edge-') failed: %v", err)
	}
	foundEdgeName := false
	for _, it := range pingItems {
		if strings.Contains(it.InsertText, "edge-hk-01") {
			foundEdgeName = true
		}
		if strings.Contains(it.InsertText, "Prod With Spaces") {
			t.Fatalf("unexpected spaced server name in ServerHosts completion: %+v", it)
		}
	}
	if !foundEdgeName {
		t.Fatalf("expected space-free server name 'edge-hk-01' in ping completion, got %+v", pingItems)
	}
}

func TestDesktopV230AppProxySetipCombosLifecycleHooksAndLockGating(t *testing.T) {
	app, store, sink := newTestAppWithEvents(t)
	cacheDir := filepath.Join(testAppTempDir(t), "setip-cache")
	app.mu.Lock()
	app.cacheDir = cacheDir
	app.mu.Unlock()

	// 1. TestAppProxy fallback & 407 auth check
	unconf, err := app.TestAppProxy(models.ProxyConfig{})
	if err != nil {
		t.Fatalf("TestAppProxy unconfigured returned error: %v", err)
	}
	if unconf.OK || unconf.Message != "代理未配置" {
		t.Fatalf("expected unconfigured proxy result, got %+v", unconf)
	}

	authProxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer authProxySrv.Close()
	u, err := url.Parse(authProxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pPort, _ := strconv.Atoi(u.Port())

	authFail, err := app.TestAppProxy(models.ProxyConfig{
		Type: models.ProxyHTTP,
		Host: u.Hostname(),
		Port: pPort,
	})
	if err != nil {
		t.Fatalf("TestAppProxy 407 returned error: %v", err)
	}
	if authFail.OK || authFail.Message != "代理认证失败" {
		t.Fatalf("expected 407 proxy auth failure, got %+v", authFail)
	}

	// Persist AppSettings proxy fields
	curSettings, err := app.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	curSettings.AppProxyEnabled = true
	curSettings.AppProxyType = models.ProxySOCKS5
	curSettings.AppProxyHost = "127.0.0.1"
	curSettings.AppProxyPort = 7890
	curSettings.AppProxyUsername = "ops"
	curSettings.AppProxyPassword = "secret"
	savedSettings, err := app.SaveSettings(curSettings)
	if err != nil || !savedSettings.AppProxyEnabled || savedSettings.AppProxyType != models.ProxySOCKS5 || savedSettings.AppProxyPort != 7890 {
		t.Fatalf("SaveSettings proxy failed: %+v err=%v", savedSettings, err)
	}

	// 2. SetipGetCacheStatus, SetipSaveCombo, SetipDeleteCombo + combo file rebuild
	st0, err := app.SetipGetCacheStatus()
	if err != nil || st0.Ready || len(st0.Provinces) != 34 || len(st0.Combos) != 0 {
		t.Fatalf("unexpected initial SetipGetCacheStatus: %+v err=%v", st0, err)
	}

	binDir := filepath.Join(cacheDir, "bin")
	rawDir := filepath.Join(cacheDir, "raw")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		t.Fatal(err)
	}
	elfStub := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, make([]byte, 1024)...)
	if err := os.WriteFile(filepath.Join(binDir, "setip-linux-amd64"), elfStub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "meta.json"), []byte(`{"updatedAt":"2026-12-08T01:00:00Z","scriptVersion":"3.0.1","listScriptVersion":"3.0.1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "manifest.json"), []byte(`{"schema_version":2,"generated_at":"2026-12-08T01:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "manifest.json.sig"), []byte("deadbeef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "china.txt"), []byte("1.0.1.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "cn.txt"), []byte("1.0.1.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i, p := range setip.Provinces() {
		cidr := fmt.Sprintf("10.%d.0.0/24\n", i+1)
		if p.Short == "gd" {
			cidr = "10.200.0.0/25\n"
		} else if p.Short == "gx" {
			cidr = "10.200.0.128/25\n"
		}
		if err := os.WriteFile(filepath.Join(rawDir, p.Code+".txt"), []byte(cidr), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	savedCombo, err := app.SetipSaveCombo(models.SetipComboPreset{
		Name:    "两广",
		Regions: []string{"广西", "440000"},
	})
	if err != nil {
		t.Fatalf("SetipSaveCombo failed: %v", err)
	}
	if savedCombo.ComboKey != "gd_gx" || len(savedCombo.Regions) != 2 || savedCombo.Regions[0] != "gx" || savedCombo.Regions[1] != "gd" {
		t.Fatalf("unexpected normalized combo: %+v", savedCombo)
	}
	comboFile := filepath.Join(cacheDir, "combos", "gd_gx.txt")
	rawCombo, err := os.ReadFile(comboFile)
	if err != nil || strings.TrimSpace(string(rawCombo)) != "10.200.0.0/24" {
		t.Fatalf("expected collapsed gd_gx.txt 10.200.0.0/24, got %q err=%v", string(rawCombo), err)
	}

	stReady, err := app.SetipGetCacheStatus()
	if err != nil || !stReady.Ready || stReady.ComboCount != 1 {
		t.Fatalf("expected ready SetipGetCacheStatus, got %+v err=%v", stReady, err)
	}

	if err := app.SetipDeleteCombo(savedCombo.ID); err != nil {
		t.Fatalf("SetipDeleteCombo failed: %v", err)
	}
	if _, err := os.Stat(comboFile); !os.IsNotExist(err) {
		t.Fatalf("expected combo file deleted after SetipDeleteCombo, err=%v", err)
	}

	// 3. SetipGetServerConfig & SetipSaveServerConfig + lifecycle hooks
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "HK-Node",
		Host:     "198.51.100.25",
		Port:     22,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	defCfg, err := app.SetipGetServerConfig(srv.ID)
	if err != nil || defCfg.Mode != models.SetipModeLocal || len(defCfg.Rules) != 0 {
		t.Fatalf("unexpected default SetipGetServerConfig: %+v err=%v", defCfg, err)
	}

	savedCfg, err := app.SetipSaveServerConfig(models.SetipServerConfig{
		ServerID: srv.ID,
		Mode:     models.SetipModeLocal,
		Rules: []models.SetipRuleSpec{
			{Ports: "80,443", Regions: "gd,gx", Enabled: true},
		},
		LastPushedListAt: "2026-12-07T00:00:00Z",
	})
	if err != nil || len(savedCfg.Rules) != 1 {
		t.Fatalf("SetipSaveServerConfig failed: %+v err=%v", savedCfg, err)
	}

	app.onSessionConnectedHook("sess-hk-1", srv.ID)
	app.onCWDDiscoveredHook("sess-hk-1", srv.ID, "/var/log", []models.SFTPFileEntry{
		{Name: "syslog", IsDir: false},
	})

	events := sink.snapshot()
	var gotSetipSync, gotComposeCleared bool
	for _, ev := range events {
		if ev.name == "setip:sync-prompt" && len(ev.data) > 0 {
			if p, ok := ev.data[0].(models.SetipSyncPromptEvent); ok && p.NeedsListRefresh && p.ServerName == "HK-Node" {
				gotSetipSync = true
			}
		}
		if ev.name == "compose:update-cleared" && len(ev.data) > 0 {
			if m, ok := ev.data[0].(map[string]string); ok && m["sessionId"] == "sess-hk-1" && m["dir"] == "/var/log" {
				gotComposeCleared = true
			}
		}
	}
	if !gotSetipSync {
		t.Fatalf("expected setip:sync-prompt event emitted, got %+v", events)
	}
	if !gotComposeCleared {
		t.Fatalf("expected compose:update-cleared event emitted, got %+v", events)
	}

	// Verify 3m compose throttle acquire / duplicate block / clear
	if !app.tryAcquireComposeThrottle("sess-hk-1", "/opt/npm/") {
		t.Fatal("expected first tryAcquireComposeThrottle to succeed")
	}
	if app.tryAcquireComposeThrottle("sess-hk-1", "/opt/npm") {
		t.Fatal("expected duplicate tryAcquireComposeThrottle within 3m TTL to be throttled")
	}
	app.clearComposeThrottle("sess-hk-1", "/opt/npm")
	if !app.tryAcquireComposeThrottle("sess-hk-1", "/opt/npm") {
		t.Fatal("expected tryAcquireComposeThrottle after clearComposeThrottle to succeed")
	}

	// 4. Locked-vault gating for all 14 v2.3.0 Wails methods
	if err := store.SetPassword("", "lock-pw"); err != nil {
		t.Fatal(err)
	}
	if err := app.LockVault(); err != nil {
		t.Fatal(err)
	}
	if _, err := app.TestAppProxy(models.ProxyConfig{}); err == nil {
		t.Fatal("expected TestAppProxy rejected when locked")
	}
	if _, err := app.SetipGetCacheStatus(); err == nil {
		t.Fatal("expected SetipGetCacheStatus rejected when locked")
	}
	if _, err := app.SetipRefreshLists(); err == nil {
		t.Fatal("expected SetipRefreshLists rejected when locked")
	}
	if _, err := app.SetipSaveCombo(models.SetipComboPreset{Name: "BJ", Regions: []string{"bj"}}); err == nil {
		t.Fatal("expected SetipSaveCombo rejected when locked")
	}
	if err := app.SetipDeleteCombo("id"); err == nil {
		t.Fatal("expected SetipDeleteCombo rejected when locked")
	}
	if _, err := app.SetipGetServerConfig(srv.ID); err == nil {
		t.Fatal("expected SetipGetServerConfig rejected when locked")
	}
	if _, err := app.SetipSaveServerConfig(models.SetipServerConfig{ServerID: srv.ID}); err == nil {
		t.Fatal("expected SetipSaveServerConfig rejected when locked")
	}
	if _, err := app.SetipInspect("s1", srv.ID); err == nil {
		t.Fatal("expected SetipInspect rejected when locked")
	}
	if _, err := app.SetipApply("s1", models.SetipServerConfig{ServerID: srv.ID}); err == nil {
		t.Fatal("expected SetipApply rejected when locked")
	}
	if _, err := app.SetipPushLists("s1", srv.ID); err == nil {
		t.Fatal("expected SetipPushLists rejected when locked")
	}
	if err := app.SetipTogglePause("s1", true); err == nil {
		t.Fatal("expected SetipTogglePause rejected when locked")
	}
	if _, err := app.ComposeCheckDir("s1", "/opt/npm"); err == nil {
		t.Fatal("expected ComposeCheckDir rejected when locked")
	}
	if err := app.ComposeRunUpdate("s1", "/opt/npm", "direct", nil); err == nil {
		t.Fatal("expected ComposeRunUpdate rejected when locked")
	}
	if err := app.DockerProxyPullImage("s1", "nginx:alpine"); err == nil {
		t.Fatal("expected DockerProxyPullImage rejected when locked")
	}
}
