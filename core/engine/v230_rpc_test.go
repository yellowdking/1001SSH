package engine

import (
	"encoding/json"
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

func TestV230SuggestCommandsLimit8DiversityShortcutsAndServerHosts(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "Mac", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}

	// Save two servers: one with space-free name (included in ServerHosts), one with spaces (only Host included)
	srv1 := callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"edge-hk-01","host":"203.0.113.10","port":22,"username":"root","authType":"password","password":"pw"
	}`)
	_ = callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"Prod With Spaces","host":"198.51.100.88","port":22,"username":"root","authType":"password","password":"pw"
	}`)

	// Save a user shortcut starting with "dcleanup"
	sc := callRPC[models.CommandShortcut](t, eng, "saveShortcut", `{
		"name":"DockerPruneAll","command":"dcleanup --all --volumes","description":"清理无用容器镜像","pinned":true
	}`)
	if sc.ID == "" {
		t.Fatal("expected saved shortcut ID")
	}

	// Verify shortcut surfaces in suggestCommands with Source == "shortcut"
	scItems := callRPC[[]models.CompletionItem](t, eng, "suggestCommands", `{"input":"dclean","serverId":"","sessionId":""}`)
	foundShortcut := false
	for _, it := range scItems {
		if it.Source == "shortcut" && strings.Contains(it.Command, "dcleanup --all --volumes") {
			foundShortcut = true
			break
		}
	}
	if !foundShortcut {
		t.Fatalf("expected user shortcut in suggestCommands('dclean'), got %+v", scItems)
	}

	// Seed 10 distinct history entries for "docker " on srv1 to verify Limit=8 + Source Diversity (at most 2 history items!)
	store, _, err := eng.unlockedDeps()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		cmd := fmt.Sprintf("docker custom-hist-cmd-%02d --flag", i)
		for rep := 0; rep < 3; rep++ {
			if _, rErr := store.RecordCommand(srv1.ID, srv1.Name, "sess-1", cmd); rErr != nil {
				t.Fatal(rErr)
			}
		}
	}

	dockerItems := callRPC[[]models.CompletionItem](t, eng, "suggestCommands", `{"input":"docker ","serverId":"`+srv1.ID+`","sessionId":""}`)
	if len(dockerItems) != 8 {
		t.Fatalf("expected Limit=8 suggestions for 'docker ', got %d: %+v", len(dockerItems), dockerItems)
	}
	histCount := 0
	smartCount := 0
	for _, it := range dockerItems {
		if it.Source == "history" || it.Source == "history_local" {
			histCount++
		} else {
			smartCount++
		}
	}
	if histCount > 2 || smartCount < 6 {
		t.Fatalf("expected diversity guard (hist<=2, smart>=6 out of 8), got hist=%d smart=%d: %+v", histCount, smartCount, dockerItems)
	}

	// Verify ServerHosts semantic completion on `ping ` includes space-free server Name & Host, excluding spaced Name
	pingItems := callRPC[[]models.CompletionItem](t, eng, "suggestCommands", `{"input":"ping edge-","serverId":"","sessionId":""}`)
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

func TestV230AppProxySetipCombosConfigsLifecycleHooksAndLockedVaultRejection(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "Windows", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}

	// 1) testAppProxy: unconfigured settings fallback + explicit 407 proxy auth check
	unconfRes := callRPC[models.ProxyTestResult](t, eng, "testAppProxy", `{}`)
	if unconfRes.OK || unconfRes.Message != "代理未配置" {
		t.Fatalf("expected unconfigured proxy result, got %+v", unconfRes)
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

	authFailRes := callRPC[models.ProxyTestResult](t, eng, "testAppProxy", fmt.Sprintf(`{"type":"http","host":%q,"port":%d}`, u.Hostname(), pPort))
	if authFailRes.OK || authFailRes.Message != "代理认证失败" {
		t.Fatalf("expected 407 proxy auth failure result, got %+v", authFailRes)
	}

	// 2) setipGetCacheStatus, setipSaveCombo, setipDeleteCombo (with local raw CIDR cache rebuild + stale file cleanup)
	st0 := callRPC[models.SetipListCacheStatus](t, eng, "setipGetCacheStatus", `{}`)
	if st0.Ready || len(st0.Provinces) != 34 || len(st0.Combos) != 0 {
		t.Fatalf("unexpected initial setipGetCacheStatus: ready=%v provinces=%d combos=%d", st0.Ready, len(st0.Provinces), len(st0.Combos))
	}

	// Seed minimal raw CIDR files + v3 binary + manifest in setipCacheDir() so combo rebuild & cache status are ready
	cacheDir := eng.setipCacheDir()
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
			cidr = "10.200.0.128/25\n" // merges with gd into 10.200.0.0/24!
		}
		if err := os.WriteFile(filepath.Join(rawDir, p.Code+".txt"), []byte(cidr), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	savedCombo := callRPC[models.SetipComboPreset](t, eng, "setipSaveCombo", `{
		"name":"两广地区","regions":["广西","440000"],"comboKey":"ignored_noncanonical"
	}`)
	if savedCombo.ID == "" || savedCombo.ComboKey != "gd_gx" || len(savedCombo.Regions) != 2 || savedCombo.Regions[0] != "gx" || savedCombo.Regions[1] != "gd" {
		t.Fatalf("unexpected normalized combo: %+v", savedCombo)
	}

	comboFilePath := filepath.Join(cacheDir, "combos", "gd_gx.txt")
	comboBytes, err := os.ReadFile(comboFilePath)
	if err != nil {
		t.Fatalf("expected combo file rebuilt at %s: %v", comboFilePath, err)
	}
	if strings.TrimSpace(string(comboBytes)) != "10.200.0.0/24" {
		t.Fatalf("expected adjacent /25 prefixes collapsed to 10.200.0.0/24, got %q", string(comboBytes))
	}

	stReady := callRPC[models.SetipListCacheStatus](t, eng, "setipGetCacheStatus", `{}`)
	if !stReady.Ready || stReady.ComboCount != 1 || len(stReady.Combos) != 1 {
		t.Fatalf("expected ready cache with 1 combo, got %+v", stReady)
	}

	_ = callRPC[bool](t, eng, "setipDeleteCombo", `{"id":"`+savedCombo.ID+`"}`)
	if _, err := os.Stat(comboFilePath); !os.IsNotExist(err) {
		t.Fatalf("expected stale combo file %s removed after setipDeleteCombo, err=%v", comboFilePath, err)
	}

	// 3) setipGetServerConfig & setipSaveServerConfig + lifecycle hooks
	srv := callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"HK-Node","host":"198.51.100.25","port":22,"username":"root","authType":"password","password":"pw"
	}`)
	defCfg := callRPC[models.SetipServerConfig](t, eng, "setipGetServerConfig", `{"serverId":"`+srv.ID+`"}`)
	if defCfg.ServerID != srv.ID || defCfg.Mode != models.SetipModeLocal || len(defCfg.Rules) != 0 {
		t.Fatalf("unexpected default setip server config: %+v", defCfg)
	}

	savedCfg := callRPC[models.SetipServerConfig](t, eng, "setipSaveServerConfig", `{
		"serverId":"`+srv.ID+`","mode":"local",
		"rules":[{"ports":"80,443","regions":"gd,gx","enabled":true,"label":"Web"}],
		"lastPushedListAt":"2026-12-07T00:00:00Z"
	}`)
	if savedCfg.Mode != models.SetipModeLocal || len(savedCfg.Rules) != 1 {
		t.Fatalf("unexpected saved setip config: %+v", savedCfg)
	}

	// Drain any prior events, then trigger lifecycle hooks directly
	_ = eng.WaitEvents(0, 64)
	eng.onSessionConnectedHook("sess-hk-1", srv.ID)
	eng.onCWDDiscoveredHook("sess-hk-1", srv.ID, "/var/log", []models.SFTPFileEntry{
		{Name: "syslog", IsDir: false},
	})

	evRaw := eng.WaitEvents(50, 16)
	var batch []CoreEventEnvelope
	if err := json.Unmarshal([]byte(evRaw), &batch); err != nil {
		t.Fatalf("unmarshal events failed: %v (%s)", err, evRaw)
	}
	if len(batch) != 2 {
		t.Fatalf("expected 2 events (setip:sync-prompt, compose:update-cleared), got %d: %s", len(batch), evRaw)
	}
	if batch[0].Type != "setip:sync-prompt" || batch[0].SetipPrompt == nil || !batch[0].SetipPrompt.NeedsListRefresh || batch[0].SetipPrompt.ServerName != "HK-Node" {
		t.Fatalf("unexpected setip:sync-prompt event: %+v", batch[0])
	}
	if batch[1].Type != "compose:update-cleared" || batch[1].SessionID != "sess-hk-1" || batch[1].Dir != "/var/log" {
		t.Fatalf("unexpected compose:update-cleared event: %+v", batch[1])
	}

	// Verify 3-minute compose check throttle helper acquire / duplicate block / clear
	if !eng.tryAcquireComposeThrottle("sess-hk-1", "/opt/app/") {
		t.Fatal("expected first tryAcquireComposeThrottle to succeed")
	}
	if eng.tryAcquireComposeThrottle("sess-hk-1", "/opt/app") {
		t.Fatal("expected duplicate tryAcquireComposeThrottle within 3m TTL to be throttled")
	}
	eng.clearComposeThrottle("sess-hk-1", "/opt/app")
	if !eng.tryAcquireComposeThrottle("sess-hk-1", "/opt/app") {
		t.Fatal("expected tryAcquireComposeThrottle after clearComposeThrottle to succeed")
	}

	// 4) Locked-vault rejection across all new v2.3.0 RPCs
	_ = callRPC[bool](t, eng, "lockVault", `{}`)
	_ = eng.WaitEvents(0, 16)

	lockedCalls := []struct {
		method  string
		payload string
	}{
		{"testAppProxy", `{}`},
		{"setipGetCacheStatus", `{}`},
		{"setipRefreshLists", `{}`},
		{"setipSaveCombo", `{"name":"BJ","regions":["bj"]}`},
		{"setipDeleteCombo", `{"id":"x"}`},
		{"setipGetServerConfig", `{"serverId":"` + srv.ID + `"}`},
		{"setipSaveServerConfig", `{"serverId":"` + srv.ID + `","mode":"local","rules":[]}`},
		{"setipInspect", `{"sessionId":"s1","serverId":"` + srv.ID + `"}`},
		{"setipApply", `{"sessionId":"s1","config":{"serverId":"` + srv.ID + `","mode":"local","rules":[]}}`},
		{"setipPushLists", `{"sessionId":"s1","serverId":"` + srv.ID + `"}`},
		{"setipTogglePause", `{"sessionId":"s1","pause":true}`},
		{"composeCheckDir", `{"sessionId":"s1","dir":"/opt/app"}`},
		{"composeRunUpdate", `{"sessionId":"s1","dir":"/opt/app","mode":"direct"}`},
		{"dockerProxyPullImage", `{"sessionId":"s1","image":"nginx:latest"}`},
	}
	for _, tc := range lockedCalls {
		resp := eng.CallJSON(tc.method, tc.payload)
		if !strings.Contains(resp, `"ok":false`) || !strings.Contains(resp, "保险库已锁定") {
			t.Fatalf("expected locked vault rejection for %s, got %s", tc.method, resp)
		}
	}
}
