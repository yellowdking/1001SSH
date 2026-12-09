package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/setip"
)

func TestV250RPCsEventEnvelopesAndSetipScriptUpgradeConnectHook(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "Windows", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}
	if gotVer := eng.getAppVersion(); gotVer != "2.6.0" {
		t.Fatalf("expected defaultAppVersion 2.6.0, got %q", gotVer)
	}

	// 1. sessionProxyGetStatus reflects AppProxyEnabled && EffectiveAppProxy().Host != ""
	st0 := callRPC[models.RemoteProxyStatus](t, eng, "sessionProxyGetStatus", `{"sessionId":"sess-p1"}`)
	if st0.Enabled || st0.ViaAppProxy || st0.SessionID != "sess-p1" {
		t.Fatalf("unexpected initial sessionProxyGetStatus: %+v", st0)
	}

	settings := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
	settings.AppProxyEnabled = true
	settings.AppProxyType = models.ProxySOCKS5
	settings.AppProxyHost = "127.0.0.1"
	settings.AppProxyPort = 7890
	settingsJSON, _ := json.Marshal(settings)
	_ = callRPC[models.AppSettings](t, eng, "saveSettings", string(settingsJSON))

	st1 := callRPC[models.RemoteProxyStatus](t, eng, "sessionProxyGetStatus", `{"sessionId":"sess-p1"}`)
	if st1.Enabled || !st1.ViaAppProxy {
		t.Fatalf("expected ViaAppProxy=true when AppProxyEnabled && Host != '', got %+v", st1)
	}

	// Disabling session proxy on an unknown session succeeds cleanly
	stOff := callRPC[models.RemoteProxyStatus](t, eng, "sessionProxySetEnabled", `{"sessionId":"sess-p1","enabled":false,"injectEnv":true}`)
	if stOff.Enabled || !stOff.ViaAppProxy {
		t.Fatalf("unexpected sessionProxySetEnabled(false): %+v", stOff)
	}

	// Enabling session proxy / system update / download on non-existent session returns clean error
	for _, tc := range []struct {
		method  string
		payload string
	}{
		{"sessionProxySetEnabled", `{"sessionId":"missing-sess","enabled":true,"injectEnv":true}`},
		{"sessionProxySystemUpdate", `{"sessionId":"missing-sess","mode":"upgrade"}`},
		{"sessionProxyDownload", `{"sessionId":"missing-sess","url":"https://example.com/a.sh","executeInTerminal":true}`},
		{"sessionProxyDownload", `{"sessionId":"missing-sess","url":"ftp://example.com/a.sh"}`},
	} {
		raw := eng.CallJSON(tc.method, tc.payload)
		if !strings.Contains(raw, `"ok":false`) {
			t.Fatalf("expected ok=false for %s(%s), got %s", tc.method, tc.payload, raw)
		}
	}

	// 2. Verify "proxy:session-status" (via e.Emit and e.events.push) and "proxy:download-progress" event envelopes
	_ = eng.WaitEvents(0, 64)
	eng.Emit("proxy:session-status", models.RemoteProxyStatus{
		SessionID:        "sess-ev-1",
		Enabled:          true,
		ListenPort:       43210,
		HTTPProxyURL:     "http://127.0.0.1:43210",
		SOCKSProxyURL:    "socks5h://127.0.0.1:43210",
		ViaAppProxy:      true,
		Transport:        "ssh-reverse",
		ActiveConns:      2,
		BytesTransferred: 8192,
	})
	eng.events.push("proxy:download-progress", models.ProxyDownloadProgressEvent{
		SessionID:  "sess-ev-1",
		URL:        "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh",
		DestPath:   "/tmp/setip.sh",
		BytesRead:  4096,
		TotalBytes: 8192,
		Percent:    50,
		Message:    "正在传输至服务器...",
		Done:       false,
	})
	eng.Emit("proxy:download-progress", &models.ProxyDownloadProgressEvent{
		SessionID:  "sess-ev-1",
		URL:        "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh",
		DestPath:   "/tmp/setip.sh",
		BytesRead:  8192,
		TotalBytes: 8192,
		Percent:    100,
		Message:    "已拉取并开始执行",
		Done:       true,
	})

	evRaw := eng.WaitEvents(50, 16)
	var batch []CoreEventEnvelope
	if err := json.Unmarshal([]byte(evRaw), &batch); err != nil {
		t.Fatalf("unmarshal events failed: %v (%s)", err, evRaw)
	}
	if len(batch) != 3 {
		t.Fatalf("expected 3 events, got %d: %s", len(batch), evRaw)
	}
	if batch[0].Type != "proxy:session-status" || batch[0].SessionID != "sess-ev-1" || batch[0].RemoteProxy == nil ||
		!batch[0].RemoteProxy.Enabled || batch[0].RemoteProxy.ListenPort != 43210 || batch[0].RemoteProxy.Transport != "ssh-reverse" {
		t.Fatalf("unexpected proxy:session-status envelope: %+v", batch[0])
	}
	if batch[1].Type != "proxy:download-progress" || batch[1].SessionID != "sess-ev-1" || batch[1].Path != "/tmp/setip.sh" ||
		batch[1].ProxyDownload == nil || batch[1].ProxyDownload.Percent != 50 {
		t.Fatalf("unexpected proxy:download-progress (50%%) envelope: %+v", batch[1])
	}
	if batch[2].Type != "proxy:download-progress" || batch[2].ProxyDownload == nil || !batch[2].ProxyDownload.Done || batch[2].ProxyDownload.Percent != 100 {
		t.Fatalf("unexpected proxy:download-progress (100%%) envelope: %+v", batch[2])
	}

	// 3. Verify onSessionConnectedHook flags NeedsScriptUpgrade=true & NeedsListRefresh=true when server LastPushedScriptVersion ("2.1.2") < 3.0.1,
	// EVEN when LastPushedListAt >= LocalListAt!
	cacheDir := eng.setipCacheDir()
	binDir := filepath.Join(cacheDir, "bin")
	rawDir := filepath.Join(cacheDir, "raw")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nowRFC := time.Now().UTC().Format(time.RFC3339) // recent (< 10m) so hook remains 100% offline in unit test
	elfStub := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, make([]byte, 1024)...)
	if err := os.WriteFile(filepath.Join(binDir, "setip-linux-amd64"), elfStub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "meta.json"), []byte(fmt.Sprintf(`{"updatedAt":%q,"listScriptVersion":"3.0.1","scriptVersion":"3.0.1"}`, nowRFC)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "manifest.json"), []byte(`{"schema_version":2,"generated_at":"2026-12-10T00:00:00Z"}`), 0o644); err != nil {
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
		if err := os.WriteFile(filepath.Join(rawDir, p.Code+".txt"), []byte(fmt.Sprintf("10.%d.0.0/24\n", i+1)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	srv := callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"SG-Edge","host":"203.0.113.55","port":22,"username":"root","authType":"password","password":"pw"
	}`)
	_ = callRPC[models.SetipServerConfig](t, eng, "setipSaveServerConfig", fmt.Sprintf(`{
		"serverId":%q,"mode":"local",
		"rules":[{"ports":"443","regions":"china","enabled":true}],
		"lastPushedListAt":%q,
		"lastPushedScriptVersion":"2.1.2"
	}`, srv.ID, nowRFC))

	_ = eng.WaitEvents(0, 64)
	eng.onSessionConnectedHook("sess-sg-1", srv.ID)

	hookRaw := eng.WaitEvents(50, 16)
	var hookBatch []CoreEventEnvelope
	if err := json.Unmarshal([]byte(hookRaw), &hookBatch); err != nil || len(hookBatch) != 1 {
		t.Fatalf("expected 1 setip:sync-prompt event, got %s (err=%v)", hookRaw, err)
	}
	sp := hookBatch[0].SetipPrompt
	if sp == nil || sp.ServerScriptVersion != "2.1.2" || sp.LocalScriptVersion != "3.0.1" || !sp.NeedsScriptUpgrade || !sp.NeedsListRefresh {
		t.Fatalf("expected NeedsScriptUpgrade=true and NeedsListRefresh=true for 2.1.2 -> 3.0.1, got %+v", sp)
	}

	// Once server LastPushedScriptVersion is updated to "3.0.1" and LastPushedListAt == LocalListAt, NeedsScriptUpgrade & NeedsListRefresh become false!
	_ = callRPC[models.SetipServerConfig](t, eng, "setipSaveServerConfig", fmt.Sprintf(`{
		"serverId":%q,"mode":"local",
		"rules":[{"ports":"443","regions":"china","enabled":true}],
		"lastPushedListAt":%q,
		"lastPushedScriptVersion":"3.0.1"
	}`, srv.ID, nowRFC))
	eng.onSessionConnectedHook("sess-sg-2", srv.ID)

	hookRaw2 := eng.WaitEvents(50, 16)
	var hookBatch2 []CoreEventEnvelope
	if err := json.Unmarshal([]byte(hookRaw2), &hookBatch2); err != nil || len(hookBatch2) != 1 {
		t.Fatalf("expected 1 setip:sync-prompt event, got %s (err=%v)", hookRaw2, err)
	}
	sp2 := hookBatch2[0].SetipPrompt
	if sp2 == nil || sp2.NeedsScriptUpgrade || sp2.NeedsListRefresh || sp2.ServerScriptVersion != "3.0.1" || sp2.LocalScriptVersion != "3.0.1" {
		t.Fatalf("expected up-to-date NeedsScriptUpgrade=false & NeedsListRefresh=false, got %+v", sp2)
	}

	// 4. Locked-vault rejection across all v2.5.0 RPCs
	_ = callRPC[bool](t, eng, "lockVault", `{}`)
	_ = eng.WaitEvents(0, 16)
	for _, tc := range []struct {
		method  string
		payload string
	}{
		{"sessionProxyGetStatus", `{"sessionId":"s1"}`},
		{"sessionProxySetEnabled", `{"sessionId":"s1","enabled":true,"injectEnv":true}`},
		{"sessionProxySystemUpdate", `{"sessionId":"s1","mode":"upgrade"}`},
		{"sessionProxyDownload", `{"sessionId":"s1","url":"https://example.com/a.sh"}`},
	} {
		resp := eng.CallJSON(tc.method, tc.payload)
		if !strings.Contains(resp, `"ok":false`) || !strings.Contains(resp, "保险库已锁定") {
			t.Fatalf("expected locked vault rejection for %s, got %s", tc.method, resp)
		}
	}
}
