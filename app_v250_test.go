package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/setip"
	"github.com/yellowdking/GravitySSH/core/testkit"
)

// Compile-time verification of all v2.5.0 Wails App bindings.
var (
	_ func(*App, string) (models.RemoteProxyStatus, error)                      = (*App).SessionProxyGetStatus
	_ func(*App, string, bool, bool) (models.RemoteProxyStatus, error)          = (*App).SessionProxySetEnabled
	_ func(*App, string, string) (models.RemoteProxyStatus, error)              = (*App).SessionProxySystemUpdate
	_ func(*App, models.ProxyDownloadRequest) (models.ProxyDownloadResult, error) = (*App).SessionProxyDownload
)

func TestDesktopV250SessionProxyBindingsDownloadProgressAndSetipVersionUpgradeHook(t *testing.T) {
	app, store, sink := newTestAppWithEvents(t)
	khPath := filepath.Join(testAppTempDir(t), "known_hosts")
	app.sshMgr.SetKnownHostsPath(khPath)
	app.sshMgr.SetAllowLoopbackProxyTargetForTest(true)

	cacheDir := filepath.Join(testAppTempDir(t), "setip-cache")
	app.mu.Lock()
	app.cacheDir = cacheDir
	app.mu.Unlock()

	// Seed local setip v3 cache at v3.0.1 with fresh timestamp (< 10m old)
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
	freshTS := time.Now().UTC().Format(time.RFC3339)
	metaJSON := fmt.Sprintf(`{"updatedAt":%q,"listScriptVersion":"3.0.1","scriptVersion":"3.0.1"}`, freshTS)
	if err := os.WriteFile(filepath.Join(cacheDir, "meta.json"), []byte(metaJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "manifest.json"), []byte(`{"schema_version":2,"generated_at":"2026-12-10T00:00:00Z"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rawDir, "manifest.json.sig"), []byte("deadbeef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"china.txt", "cn.txt"} {
		if err := os.WriteFile(filepath.Join(rawDir, fn), []byte("1.0.1.0/24\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i, p := range setip.Provinces() {
		if err := os.WriteFile(filepath.Join(rawDir, p.Code+".txt"), []byte(fmt.Sprintf("10.%d.0.0/24\n", i+1)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mock := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw-250"})
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "Proxy-Node",
		Host:     mock.Host,
		Port:     mock.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw-250",
	})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}

	// Save server setip config with outdated script version 2.0.0 & same list timestamp
	if _, err := app.SetipSaveServerConfig(models.SetipServerConfig{
		ServerID:                srv.ID,
		Mode:                    models.SetipModeLocal,
		Rules:                   []models.SetipRuleSpec{{Ports: "80,443", Regions: "china", Enabled: true}},
		LastPushedListAt:        freshTS,
		LastPushedScriptVersion: "2.0.0",
	}); err != nil {
		t.Fatalf("SetipSaveServerConfig failed: %v", err)
	}

	// Verify onSessionConnectedHook detects NeedsScriptUpgrade against 3.0.1
	app.onSessionConnectedHook("", srv.ID)
	var gotUpgradePrompt *models.SetipSyncPromptEvent
	for _, ev := range sink.snapshot() {
		if ev.name == "setip:sync-prompt" && len(ev.data) > 0 {
			if p, ok := ev.data[0].(models.SetipSyncPromptEvent); ok && p.ServerID == srv.ID {
				cp := p
				gotUpgradePrompt = &cp
			}
		}
	}
	if gotUpgradePrompt == nil {
		t.Fatalf("expected setip:sync-prompt event emitted on connect")
	}
	if !gotUpgradePrompt.NeedsScriptUpgrade || !gotUpgradePrompt.NeedsListRefresh || gotUpgradePrompt.LocalScriptVersion != "3.0.1" || gotUpgradePrompt.ServerScriptVersion != "2.0.0" {
		t.Fatalf("unexpected setip:sync-prompt upgrade payload: %+v", gotUpgradePrompt)
	}

	// Connect live SSH session
	sess, err := app.ConnectServer(srv.ID, 100, 30)
	if err != nil {
		t.Fatalf("ConnectServer failed: %v", err)
	}
	defer app.DisconnectSession(sess.SessionID)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, lErr := app.SFTPList(sess.SessionID, "/"); lErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 1. SessionProxyGetStatus (initially off, direct client network)
	st0, err := app.SessionProxyGetStatus(sess.SessionID)
	if err != nil {
		t.Fatalf("SessionProxyGetStatus failed: %v", err)
	}
	if st0.Enabled || st0.ViaAppProxy {
		t.Fatalf("expected initial proxy disabled & ViaAppProxy=false, got %+v", st0)
	}

	// 2. SessionProxySetEnabled(true) & event forwarding
	stOn, err := app.SessionProxySetEnabled(sess.SessionID, true, true)
	if err != nil {
		t.Fatalf("SessionProxySetEnabled(true) failed: %v", err)
	}
	if !stOn.Enabled || stOn.ListenPort <= 0 {
		t.Fatalf("expected proxy enabled with listenPort > 0, got %+v", stOn)
	}

	// 3. SessionProxySystemUpdate("refresh")
	stSys, err := app.SessionProxySystemUpdate(sess.SessionID, "refresh")
	if err != nil || !stSys.Enabled || stSys.ListenPort != stOn.ListenPort {
		t.Fatalf("SessionProxySystemUpdate failed: st=%+v err=%v", stSys, err)
	}

	// 4. SessionProxyDownload with live progress events
	fileSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "24")
		_, _ = w.Write([]byte("#!/bin/sh\necho hello250\n"))
	}))
	defer fileSrv.Close()

	dlRes, err := app.SessionProxyDownload(models.ProxyDownloadRequest{
		SessionID:         sess.SessionID,
		URL:               fileSrv.URL + "/install.sh",
		DestPath:          "/tmp_v250/install.sh",
		ExecuteInTerminal: false,
	})
	if err != nil {
		t.Fatalf("SessionProxyDownload failed: %v", err)
	}
	if dlRes.SavedPath != "/tmp_v250/install.sh" || dlRes.BytesWritten != 24 || dlRes.Executed {
		t.Fatalf("unexpected SessionProxyDownload result: %+v", dlRes)
	}
	readBack, err := app.SFTPReadTextFile(sess.SessionID, "/tmp_v250/install.sh")
	if err != nil || !strings.Contains(readBack.Content, "hello250") {
		t.Fatalf("expected downloaded script on server, got %+v err=%v", readBack, err)
	}

	// Verify proxy:session-status and proxy:download-progress events reached Wails sink
	var sawProxyStatus, sawDownloadDone bool
	for _, ev := range sink.snapshot() {
		if ev.name == "proxy:session-status" && len(ev.data) > 0 {
			if ps, ok := ev.data[0].(models.RemoteProxyStatus); ok && ps.SessionID == sess.SessionID && ps.Enabled {
				sawProxyStatus = true
			}
		}
		if ev.name == "proxy:download-progress" && len(ev.data) > 0 {
			if dp, ok := ev.data[0].(models.ProxyDownloadProgressEvent); ok && dp.SessionID == sess.SessionID && dp.Done && dp.Percent == 100 {
				sawDownloadDone = true
			}
		}
	}
	if !sawProxyStatus {
		t.Fatal("expected proxy:session-status event emitted")
	}
	if !sawDownloadDone {
		t.Fatal("expected proxy:download-progress Done=true event emitted")
	}

	// 5. SessionProxySetEnabled(false)
	stOff, err := app.SessionProxySetEnabled(sess.SessionID, false, true)
	if err != nil || stOff.Enabled {
		t.Fatalf("SessionProxySetEnabled(false) failed: st=%+v err=%v", stOff, err)
	}

	// 6. Locked-vault gating for all 4 v2.5.0 Wails bindings
	if err := store.SetPassword("", "v250-lock"); err != nil {
		t.Fatal(err)
	}
	if err := app.LockVault(); err != nil {
		t.Fatal(err)
	}
	if _, err := app.SessionProxyGetStatus(sess.SessionID); err == nil {
		t.Fatal("expected SessionProxyGetStatus rejected when locked")
	}
	if _, err := app.SessionProxySetEnabled(sess.SessionID, true, true); err == nil {
		t.Fatal("expected SessionProxySetEnabled rejected when locked")
	}
	if _, err := app.SessionProxySystemUpdate(sess.SessionID, "upgrade"); err == nil {
		t.Fatal("expected SessionProxySystemUpdate rejected when locked")
	}
	if _, err := app.SessionProxyDownload(models.ProxyDownloadRequest{SessionID: sess.SessionID, URL: fileSrv.URL}); err == nil {
		t.Fatal("expected SessionProxyDownload rejected when locked")
	}
}
