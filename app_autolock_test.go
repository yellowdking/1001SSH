package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	stdruntime "runtime"
	"strconv"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/testkit"
)

func TestLockAppPreservesActiveTunnelAndGatesRPCs(t *testing.T) {
	app, store, sink := newTestAppWithEvents(t)
	app.sshMgr.SetKnownHostsPath(filepath.Join(testAppTempDir(t), "known_hosts"))

	mockSSH := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw-lock"})
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "Prod-1",
		Host:     mockSSH.Host,
		Port:     mockSSH.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw-lock",
	})
	if err != nil {
		t.Fatalf("SaveServer: %v", err)
	}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "tunnel-alive")
	}))
	t.Cleanup(backend.Close)
	u, _ := url.Parse(backend.URL)
	bHost, bPortStr, _ := net.SplitHostPort(u.Host)
	bPort, _ := strconv.Atoi(bPortStr)

	listenPort := pickFreeLocalPort(t)
	tun, err := app.SaveTunnel(models.TunnelRule{
		ServerID:   srv.ID,
		Name:       "Web-L",
		Mode:       models.TunnelModeLocal,
		BindHost:   "127.0.0.1",
		ListenPort: listenPort,
		TargetHost: bHost,
		TargetPort: bPort,
	})
	if err != nil {
		t.Fatalf("SaveTunnel: %v", err)
	}
	started, err := app.StartTunnel(tun.ID)
	if err != nil || started.Status != models.TunnelStatusRunning {
		t.Fatalf("StartTunnel failed: view=%+v err=%v", started, err)
	}

	if err := app.SetVaultPassword("", "app-lock-pw"); err != nil {
		t.Fatalf("SetVaultPassword: %v", err)
	}
	settings := store.GetSettings()
	settings.AutoLockMinutes = 1
	if _, err := app.SaveSettings(settings); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	// Simulate idle auto-lock expiring while tunnel is active.
	base := time.Now().Add(-2 * time.Minute)
	app.lastActivityNano.Store(base.UnixNano())
	if !app.checkAutoLockOnce(time.Now()) {
		t.Fatal("expected checkAutoLockOnce to trigger screen lock")
	}

	// Must be screen-locked (preserving active tunnel) rather than tearing down connections.
	lk, err := app.GetVaultLockState()
	if err != nil || !lk.Locked || !lk.ScreenLocked || !lk.HasPassword {
		t.Fatalf("unexpected lock state: %+v err=%v", lk, err)
	}
	if store.IsLocked() {
		t.Fatal("expected store to remain open for active connections during screen lock")
	}
	if !app.sshMgr.HasActiveConnections() {
		t.Fatal("expected active tunnel preserved during screen lock")
	}

	// Verify the forwarded tunnel keeps passing traffic while locked.
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", listenPort))
	if err != nil {
		t.Fatalf("HTTP through tunnel failed while screen-locked: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "tunnel-alive" {
		t.Fatalf("unexpected tunnel body while locked: %q", string(body))
	}

	// Verify vault:locked event carried ScreenLocked=true.
	foundLockedEvent := false
	for _, ev := range sink.snapshot() {
		if ev.name == "vault:locked" && len(ev.data) > 0 {
			if payload, ok := ev.data[0].(models.VaultLockState); ok && payload.Locked && payload.ScreenLocked {
				foundLockedEvent = true
				break
			}
		}
	}
	if !foundLockedEvent {
		t.Fatal("expected vault:locked event with ScreenLocked=true")
	}

	// Verify RPCs are gated and read views redacted while screen-locked.
	if srvs, err := app.ListServers(); err != nil || len(srvs) != 0 {
		t.Fatalf("expected empty servers while screen-locked, got %+v err=%v", srvs, err)
	}
	if tuns, err := app.ListTunnels(""); err != nil || len(tuns) != 0 {
		t.Fatalf("expected empty tunnels while screen-locked, got %+v err=%v", tuns, err)
	}
	if sec, err := app.GetVaultSecurityInfo(); err != nil || sec.ServerCount != 0 || sec.TunnelCount != 0 {
		t.Fatalf("expected redacted security counts while screen-locked, got %+v err=%v", sec, err)
	}
	if _, err := app.SaveServer(models.ServerSaveRequest{Name: "Denied", Host: "10.0.0.1"}); err == nil {
		t.Fatal("expected SaveServer rejected while screen-locked")
	}
	if err := app.WriteTerminal("s1", "id\r"); err == nil {
		t.Fatal("expected WriteTerminal rejected while screen-locked")
	}

	// Wrong password must fail and stay locked.
	if err := app.UnlockVault("wrong-pw"); err == nil {
		t.Fatal("expected wrong password rejected during screen lock")
	}
	if lk2, _ := app.GetVaultLockState(); !lk2.Locked || !lk2.ScreenLocked {
		t.Fatalf("expected still screen-locked after wrong password, got %+v", lk2)
	}

	// Correct password unlocks seamlessly and tunnel is still running.
	if err := app.UnlockVault("app-lock-pw"); err != nil {
		t.Fatalf("UnlockVault failed: %v", err)
	}
	if lk3, _ := app.GetVaultLockState(); lk3.Locked || lk3.ScreenLocked {
		t.Fatalf("expected unlocked state after UnlockVault, got %+v", lk3)
	}
	tunsAfter, err := app.ListTunnels("")
	if err != nil || len(tunsAfter) != 1 || tunsAfter[0].Status != models.TunnelStatusRunning {
		t.Fatalf("expected tunnel still running after unlock, got %+v err=%v", tunsAfter, err)
	}
}

func TestAutoLockTouchAndWakeSync(t *testing.T) {
	app, store := newTestAppWithVault(t)
	if err := app.SetVaultPassword("", "wake-pass-123"); err != nil {
		t.Fatalf("SetVaultPassword: %v", err)
	}
	settings := store.GetSettings()
	settings.AutoLockMinutes = 1
	if _, err := app.SaveSettings(settings); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	// 1. On Windows, TouchUserActivity while hidden to tray must NOT reset lastActivityNano.
	if stdruntime.GOOS == "windows" {
		hiddenAt := time.Now().Add(-30 * time.Second).UnixNano()
		app.lastActivityNano.Store(hiddenAt)
		app.windowHidden.Store(true)
		app.TouchUserActivity()
		if got := app.lastActivityNano.Load(); got != hiddenAt {
			t.Fatalf("expected TouchUserActivity ignored while hidden to tray: got=%d want=%d", got, hiddenAt)
		}
		app.windowHidden.Store(false)
	}

	// 2. TouchUserActivity after idle timeout has already elapsed must lock immediately
	// instead of overwriting lastActivityNano.
	app.lastActivityNano.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	app.TouchUserActivity()
	if !store.IsLocked() {
		t.Fatal("expected overdue TouchUserActivity to trigger full vault lock when no active connections exist")
	}
	if lk, err := app.GetVaultLockState(); err != nil || !lk.Locked || lk.ScreenLocked {
		t.Fatalf("expected full vault lock state, got %+v err=%v", lk, err)
	}

	// 3. GetVaultLockState enforces expired auto-lock immediately (taskbar restore wake path).
	if err := app.UnlockVault("wake-pass-123"); err != nil {
		t.Fatalf("UnlockVault: %v", err)
	}
	app.lastActivityNano.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	lk, err := app.GetVaultLockState()
	if err != nil || !lk.Locked {
		t.Fatalf("expected GetVaultLockState to lock overdue vault on wake, got %+v err=%v", lk, err)
	}
}
