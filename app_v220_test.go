package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshclient"
	"github.com/yellowdking/GravitySSH/core/testkit"
	"github.com/yellowdking/GravitySSH/core/vault"
)

// Compile-time verification of all v2.2.0 Wails App bindings.
var (
	_ func(*App, string) ([]models.TunnelView, error)                                   = (*App).ListTunnels
	_ func(*App, models.TunnelRule) (models.TunnelView, error)                          = (*App).SaveTunnel
	_ func(*App, string) error                                                          = (*App).DeleteTunnel
	_ func(*App, string) (models.TunnelView, error)                                     = (*App).StartTunnel
	_ func(*App, string) error                                                          = (*App).StopTunnel
	_ func(*App, string, string) (models.OpsSnapshot, error)                            = (*App).OpsInspect
	_ func(*App, string, int, bool) error                                               = (*App).OpsKillProcess
	_ func(*App, string, string, string) error                                          = (*App).OpsDockerAction
	_ func(*App, string, string, int) (string, error)                                   = (*App).OpsDockerLogs
	_ func(*App, models.BatchExecRequest) ([]models.BatchExecResult, error)             = (*App).BatchExecServers
	_ func(*App, []string, string) (int, error)                                         = (*App).BroadcastTerminalInput
	_ func(*App, []string) ([]models.ServerLatencyResult, error)                        = (*App).ProbeServersLatency
	_ func(*App, models.SFTPPeerTransferRequest) (models.SFTPPeerTransferResult, error) = (*App).SFTPTransferToServer
	_ func(*App) ([]models.VaultSnapshotInfo, error)                                    = (*App).ListVaultSnapshots
	_ func(*App, string) (models.VaultSnapshotInfo, error)                              = (*App).CreateVaultSnapshot
	_ func(*App, string) (models.VaultSnapshotInfo, error)                              = (*App).RestoreVaultSnapshot
	_ func(*App, string) error                                                          = (*App).DeleteVaultSnapshot
)

type capturedEvent struct {
	name string
	data []any
}

type testEventSink struct {
	mu     sync.Mutex
	events []capturedEvent
}

func (s *testEventSink) Emit(eventName string, data ...any) {
	s.mu.Lock()
	s.events = append(s.events, capturedEvent{name: eventName, data: data})
	s.mu.Unlock()
}

func (s *testEventSink) snapshot() []capturedEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]capturedEvent, len(s.events))
	copy(out, s.events)
	return out
}

func newTestAppWithEvents(t *testing.T) (*App, *vault.Store, *testEventSink) {
	t.Helper()
	store, err := vault.Open(filepath.Join(testAppTempDir(t), "vault.gsv"), nil)
	if err != nil {
		t.Fatalf("vault.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	sink := &testEventSink{}
	app := NewApp()
	app.mu.Lock()
	app.store = store
	app.sshMgr = sshclient.NewManager(store, sink)
	app.mu.Unlock()
	t.Cleanup(func() { app.shutdown(nil) })
	return app, store, sink
}

func pickFreeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestAppV220SlicesEndToEnd(t *testing.T) {
	app, store, sink := newTestAppWithEvents(t)
	khPath := filepath.Join(testAppTempDir(t), "known_hosts")
	app.sshMgr.SetKnownHostsPath(khPath)

	mockA := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw-a"})
	mockB := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw-b"})

	// 1. Save servers including TmuxAutoAttach & TmuxSessionName
	srvA, err := app.SaveServer(models.ServerSaveRequest{
		Name:            "Node-A",
		Group:           "生产",
		Host:            mockA.Host,
		Port:            mockA.Port,
		Username:        "root",
		AuthType:        models.AuthPassword,
		Password:        "pw-a",
		TmuxAutoAttach:  true,
		TmuxSessionName: "prod_main",
	})
	if err != nil {
		t.Fatalf("SaveServer A failed: %v", err)
	}
	if !srvA.TmuxAutoAttach || srvA.TmuxSessionName != "prod_main" {
		t.Fatalf("expected tmux fields persisted, got %+v", srvA)
	}

	srvB, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "Node-B",
		Group:    "生产",
		Host:     mockB.Host,
		Port:     mockB.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw-b",
	})
	if err != nil {
		t.Fatalf("SaveServer B failed: %v", err)
	}

	// 2. ProbeServersLatency
	latRes, err := app.ProbeServersLatency(nil)
	if err != nil || len(latRes) != 2 {
		t.Fatalf("ProbeServersLatency failed: res=%+v err=%v", latRes, err)
	}
	for _, r := range latRes {
		if !r.Reachable {
			t.Fatalf("expected server %s reachable, got %+v", r.ServerID, r)
		}
	}

	// 3. BatchExecServers
	batchRes, err := app.BatchExecServers(models.BatchExecRequest{
		ServerIDs: []string{srvA.ID, srvB.ID},
		Command:   "uname -a",
	})
	if err != nil || len(batchRes) != 2 {
		t.Fatalf("BatchExecServers failed: res=%+v err=%v", batchRes, err)
	}
	for _, br := range batchRes {
		if !br.OK {
			t.Fatalf("expected batch exec OK, got %+v", br)
		}
	}

	// 4. Tunnels CRUD, Start/Stop, tunnel:status events, and LockVault cleanup
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "desktop-tunnel-ok")
	}))
	t.Cleanup(backend.Close)
	u, _ := url.Parse(backend.URL)
	bHost, bPortStr, _ := net.SplitHostPort(u.Host)
	bPort, _ := strconv.Atoi(bPortStr)

	listenPort := pickFreeLocalPort(t)
	tun, err := app.SaveTunnel(models.TunnelRule{
		ServerID:   srvA.ID,
		Name:       "API-L",
		Mode:       models.TunnelModeLocal,
		BindHost:   "127.0.0.1",
		ListenPort: listenPort,
		TargetHost: bHost,
		TargetPort: bPort,
	})
	if err != nil {
		t.Fatalf("SaveTunnel failed: %v", err)
	}

	started, err := app.StartTunnel(tun.ID)
	if err != nil || started.Status != models.TunnelStatusRunning {
		t.Fatalf("StartTunnel failed: view=%+v err=%v", started, err)
	}

	list, err := app.ListTunnels(srvA.ID)
	if err != nil || len(list) != 1 || list[0].Status != models.TunnelStatusRunning {
		t.Fatalf("ListTunnels unexpected: list=%+v err=%v", list, err)
	}

	if err := app.StopTunnel(tun.ID); err != nil {
		t.Fatalf("StopTunnel failed: %v", err)
	}

	hasTunnelEvent := false
	for _, ev := range sink.snapshot() {
		if ev.name == "tunnel:status" && len(ev.data) > 0 {
			if _, ok := ev.data[0].(models.TunnelView); ok {
				hasTunnelEvent = true
				break
			}
		}
	}
	if !hasTunnelEvent {
		t.Fatal("expected tunnel:status event with models.TunnelView payload")
	}

	// 5. Vault Snapshots CRUD & Restore stops active tunnels
	if _, err := app.StartTunnel(tun.ID); err != nil {
		t.Fatalf("re-StartTunnel failed: %v", err)
	}
	snapInfo, err := app.CreateVaultSnapshot("手动快照")
	if err != nil || snapInfo.ServerCount != 2 {
		t.Fatalf("CreateVaultSnapshot failed: info=%+v err=%v", snapInfo, err)
	}
	if err := app.DeleteServer(srvB.ID); err != nil {
		t.Fatalf("DeleteServer B failed: %v", err)
	}
	snaps, err := app.ListVaultSnapshots()
	if err != nil || len(snaps) < 1 {
		t.Fatalf("ListVaultSnapshots failed: snaps=%+v err=%v", snaps, err)
	}
	restored, err := app.RestoreVaultSnapshot(snapInfo.ID)
	if err != nil || restored.ServerCount != 2 {
		t.Fatalf("RestoreVaultSnapshot failed: restored=%+v err=%v", restored, err)
	}
	afterTunnels, err := app.ListTunnels("")
	if err != nil || len(afterTunnels) != 1 || afterTunnels[0].Status != models.TunnelStatusStopped {
		t.Fatalf("expected active tunnel stopped on snapshot restore, got %+v err=%v", afterTunnels, err)
	}
	if err := app.DeleteVaultSnapshot(snapInfo.ID); err != nil {
		t.Fatalf("DeleteVaultSnapshot failed: %v", err)
	}

	// 6. Lock gating checks
	if err := store.SetPassword("", "lock-pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.StartTunnel(tun.ID); err != nil {
		t.Fatalf("StartTunnel before LockVault failed: %v", err)
	}
	if err := app.LockVault(); err != nil {
		t.Fatalf("LockVault failed: %v", err)
	}
	if _, err := app.SaveTunnel(models.TunnelRule{}); err == nil {
		t.Fatal("expected SaveTunnel rejected when locked")
	}
	if _, err := app.OpsInspect("s1", "all"); err == nil {
		t.Fatal("expected OpsInspect rejected when locked")
	}
	if _, err := app.BatchExecServers(models.BatchExecRequest{Command: "id"}); err == nil {
		t.Fatal("expected BatchExecServers rejected when locked")
	}
	if _, err := app.BroadcastTerminalInput([]string{"s1"}, "ls\r"); err == nil {
		t.Fatal("expected BroadcastTerminalInput rejected when locked")
	}
	if _, err := app.ProbeServersLatency(nil); err == nil {
		t.Fatal("expected ProbeServersLatency rejected when locked")
	}
	if _, err := app.SFTPTransferToServer(models.SFTPPeerTransferRequest{}); err == nil {
		t.Fatal("expected SFTPTransferToServer rejected when locked")
	}
	if _, err := app.ListVaultSnapshots(); err == nil {
		t.Fatal("expected ListVaultSnapshots rejected when locked")
	}
	if err := app.UnlockVault("lock-pw"); err != nil {
		t.Fatalf("UnlockVault failed: %v", err)
	}
	unlockedTunnels, err := app.ListTunnels("")
	if err != nil || len(unlockedTunnels) != 1 || unlockedTunnels[0].Status != models.TunnelStatusStopped {
		t.Fatalf("expected tunnel stopped after LockVault, got %+v err=%v", unlockedTunnels, err)
	}
	if err := app.DeleteTunnel(tun.ID); err != nil {
		t.Fatalf("DeleteTunnel failed: %v", err)
	}
	if rem, _ := app.ListTunnels(""); len(rem) != 0 {
		t.Fatalf("expected 0 tunnels after delete, got %+v", rem)
	}
	_ = strings.TrimSpace(bHost)
}
