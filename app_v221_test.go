package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/testkit"
)

var (
	_ func(*App) (string, error)                       = (*App).ResetVaultWithBackup
	_ func(*App, string) string                        = (*App).GetSessionCWD
	_ func(*App, string, []string, string) (int, error) = (*App).SFTPUploadPaths
)

func TestV221CloneSyncBundleTunnelsTombstonesAndReconcile(t *testing.T) {
	app, store, _ := newTestAppWithEvents(t)
	khPath := filepath.Join(testAppTempDir(t), "known_hosts")
	app.sshMgr.SetKnownHostsPath(khPath)

	mock := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw"})
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "Node-1",
		Host:     mock.Host,
		Port:     mock.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	tun, err := app.SaveTunnel(models.TunnelRule{
		ServerID:   srv.ID,
		Name:       "Dyn-SOCKS",
		Mode:       models.TunnelModeDynamic,
		ListenPort: 0,
	})
	if err != nil {
		t.Fatalf("SaveTunnel failed: %v", err)
	}
	if _, err := app.StartTunnel(tun.ID); err != nil {
		t.Fatalf("StartTunnel failed: %v", err)
	}

	// Build a SyncBundle containing Tunnels + Tombstones (deleting tun.ID and adding tun-new)
	bundle := models.SyncBundle{
		SchemaVersion:  1,
		SourcePlatform: "android",
		SourceDevice:   "Pixel",
		Servers: []models.ServerConfig{
			{ID: srv.ID, Name: "Node-1", Host: mock.Host, Port: mock.Port, Username: "root", AuthType: models.AuthPassword, Password: "pw"},
		},
		Tunnels: []models.TunnelRule{
			{ID: "tun-new", ServerID: srv.ID, Name: "New-Local", Mode: models.TunnelModeLocal, ListenPort: 0, TargetHost: "127.0.0.1", TargetPort: 8080},
		},
		Tombstones: map[string]string{
			tun.ID: "2099-01-01T00:00:00Z",
		},
	}

	preview := app.buildSyncPreview(bundle)
	if preview.PreviewID == "" || preview.TunnelCount != 1 {
		t.Fatalf("expected TunnelCount=1 in preview, got %+v", preview)
	}

	// ApplySyncReceive must preserve Tunnels & Tombstones and call ReconcileTunnels!
	sum, err := app.ApplySyncReceive(preview.PreviewID, "merge")
	if err != nil {
		t.Fatalf("ApplySyncReceive failed: %v", err)
	}
	if sum.TunnelsAdded != 1 {
		t.Fatalf("expected TunnelsAdded=1, got %+v", sum)
	}
	if len(store.ListTunnels("")) != 1 || store.ListTunnels("")[0].ID != "tun-new" {
		t.Fatalf("expected old tunnel tombstoned and new tunnel imported, got %+v", store.ListTunnels(""))
	}
	views, err := app.ListTunnels("")
	if err != nil || len(views) != 1 || views[0].ID != "tun-new" {
		t.Fatalf("expected active deleted tunnel reconciled away, got %+v err=%v", views, err)
	}
}

func TestV221LockDiagWipeLockedGatingAndResetVaultWithBackup(t *testing.T) {
	app, store := newTestAppWithVault(t)
	if err := store.SetPassword("", "v221-lock-pw"); err != nil {
		t.Fatal(err)
	}

	diag.DefaultRecorder().RecordInfo("test", "pre-lock", 1, "sensitive-host")
	if snap, err := app.GetDiagnostics(50); err != nil || len(snap.Entries) == 0 {
		t.Fatalf("expected diagnostics readable while unlocked, snap=%+v err=%v", snap, err)
	}

	if err := app.LockVault(); err != nil {
		t.Fatalf("LockVault failed: %v", err)
	}
	if got := len(diag.DefaultRecorder().Snapshot(50).Entries); got != 0 {
		t.Fatalf("expected LockVault to clear diagnostics, got %d entries", got)
	}

	// GetSSHCacheInfo, GetDiagnostics, ExportDiagnostics, ClearDiagnostics must reject while locked!
	if _, err := app.GetSSHCacheInfo(); err == nil {
		t.Fatal("expected GetSSHCacheInfo rejected when locked")
	}
	if _, err := app.GetDiagnostics(50); err == nil {
		t.Fatal("expected GetDiagnostics rejected when locked")
	}
	if _, err := app.ExportDiagnostics(50); err == nil {
		t.Fatal("expected ExportDiagnostics rejected when locked")
	}
	if err := app.ClearDiagnostics(); err == nil {
		t.Fatal("expected ClearDiagnostics rejected when locked")
	}
	if cwd := app.GetSessionCWD("any"); cwd != "" {
		t.Fatalf("expected GetSessionCWD empty when locked, got %q", cwd)
	}

	// ResetVaultWithBackup must clear diagnostics, backup vault, and create fresh unlocked store
	diag.DefaultRecorder().RecordInfo("test", "pre-reset", 1, "before-reset")
	bakPath, err := app.ResetVaultWithBackup()
	if err != nil || bakPath == "" {
		t.Fatalf("ResetVaultWithBackup failed: bak=%q err=%v", bakPath, err)
	}
	if _, statErr := os.Stat(bakPath); statErr != nil {
		t.Fatalf("expected backup file at %s: %v", bakPath, statErr)
	}
	for _, e := range diag.DefaultRecorder().Snapshot(50).Entries {
		if e.Stage == "pre-reset" {
			t.Fatalf("expected pre-reset diag entry cleared, found %+v", e)
		}
	}
	st, err := app.GetVaultLockState()
	if err != nil || st.Locked || st.HasPassword {
		t.Fatalf("expected fresh unlocked passwordless vault after reset, got %+v err=%v", st, err)
	}
}

func TestV221SFTPUploadPathsMixedDirectoryAndFiles(t *testing.T) {
	app, _ := newTestAppWithVault(t)
	khPath := filepath.Join(testAppTempDir(t), "known_hosts")
	app.sshMgr.SetKnownHostsPath(khPath)

	mock := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw"})
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "SFTP-Node",
		Host:     mock.Host,
		Port:     mock.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := app.ConnectServer(srv.ID, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer app.DisconnectSession(sess.SessionID)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, lErr := app.SFTPList(sess.SessionID, "/"); lErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	localRoot := testAppTempDir(t)
	subDir := filepath.Join(localRoot, "mydir", "nested")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fileInDir := filepath.Join(subDir, "inside.txt")
	regularAfterDir := filepath.Join(localRoot, "after.txt")
	if err := os.WriteFile(fileInDir, []byte("nested-body"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(regularAfterDir, []byte("after-body"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := app.SFTPMkdir(sess.SessionID, "/upload_test"); err != nil {
		t.Fatalf("SFTPMkdir failed: %v", err)
	}
	// Put directory FIRST and regular file SECOND to verify directory doesn't abort remaining regular files!
	count, err := app.SFTPUploadFiles(sess.SessionID, []string{filepath.Join(localRoot, "mydir"), regularAfterDir}, "/upload_test")
	if err != nil || count != 2 {
		t.Fatalf("SFTPUploadFiles mixed dir+file failed: count=%d err=%v", count, err)
	}

	c1, err := app.SFTPReadTextFile(sess.SessionID, "/upload_test/mydir/nested/inside.txt")
	if err != nil || c1.Content != "nested-body" {
		t.Fatalf("expected nested dir file uploaded, got %+v err=%v", c1, err)
	}
	c2, err := app.SFTPReadTextFile(sess.SessionID, "/upload_test/after.txt")
	if err != nil || c2.Content != "after-body" {
		t.Fatalf("expected regular file after dir uploaded, got %+v err=%v", c2, err)
	}
}
