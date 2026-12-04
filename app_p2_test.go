package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/internal/models"
	"github.com/yellowdking/GravitySSH/internal/sshclient"
	"github.com/yellowdking/GravitySSH/internal/vault"
)

func testAppTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		for range 30 {
			if os.RemoveAll(dir) == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return dir
}

func newTestAppWithVault(t *testing.T) (*App, *vault.Store) {
	t.Helper()
	store, err := vault.Open(filepath.Join(testAppTempDir(t), "vault.gsv"), nil)
	if err != nil {
		t.Fatalf("vault.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	app := NewApp()
	app.mu.Lock()
	app.store = store
	app.sshMgr = sshclient.NewManager(store, nil)
	app.mu.Unlock()
	t.Cleanup(func() { app.shutdown(nil) })
	return app, store
}

func TestAppVersionLifecycleNilCtxGuardsAndReadSSHKeyFileBounded(t *testing.T) {
	rawVersion, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	wantVersion := strings.TrimSpace(string(rawVersion))
	if AppVersion != wantVersion {
		t.Fatalf("AppVersion=%q does not match VERSION=%q", AppVersion, wantVersion)
	}

	app, store := newTestAppWithVault(t)

	genMeta, err := app.GenerateSSHKey("", "ed25519", "", "")
	if err != nil || genMeta.Name != "ed25519" {
		t.Fatalf("expected sequential default key name 'ed25519', got %+v err=%v", genMeta, err)
	}
	renMeta, err := app.RenameSSHKey(genMeta.ID, "  办公机密钥  ")
	if err != nil || renMeta.Name != "办公机密钥" {
		t.Fatalf("RenameSSHKey failed: got %+v err=%v", renMeta, err)
	}

	// Nil a.ctx must be rejected cleanly by dialog-backed RPCs instead of panicking.
	if _, err := app.PickAndReadSSHKeyFile(); err == nil {
		t.Fatal("expected PickAndReadSSHKeyFile with nil ctx to return error")
	}
	if _, err := app.SFTPDownloadFolderDialog("s1", "/tmp"); err == nil {
		t.Fatal("expected SFTPDownloadFolderDialog with nil ctx to return error")
	}
	if _, err := app.SFTPUploadDialog("s1", "/tmp"); err == nil {
		t.Fatal("expected SFTPUploadDialog with nil ctx to return error")
	}
	if _, err := app.SFTPDownloadDialog("s1", "/tmp/a"); err == nil {
		t.Fatal("expected SFTPDownloadDialog with nil ctx to return error")
	}
	// OpenExternalURL with nil ctx must be a safe no-op.
	app.OpenExternalURL("https://example.com")

	// readSSHKeyFileBounded rejects dirs and oversized files and reads valid regular files.
	tmpDir := t.TempDir()
	if _, err := readSSHKeyFileBounded(tmpDir, maxSSHKeyFileSize); err == nil {
		t.Fatal("expected directory to be rejected by readSSHKeyFileBounded")
	}
	okFile := filepath.Join(tmpDir, "id_test")
	if err := os.WriteFile(okFile, []byte("PRIVATE-KEY-CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readSSHKeyFileBounded(okFile, 64)
	if err != nil || got != "PRIVATE-KEY-CONTENT" {
		t.Fatalf("readSSHKeyFileBounded valid file: got=%q err=%v", got, err)
	}
	bigFile := filepath.Join(tmpDir, "big.key")
	if err := os.WriteFile(bigFile, []byte(strings.Repeat("A", 128)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSSHKeyFileBounded(bigFile, 64); err == nil {
		t.Fatal("expected oversized key file to be rejected")
	}

	// ClearSSHHostCache and ClearAllSSHCache must require unlocked vault (ensureUnlocked).
	if err := store.SetPassword("", "vault-pass"); err != nil {
		t.Fatal(err)
	}
	vaultPath := store.LockState().VaultPath
	_ = store.Close()

	lockedStore, err := vault.Open(vaultPath, nil)
	if err != nil || !lockedStore.IsLocked() {
		t.Fatalf("expected locked vault, err=%v", err)
	}
	defer lockedStore.Close()
	app.mu.Lock()
	app.store = lockedStore
	app.mu.Unlock()

	if _, err := app.ClearSSHHostCache("10.0.0.1", 22); err == nil {
		t.Fatal("expected ClearSSHHostCache rejected while vault is locked")
	}
	if _, err := app.ClearAllSSHCache(); err == nil {
		t.Fatal("expected ClearAllSSHCache rejected while vault is locked")
	}
	if _, err := app.RenameSSHKey(genMeta.ID, "Nope"); err == nil {
		t.Fatal("expected RenameSSHKey rejected while vault is locked")
	}
	if _, err := app.DeploySSHKeyToServers(genMeta.ID, []string{"s1"}, 0, true); err == nil {
		t.Fatal("expected DeploySSHKeyToServers rejected while vault is locked")
	}
}

func TestApplySyncReceivePreservesPreviewOnErrorAndDeletesOnSuccess(t *testing.T) {
	app, store := newTestAppWithVault(t)

	bundle := models.SyncBundle{
		SchemaVersion:  1,
		ExportedAt:     time.Now().UTC().Format(time.RFC3339),
		SourcePlatform: "android",
		SourceDevice:   "Pixel",
		Servers: []models.ServerConfig{
			{ID: "sync-srv-1", Name: "Synced", Host: "10.8.0.1", Port: 22, Username: "root", Password: "secret"},
		},
	}
	previewID := app.syncCache.put(bundle)

	// Invalid mode fails ImportSyncBundle -> preview MUST remain intact for retry.
	if _, err := app.ApplySyncReceive(previewID, "invalid-mode"); err == nil {
		t.Fatal("expected error for invalid import mode")
	}

	// Retry with valid mode MUST succeed using preserved preview.
	sum, err := app.ApplySyncReceive(previewID, "merge")
	if err != nil || sum.ServersAdded != 1 || len(store.ListServers()) != 1 {
		t.Fatalf("expected retry ApplySyncReceive to succeed, sum=%+v err=%v", sum, err)
	}

	// Second apply after success must fail because preview was deleted & zeroed on success.
	if _, err := app.ApplySyncReceive(previewID, "merge"); err == nil {
		t.Fatal("expected preview to be removed after successful import")
	}

	// ClearSyncPreview("") safely clears remaining previews without error.
	p2 := app.syncCache.put(sampleTestBundle())
	app.ClearSyncPreview("")
	if _, ok := app.syncCache.peekClone(p2); ok {
		t.Fatal("expected ClearSyncPreview('') to wipe all previews")
	}
}

func TestSSHKeyOpenDialogOptionsDarwinVsWindows(t *testing.T) {
	fakeHome := t.TempDir()
	sshDir := filepath.Join(fakeHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	macOpts := sshKeyOpenDialogOptionsForGOOS("darwin", fakeHome)
	if macOpts.Filters != nil || !macOpts.ShowHiddenFiles || macOpts.DefaultDirectory != sshDir {
		t.Fatalf("unexpected darwin OpenDialogOptions: %+v", macOpts)
	}

	macNoSSH := sshKeyOpenDialogOptionsForGOOS("darwin", t.TempDir())
	if macNoSSH.Filters != nil || !macNoSSH.ShowHiddenFiles || macNoSSH.DefaultDirectory != "" {
		t.Fatalf("unexpected darwin OpenDialogOptions without ~/.ssh: %+v", macNoSSH)
	}

	winOpts := sshKeyOpenDialogOptionsForGOOS("windows", fakeHome)
	if len(winOpts.Filters) == 0 || winOpts.ShowHiddenFiles {
		t.Fatalf("unexpected windows OpenDialogOptions: %+v", winOpts)
	}
}
