package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/vault"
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
	app.sshMgr = app.newSSHManager(store, nil)
	app.mu.Unlock()
	t.Cleanup(func() { app.shutdown(nil) })
	return app, store
}

func TestAppVersionLifecycleAndNilCtxGuards(t *testing.T) {
	rawVersion, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	wantVersion := strings.TrimSpace(string(rawVersion))
	if AppVersion != wantVersion {
		t.Fatalf("AppVersion=%q does not match VERSION=%q", AppVersion, wantVersion)
	}

	app, store := newTestAppWithVault(t)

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
}

func TestResolveSandboxConfig(t *testing.T) {
	t.Setenv("SSH1001_SANDBOX", "")
	t.Setenv("SSH1001_SANDBOX_DIR", "")

	if on, dir := resolveSandboxConfig(nil); on || dir != "" {
		t.Fatalf("expected sandbox disabled by default, got on=%v dir=%q", on, dir)
	}
	if on, dir := resolveSandboxConfig([]string{"--sandbox"}); !on || dir != "" {
		t.Fatalf("expected --sandbox enabled with empty custom dir, got on=%v dir=%q", on, dir)
	}
	if on, dir := resolveSandboxConfig([]string{`--sandbox=C:\tmp\sb`}); !on || dir != `C:\tmp\sb` {
		t.Fatalf("expected custom dir from --sandbox=, got on=%v dir=%q", on, dir)
	}
	if on, dir := resolveSandboxConfig([]string{`-sandbox=C:\tmp\sb2`}); !on || dir != `C:\tmp\sb2` {
		t.Fatalf("expected custom dir from -sandbox=, got on=%v dir=%q", on, dir)
	}

	t.Setenv("SSH1001_SANDBOX", "1")
	if on, dir := resolveSandboxConfig(nil); !on || dir != "" {
		t.Fatalf("expected env SSH1001_SANDBOX=1 to enable sandbox, got on=%v dir=%q", on, dir)
	}
	t.Setenv("SSH1001_SANDBOX_DIR", `C:\tmp\env-sb`)
	if on, dir := resolveSandboxConfig(nil); !on || dir != `C:\tmp\env-sb` {
		t.Fatalf("expected env SSH1001_SANDBOX_DIR to set custom dir, got on=%v dir=%q", on, dir)
	}
}
