package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/1001SSH/core/vault"
)

func TestSSHKeyCRUDLockGuardsAndReadBounded(t *testing.T) {
	app, store := newTestAppWithVault(t)

	genMeta, err := app.GenerateSSHKey("", "ed25519", "", "")
	if err != nil || genMeta.Name != "ed25519" {
		t.Fatalf("expected sequential default key name 'ed25519', got %+v err=%v", genMeta, err)
	}
	renMeta, err := app.RenameSSHKey(genMeta.ID, "  办公机密钥  ")
	if err != nil || renMeta.Name != "办公机密钥" {
		t.Fatalf("RenameSSHKey failed: got %+v err=%v", renMeta, err)
	}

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

	if _, err := app.RenameSSHKey(genMeta.ID, "Nope"); err == nil {
		t.Fatal("expected RenameSSHKey rejected while vault is locked")
	}
	if _, err := app.DeploySSHKeyToServers(genMeta.ID, []string{"s1"}, 0, true); err == nil {
		t.Fatal("expected DeploySSHKeyToServers rejected while vault is locked")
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
