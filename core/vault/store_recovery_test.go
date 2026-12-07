package vault

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
)

func TestVaultOpenRecoversFromDeterministicBackupIOS(t *testing.T) {
	// Case 1: Mode 0x01 primary missing, valid vault.gsv.bak exists (crash during backup-and-swap).
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	bakPath := vaultBackupPath(vaultPath)

	s, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()
	srv, err := s.SaveServer(models.ServerSaveRequest{Name: "Prod-Recover", Host: "10.9.0.1", Username: "root", Password: "pw1"})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if err := os.Rename(vaultPath, bakPath); err != nil {
		t.Fatalf("simulate missing primary via rename: %v", err)
	}
	recovered, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("Open failed to recover from %s: %v", bakPath, err)
	}
	defer recovered.Close()
	gotSrv, err := recovered.GetServerInternal(srv.ID)
	if err != nil || gotSrv.Password != "pw1" {
		t.Fatalf("recovered server mismatch: %+v err=%v", gotSrv, err)
	}
	if _, err := os.Stat(vaultPath); err != nil {
		t.Fatalf("expected primary vault.gsv to be restored after recovery: %v", err)
	}
	_ = recovered.Close()

	// Case 2: Mode 0x02 password-protected primary missing, valid vault.gsv.bak exists.
	pwPath := filepath.Join(testTempDir(t), "vault.gsv")
	pwBak := vaultBackupPath(pwPath)
	s2, err := Open(pwPath, nil)
	if err != nil {
		t.Fatalf("Open pw vault failed: %v", err)
	}
	defer s2.Close()
	srv2, err := s2.SaveServer(models.ServerSaveRequest{Name: "Locked-Recover", Host: "10.9.0.2", Username: "admin", Password: "pw2"})
	if err != nil {
		t.Fatalf("SaveServer pw failed: %v", err)
	}
	if err := s2.SetPassword("", "vault-secret-pw"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	_ = s2.Close()

	if err := os.Rename(pwPath, pwBak); err != nil {
		t.Fatalf("rename pw vault to bak: %v", err)
	}
	rec2, err := Open(pwPath, nil)
	if err != nil {
		t.Fatalf("Open locked vault backup recovery failed: %v", err)
	}
	defer rec2.Close()
	if !rec2.IsLocked() || !rec2.LockState().HasPassword {
		t.Fatalf("expected recovered password vault to stay locked")
	}
	if err := rec2.Unlock("vault-secret-pw"); err != nil {
		t.Fatalf("Unlock recovered backup failed: %v", err)
	}
	if got2, err := rec2.GetServerInternal(srv2.ID); err != nil || got2.Password != "pw2" {
		t.Fatalf("recovered locked server mismatch: %+v err=%v", got2, err)
	}
	_ = rec2.Close()

	// Case 3: Corrupted primary with valid vault.gsv.bak recovers cleanly.
	rawValid, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read valid vault: %v", err)
	}
	if err := os.WriteFile(bakPath, rawValid, 0o600); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	if err := os.WriteFile(vaultPath, []byte("corrupted-bytes"), 0o600); err != nil {
		t.Fatalf("corrupt primary: %v", err)
	}
	rec3, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("expected Open to recover corrupted primary from backup: %v", err)
	}
	defer rec3.Close()
	if got3, err := rec3.GetServerInternal(srv.ID); err != nil || got3.Password != "pw1" {
		t.Fatalf("corrupted primary recovery mismatch: %+v err=%v", got3, err)
	}
	_ = rec3.Close()

	// Case 4: Primary missing and backup corrupted must return error (never silently wipe).
	badDir := testTempDir(t)
	badVault := filepath.Join(badDir, "vault.gsv")
	if err := os.WriteFile(vaultBackupPath(badVault), []byte("bad-bak"), 0o600); err != nil {
		t.Fatalf("write bad bak: %v", err)
	}
	if stBad, err := Open(badVault, nil); err == nil {
		_ = stBad.Close()
		t.Fatal("expected error when primary is missing and backup is corrupted")
	}
}
