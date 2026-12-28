package main

import (
	"os"
	"testing"

	"github.com/yellowdking/1001SSH/core/diag"
)

var (
	_ func(*App) (string, error) = (*App).ResetVaultWithBackup
	_ func(*App, string) string  = (*App).GetSessionCWD
)

func TestLockDiagWipeLockedGatingAndResetVaultWithBackup(t *testing.T) {
	app, store := newTestAppWithVault(t)
	if err := store.SetPassword("", "vault-lock-pw"); err != nil {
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
