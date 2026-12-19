package vault

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/yellowdking/1001SSH/core/crypto"
)

func TestVaultForwardCompatibleSchemaAndLegacyMigration(t *testing.T) {
	vaultPath := filepath.Join(testTempDir(t), "future.gsv")
	enc := crypto.NewEnvelopeCrypto(nil)
	sealed, err := enc.Seal([]byte(`{"version":99,"futureFlag":true,"servers":[{"id":"s1","name":"Future","host":"1.2.3.4","port":22,"username":"root","unknownField":"ok"}]}`))
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}
	_ = os.WriteFile(vaultPath, sealed, 0o600)
	st, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("future schema open failed: err=%v", err)
	}
	defer st.Close()
	if len(st.ListServers()) != 1 || st.LockState().SchemaVersion != 99 || st.GetSettings().TerminalFontSize <= 0 {
		t.Fatalf("future schema state mismatch")
	}

	// 1) Standard resolution uses <userConfigDir>/1001SSH/gsshconfig/vault.gsv and migrates
	// from legacy %APPDATA%/1001SSH/vault.gsv without creating <exeDir>/gsshconfig.
	exeDir := filepath.Join(testTempDir(t), "app")
	_ = os.MkdirAll(exeDir, 0o755)
	userCfg := filepath.Join(testTempDir(t), "appdata")
	_ = os.MkdirAll(filepath.Join(userCfg, "1001SSH"), 0o700)
	_ = os.WriteFile(filepath.Join(userCfg, "1001SSH", "vault.gsv"), sealed, 0o600)

	resolved, err := resolveDefaultVaultPath(exeDir, userCfg)
	wantStd := filepath.Join(userCfg, "1001SSH", "gsshconfig", "vault.gsv")
	if err != nil || resolved != wantStd {
		t.Fatalf("got (%q, %v), want %q", resolved, err, wantStd)
	}
	if migrated, err := os.ReadFile(resolved); err != nil || !bytes.Equal(migrated, sealed) {
		t.Fatalf("expected legacy appdata vault migrated, err=%v", err)
	}
	if _, statErr := os.Stat(filepath.Join(exeDir, "gsshconfig")); !os.IsNotExist(statErr) {
		t.Fatalf("must not create <exeDir>/gsshconfig when userConfigDir is writable")
	}

	// 2) Migrate from v2.x portable <exeDir>/gsshconfig/vault.gsv (plus snapshots) -> <userConfigDir>/1001SSH/gsshconfig/vault.gsv
	exeDir2 := filepath.Join(testTempDir(t), "app2")
	userCfg2 := filepath.Join(testTempDir(t), "appdata2")
	_ = os.MkdirAll(filepath.Join(exeDir2, "gsshconfig", "snapshots"), 0o700)
	_ = os.WriteFile(filepath.Join(exeDir2, "gsshconfig", "vault.gsv"), sealed, 0o600)
	_ = os.WriteFile(filepath.Join(exeDir2, "gsshconfig", "snapshots", "snap_old.gsv"), sealed, 0o600)
	resolved2, err := resolveDefaultVaultPath(exeDir2, userCfg2)
	wantStd2 := filepath.Join(userCfg2, "1001SSH", "gsshconfig", "vault.gsv")
	if err != nil || resolved2 != wantStd2 {
		t.Fatalf("got (%q, %v), want %q", resolved2, err, wantStd2)
	}
	if migrated2, err := os.ReadFile(resolved2); err != nil || !bytes.Equal(migrated2, sealed) {
		t.Fatalf("expected v2.x portable gsshconfig/vault.gsv migrated to userConfigDir, err=%v", err)
	}
	if migratedSnap, err := os.ReadFile(filepath.Join(userCfg2, "1001SSH", "gsshconfig", "snapshots", "snap_old.gsv")); err != nil || !bytes.Equal(migratedSnap, sealed) {
		t.Fatalf("expected portable snapshots migrated to userConfigDir, err=%v", err)
	}

	// 3) Migrate from v1.1.0 <exeDir>/config/vault.gsv -> <userConfigDir>/1001SSH/gsshconfig/vault.gsv
	exeDir3 := filepath.Join(testTempDir(t), "app3")
	userCfg3 := filepath.Join(testTempDir(t), "appdata3")
	_ = os.MkdirAll(filepath.Join(exeDir3, "config"), 0o700)
	_ = os.WriteFile(filepath.Join(exeDir3, "config", "vault.gsv"), sealed, 0o600)
	resolved3, err := resolveDefaultVaultPath(exeDir3, userCfg3)
	wantStd3 := filepath.Join(userCfg3, "1001SSH", "gsshconfig", "vault.gsv")
	if err != nil || resolved3 != wantStd3 {
		t.Fatalf("got (%q, %v), want %q", resolved3, err, wantStd3)
	}
	if migrated3, err := os.ReadFile(resolved3); err != nil || !bytes.Equal(migrated3, sealed) {
		t.Fatalf("expected v1.1.0 config/vault.gsv migrated to userConfigDir, err=%v", err)
	}

	// 4) Fallback to <exeDir>/gsshconfig/vault.gsv when userConfigDir is not writable
	blockingFile := filepath.Join(testTempDir(t), "not-a-dir")
	_ = os.WriteFile(blockingFile, []byte("x"), 0o600)
	fallbackExeDir := filepath.Join(testTempDir(t), "fallback-exe")
	_ = os.MkdirAll(fallbackExeDir, 0o755)
	fallbackResolved, err := resolveDefaultVaultPath(fallbackExeDir, blockingFile)
	wantFallback := filepath.Join(fallbackExeDir, "gsshconfig", "vault.gsv")
	if err != nil || fallbackResolved != wantFallback {
		t.Fatalf("got fallback (%q, %v), want %q", fallbackResolved, err, wantFallback)
	}
	if _, err := json.Marshal(st.LockState()); err != nil {
		t.Fatalf("marshal LockState failed: %v", err)
	}
}

func TestMigrateFirstExistingValidatesMagicAndReturnsErrors(t *testing.T) {
	dir := testTempDir(t)
	garbage := filepath.Join(dir, "garbage.gsv")
	validV1 := filepath.Join(dir, "legacy_v1.gsv")
	target := filepath.Join(dir, "dest", "vault.gsv")
	_ = os.MkdirAll(filepath.Dir(target), 0o700)
	_ = os.WriteFile(garbage, []byte("NOT-A-VAULT-HEADER"), 0o600)
	v1Payload := []byte("GSV1\x00\x00\x00\x04test-payload")
	_ = os.WriteFile(validV1, v1Payload, 0o600)

	// Must skip garbage candidate without GSV1/GSV2 magic and migrate validV1 atomically.
	src, err := migrateFirstExisting([]string{garbage, validV1}, target)
	if err != nil || src != validV1 {
		t.Fatalf("migrateFirstExisting failed: src=%q err=%v", src, err)
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, v1Payload) {
		t.Fatalf("migrated payload mismatch: got=%q err=%v", got, err)
	}

	// Write failure to non-existent parent dir must return error instead of swallowing it.
	badTarget := filepath.Join(dir, "nonexistent-parent", "vault.gsv")
	if _, err := migrateFirstExisting([]string{validV1}, badTarget); err == nil {
		t.Fatal("expected migrateFirstExisting to return error when target directory is missing")
	}
}
