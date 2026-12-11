package engine

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestEngineVaultBackupRPCs(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "data")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)

	_ = eng.InitSimple(dataDir, tempDir, "Phone-1", "", newTestDeviceKeyHex(t), "")

	callRPC[models.ServerView](t, eng, "saveServer", `{"name":"NodeA","host":"203.0.113.10","port":22,"username":"ops","authType":"password","password":"pw1"}`)
	exp := callRPC[models.BackupExportRPCResult](t, eng, "exportVaultBackup", `{"password":"p@ss"}`)
	if !exp.Encrypted || exp.ServerCount != 1 || exp.Content == "" {
		t.Fatalf("unexpected exportVaultBackup result: %+v", exp)
	}

	eng2 := NewEngine()
	t.Cleanup(eng2.teardownExisting)
	dataDir2 := filepath.Join(testTempDir(t), "data2")
	_ = eng2.InitSimple(dataDir2, tempDir, "Phone-2", "", newTestDeviceKeyHex(t), "")

	inspPayload, _ := json.Marshal(map[string]string{"content": exp.Content})
	insp := callRPC[models.BackupInspectResult](t, eng2, "inspectVaultBackup", string(inspPayload))
	if !insp.Encrypted {
		t.Fatalf("expected encrypted=true, got %+v", insp)
	}

	impPayload, _ := json.Marshal(map[string]string{
		"content":  exp.Content,
		"password": "p@ss",
		"mode":     "overwrite",
	})
	sum := callRPC[models.SyncImportSummary](t, eng2, "importVaultBackup", string(impPayload))
	if sum.ServersAdded != 1 || sum.Mode != "overwrite" {
		t.Fatalf("unexpected importVaultBackup summary: %+v", sum)
	}
}
