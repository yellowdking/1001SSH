package engine

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
)

func TestV221EngineLockDiagWipeVaultSecurityInfoSessionCWDAndCancelTransfer(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}
	if gotVer := eng.getAppVersion(); gotVer != "2.6.10" {
		t.Fatalf("expected defaultAppVersion 2.6.10, got %q", gotVer)
	}

	// Create 1 server + 1 tunnel -> verify getVaultSecurityInfo & getSyncOverview report accurate counts
	srv := callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"Edge","host":"10.0.0.1","port":22,"username":"root","authType":"password","password":"pw"
	}`)
	_ = callRPC[models.TunnelView](t, eng, "saveTunnel", `{
		"serverId":"`+srv.ID+`","mode":"local","listenPort":0,"targetHost":"127.0.0.1","targetPort":8080
	}`)

	secInfo := callRPC[models.VaultSecurityInfo](t, eng, "getVaultSecurityInfo", `{}`)
	if !secInfo.Encrypted || secInfo.ServerCount != 1 || secInfo.TunnelCount != 1 || secInfo.TemplateCount == 0 {
		t.Fatalf("unexpected getVaultSecurityInfo: %+v", secInfo)
	}

	syncOv := callRPC[models.SyncOverview](t, eng, "getSyncOverview", `{}`)
	if syncOv.ServerCount != 1 || syncOv.TunnelCount != 1 || syncOv.TemplateCount == 0 {
		t.Fatalf("expected getSyncOverview local vault counts populated, got %+v", syncOv)
	}

	// Verify buildSyncPreview populates TunnelCount
	pv := eng.buildSyncPreview(models.SyncBundle{
		SchemaVersion: 1,
		Servers:       []models.ServerConfig{{ID: "s1", Host: "10.0.0.2"}},
		Tunnels:       []models.TunnelRule{{ID: "t1", ServerID: "s1", Mode: "dynamic", ListenPort: 0}},
	})
	if pv.PreviewID == "" || pv.TunnelCount != 1 {
		t.Fatalf("expected TunnelCount=1 in SyncReceivePreview, got %+v", pv)
	}

	// Verify getSessionCWD & sftpCancelTransfer RPCs
	cwdMap := callRPC[map[string]string](t, eng, "getSessionCWD", `{"sessionId":"unknown-sess"}`)
	if cwdMap["cwd"] != "/" {
		t.Fatalf("expected fallback cwd '/', got %+v", cwdMap)
	}
	canceled := callRPC[bool](t, eng, "sftpCancelTransfer", `{"transferId":"","sessionId":"unknown-sess"}`)
	if canceled {
		t.Fatal("expected false when canceling unknown transfer")
	}

	// Dead-session runShortcut must fail cleanly without panicking or incrementing use count
	scs := callRPC[[]models.CommandShortcut](t, eng, "listShortcuts", `{}`)
	if len(scs) == 0 {
		t.Fatal("expected default shortcuts")
	}
	deadRun := eng.CallJSON("runShortcut", `{"sessionId":"dead-sess","shortcutId":"`+scs[0].ID+`","execute":true}`)
	if !strings.Contains(deadRun, `"ok":false`) {
		t.Fatalf("expected dead-session runShortcut failure, got %s", deadRun)
	}
	deadRawRun := eng.CallJSON("runShortcut", `{"sessionId":"dead-sess","shortcutId":"raw:echo 1\necho 2","execute":true}`)
	if !strings.Contains(deadRawRun, `"ok":false`) || strings.Contains(deadRawRun, "快捷命令不存在") {
		t.Fatalf("expected dead-session raw: runShortcut to reach session check without persisting to vault, got %s", deadRawRun)
	}

	// Record pre-lock diagnostics, then call lockVault -> diag.DefaultRecorder() must be wiped!
	diag.DefaultRecorder().RecordInfo("test", "prelock", 1, "sensitive pre-lock event")
	if len(diag.DefaultRecorder().Snapshot(0).Entries) == 0 {
		t.Fatal("expected pre-lock diag entry")
	}
	_ = callRPC[bool](t, eng, "lockVault", `{}`)
	if got := len(diag.DefaultRecorder().Snapshot(0).Entries); got != 0 {
		t.Fatalf("expected lockVault to clear diagnostics, still got %d entries", got)
	}

	// Unlock, record another entry, then resetVaultWithBackup -> diag.DefaultRecorder() must also be wiped!
	_ = callRPC[bool](t, eng, "unlockVault", `{}`)
	diag.DefaultRecorder().RecordInfo("test", "prereset", 1, "pre-reset event")
	_ = callRPC[string](t, eng, "resetVaultWithBackup", `{}`)
	for _, e := range diag.DefaultRecorder().Snapshot(0).Entries {
		if e.Stage == "prereset" {
			t.Fatalf("expected resetVaultWithBackup to clear pre-reset diagnostics, found %+v", e)
		}
	}
}
