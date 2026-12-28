package testkit_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/1001SSH/core/engine"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/testkit"
)

func TestCrossServerSFTPStreamingAndVaultTimeMachineSnapshots(t *testing.T) {
	dataDir := safeTempDir(t)
	eng := engine.NewEngine()
	key := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if res := eng.Init(engine.InitConfig{DataDir: dataDir, TempDir: safeTempDir(t), DeviceName: "Peer-Box", DeviceKeyHex: key}); !strings.Contains(res, `"ok":true`) {
		t.Fatalf("Init: %s", res)
	}
	t.Cleanup(eng.Shutdown)

	mock1 := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "sftp-pw-1"})
	mock2 := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "sftp-pw-2"})

	// Seed nested folder & 150 KiB binary payload on mock1
	srcAppDir := filepath.Join(mock1.Root, "release", "nested")
	if err := os.MkdirAll(srcAppDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgBytes := []byte("env: production\nport: 8443\n")
	binBytes := bytes.Repeat([]byte("1001SSH-STREAM-64K-"), 8192) // ~155 KiB
	if err := os.WriteFile(filepath.Join(mock1.Root, "release", "app.yaml"), cfgBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcAppDir, "payload.bin"), binBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	var srv1, srv2 models.ServerView
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Source-S1", Host: mock1.Host, Port: mock1.Port,
		Username: "root", AuthType: models.AuthPassword, Password: "sftp-pw-1",
	}, &srv1)
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Dest-S2", Host: mock2.Host, Port: mock2.Port,
		Username: "root", AuthType: models.AuthPassword, Password: "sftp-pw-2",
	}, &srv2)

	var sess1 models.SessionInfo
	mustCall(t, eng, "connectServer", map[string]any{"serverId": srv1.ID, "cols": 80, "rows": 24}, &sess1)
	waitTerminal(t, eng, "mock$")
	retryCall(t, eng, "sftpList", map[string]any{"sessionId": sess1.SessionID, "remotePath": "/"})

	// Self-overwrite protection must reject copying /release onto / on the same server
	selfCopy := call(t, eng, "sftpTransferToServer", models.SFTPPeerTransferRequest{
		SrcSessionID: sess1.SessionID, SrcPaths: []string{"/release"},
		DstServerID: srv1.ID, DstDir: "/",
	})
	if selfCopy.OK {
		t.Fatal("expected self-overwrite peer SFTP transfer to be rejected")
	}

	// Stream /release recursively from mock1 -> mock2:/deploy (dialing mock2 on-demand!)
	var xferRes models.SFTPPeerTransferResult
	mustCall(t, eng, "sftpTransferToServer", models.SFTPPeerTransferRequest{
		SrcSessionID: sess1.SessionID,
		SrcPaths:     []string{"/release"},
		DstServerID:  srv2.ID,
		DstDir:       "/deploy",
	}, &xferRes)
	if xferRes.FilesTransferred != 2 || xferRes.BytesTransferred != int64(len(cfgBytes)+len(binBytes)) {
		t.Fatalf("unexpected peer SFTP transfer result: %+v", xferRes)
	}

	gotCfg, err := os.ReadFile(filepath.Join(mock2.Root, "deploy", "release", "app.yaml"))
	if err != nil || !bytes.Equal(gotCfg, cfgBytes) {
		t.Fatalf("transferred app.yaml mismatch: err=%v", err)
	}
	gotBin, err := os.ReadFile(filepath.Join(mock2.Root, "deploy", "release", "nested", "payload.bin"))
	if err != nil || !bytes.Equal(gotBin, binBytes) {
		t.Fatalf("transferred payload.bin mismatch: err=%v len=%d", err, len(gotBin))
	}

	// Verify sftp:progress with Direction == "peer" was emitted
	evRaw := eng.WaitEvents(50, 128)
	if !strings.Contains(evRaw, `"sftp:progress"`) || !strings.Contains(evRaw, `"peer"`) {
		t.Fatalf("expected sftp:progress event with direction=peer, got %s", evRaw)
	}
	mustCall(t, eng, "disconnectSession", map[string]any{"sessionId": sess1.SessionID}, nil)

	// Vault Time-Machine Encrypted Snapshots via JSON-RPC
	// Deleting srv2 must automatically capture a pre-delete encrypted GSV2 snapshot containing BOTH srv1 & srv2!
	mustCall(t, eng, "deleteServer", map[string]any{"id": srv2.ID}, nil)
	var afterDel []models.ServerView
	mustCall(t, eng, "listServers", nil, &afterDel)
	if len(afterDel) != 1 {
		t.Fatalf("expected 1 server after deleteServer, got %d", len(afterDel))
	}

	var snaps []models.VaultSnapshotInfo
	mustCall(t, eng, "listVaultSnapshots", nil, &snaps)
	if len(snaps) == 0 || snaps[0].ServerCount != 2 {
		t.Fatalf("expected auto snapshot with ServerCount=2 before deleteServer, got %+v", snaps)
	}
	targetSnapID := snaps[0].ID

	// Manual snapshot + deleteVaultSnapshot
	var manualSnap models.VaultSnapshotInfo
	mustCall(t, eng, "createVaultSnapshot", map[string]any{"reason": "手动巡检快照"}, &manualSnap)
	mustCall(t, eng, "deleteVaultSnapshot", map[string]any{"id": manualSnap.ID}, nil)

	// Restore targetSnapID -> brings back Dest-S2 & records snapshot-restore in diag!
	var restoredSnap models.VaultSnapshotInfo
	mustCall(t, eng, "restoreVaultSnapshot", map[string]any{"id": targetSnapID}, &restoredSnap)

	var restoredServers []models.ServerView
	mustCall(t, eng, "listServers", nil, &restoredServers)
	if len(restoredServers) != 2 {
		t.Fatalf("expected 2 servers restored from snapshot, got %+v", restoredServers)
	}
	var diagText string
	mustCall(t, eng, "exportDiagnostics", map[string]any{"limit": 100}, &diagText)
	if !strings.Contains(diagText, "snapshot-restore") {
		t.Fatalf("expected snapshot-restore in diagnostics:\n%s", diagText)
	}
	if strings.Contains(diagText, "sftp-pw-1") || strings.Contains(diagText, "sftp-pw-2") {
		t.Fatalf("CRITICAL: diagnostics leaked server password:\n%s", diagText)
	}
}
