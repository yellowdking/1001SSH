package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/crypto"
	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
)

func openTestVault(t *testing.T) (*Store, string) {
	t.Helper()
	dir := testTempDir(t)
	vp := filepath.Join(dir, "vault.gsv")
	rawKey := bytes.Repeat([]byte{0x42}, 32)
	prot, err := crypto.NewRawKeyProtector(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Open(vp, prot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, dir
}

func TestTunnelsCRUDTombstonesAndLWWMerge(t *testing.T) {
	st, _ := openTestVault(t)

	srv, err := st.SaveServer(models.ServerSaveRequest{
		Name: "Edge-1", Host: "10.0.0.10", Port: 22, Username: "root",
		AuthType: models.AuthPassword, Password: "pw1",
		TmuxAutoAttach: true, TmuxSessionName: "  my;sess_01 ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !srv.TmuxAutoAttach || srv.TmuxSessionName != "mysess_01" {
		t.Fatalf("unexpected tmux fields: %+v", srv)
	}

	r1, err := st.SaveTunnel(models.TunnelRule{
		ServerID: srv.ID, Mode: "local", ListenPort: 18080, TargetHost: "127.0.0.1", TargetPort: 80, AutoStart: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if r1.ID == "" || r1.BindHost != "127.0.0.1" || r1.Name == "" {
		t.Fatalf("unexpected saved tunnel: %+v", r1)
	}

	r2, err := st.SaveTunnel(models.TunnelRule{
		ServerID: srv.ID, Mode: "dynamic", ListenPort: 11080,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.ListTunnels(srv.ID)) != 2 {
		t.Fatalf("expected 2 tunnels, got %d", len(st.ListTunnels(srv.ID)))
	}

	// LWW: incoming older update loses to newer local rule
	older := r1
	older.Name = "Stale-Name"
	older.UpdatedAt = "2020-01-01T00:00:00Z"
	sum, err := st.ImportSyncBundle(models.SyncBundle{
		SchemaVersion: 1,
		Servers:       []models.ServerConfig{{ID: srv.ID, Name: srv.Name, Host: srv.Host, Port: srv.Port, Username: srv.Username}},
		Tunnels:       []models.TunnelRule{older},
	}, "merge")
	if err != nil {
		t.Fatal(err)
	}
	if sum.TunnelsUpdated != 0 {
		t.Fatalf("expected stale LWW tunnel ignored, got %+v", sum)
	}
	got1, err := st.GetTunnel(r1.ID)
	if err != nil || got1.Name == "Stale-Name" {
		t.Fatalf("stale update overwrote local rule: %+v", got1)
	}

	// Delete r2 -> records tombstone -> re-importing older r2 must stay deleted!
	oldR2 := r2
	time.Sleep(5 * time.Millisecond)
	if err := st.DeleteTunnel(r2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ImportSyncBundle(models.SyncBundle{
		SchemaVersion: 1,
		Servers:       []models.ServerConfig{{ID: srv.ID, Name: srv.Name, Host: srv.Host, Port: srv.Port, Username: srv.Username}},
		Tunnels:       []models.TunnelRule{oldR2},
	}, "merge"); err != nil {
		t.Fatal(err)
	}
	if len(st.ListTunnels("")) != 1 {
		t.Fatalf("expected tombstoned tunnel to remain deleted, got %+v", st.ListTunnels(""))
	}
}

func TestVaultSnapshotsEncryptedRollingPruneAndRestore(t *testing.T) {
	st, dir := openTestVault(t)
	secretPw := "UltraSecret#Snapshot99"

	srv1, err := st.SaveServer(models.ServerSaveRequest{
		Name: "Snap-Srv-1", Host: "192.0.2.10", Port: 22, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: secretPw,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Destructive DeleteServer must auto-create an encrypted GSV2 snapshot BEFORE deletion!
	if err := st.DeleteServer(srv1.ID); err != nil {
		t.Fatal(err)
	}
	if len(st.ListServers()) != 0 {
		t.Fatal("expected server deleted")
	}

	snaps, err := st.ListSnapshots()
	if err != nil || len(snaps) != 1 {
		t.Fatalf("expected 1 auto snapshot after DeleteServer, got %+v (err=%v)", snaps, err)
	}
	autoSnapID := snaps[0].ID
	if snaps[0].ServerCount != 1 {
		t.Fatalf("expected pre-delete snapshot ServerCount=1, got %+v", snaps[0])
	}

	// Verify on-disk snapshot is strictly GSV2 encrypted with ZERO plaintext leakage
	snapFile := filepath.Join(dir, "snapshots", autoSnapID+".gsv")
	rawBlob, err := os.ReadFile(snapFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(rawBlob, []byte("GSV2")) {
		t.Fatalf("expected GSV2 magic header on snapshot file, got %q", rawBlob[:min(8, len(rawBlob))])
	}
	if bytes.Contains(rawBlob, []byte(secretPw)) || bytes.Contains(rawBlob, []byte("Snap-Srv-1")) {
		t.Fatal("CRITICAL: snapshot file leaked plaintext on disk!")
	}

	// Set a master password -> snapshots are re-encrypted and remain accessible after unlock
	if err := st.SetPassword("", "vault-pw-123"); err != nil {
		t.Fatal(err)
	}
	if err := st.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ListSnapshots(); diag.CodeOf(err) != diag.ErrVaultLocked {
		t.Fatalf("expected ErrVaultLocked when listing snapshots while locked, got %v", err)
	}
	if err := st.Unlock("vault-pw-123"); err != nil {
		t.Fatal(err)
	}

	// Add another server so current state differs, then restore autoSnapID -> must create "恢复前备份"
	_, err = st.SaveServer(models.ServerSaveRequest{
		Name: "Temp-Srv-2", Host: "192.0.2.20", Port: 22, Username: "root",
		AuthType: models.AuthPassword, Password: "pw2",
	})
	if err != nil {
		t.Fatal(err)
	}

	diag.DefaultRecorder().Clear()
	restoredInfo, err := st.RestoreSnapshot(autoSnapID)
	if err != nil {
		t.Fatal(err)
	}
	if restoredInfo.ID != autoSnapID || len(st.ListServers()) != 1 || st.ListServers()[0].Name != "Snap-Srv-1" {
		t.Fatalf("unexpected state after RestoreSnapshot: info=%+v servers=%+v", restoredInfo, st.ListServers())
	}
	gotSrv, err := st.GetServerInternal(srv1.ID)
	if err != nil || gotSrv.Password != secretPw {
		t.Fatalf("expected restored password preserved, got err=%v", err)
	}
	if !strings.Contains(diag.DefaultRecorder().ExportText(20), "snapshot-restore") {
		t.Fatalf("expected snapshot-restore recorded in diag")
	}

	afterRestoreSnaps, err := st.ListSnapshots()
	if err != nil || len(afterRestoreSnaps) != 2 || afterRestoreSnaps[0].Reason != "恢复前备份" {
		t.Fatalf("expected newest snapshot to be 恢复前备份, got %+v", afterRestoreSnaps)
	}

	// Path traversal rejection on DeleteSnapshot / RestoreSnapshot
	for _, badID := range []string{"../vault", "..\\vault", "a/b", "snap.gsv", ""} {
		if err := st.DeleteSnapshot(badID); diag.CodeOf(err) != diag.ErrVaultSnapshot {
			t.Fatalf("expected ErrVaultSnapshot for bad ID %q, got %v", badID, err)
		}
	}

	// Pruning beyond maxVaultSnapshots (10)
	for i := 0; i < 12; i++ {
		if _, err := st.CreateSnapshot("manual"); err != nil {
			t.Fatal(err)
		}
	}
	pruned, err := st.ListSnapshots()
	if err != nil || len(pruned) != maxVaultSnapshots {
		t.Fatalf("expected %d retained snapshots, got %d (err=%v)", maxVaultSnapshots, len(pruned), err)
	}
}
