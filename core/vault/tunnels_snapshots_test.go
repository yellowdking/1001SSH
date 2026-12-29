package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/crypto"
	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

func models_testDeviceCard(id, label, platform string) envelope.DeviceCard {
	return envelope.DeviceCard{
		DeviceID: id,
		Label:    label,
		Platform: platform,
		IssuedAt: time.Now().Unix(),
		PairedAt: time.Now().Unix(),
	}
}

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

func TestRestoreSnapshotPreservesOfficialUnlockPairedDevicesAndSnapshotCounts(t *testing.T) {
	st, _ := openTestVault(t)

	srv, err := st.SaveServer(models.ServerSaveRequest{
		Name: "PrePair-Srv", Host: "192.0.2.55", Port: 22, Username: "root",
		AuthType: models.AuthPassword, Password: "pw1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveTunnel(models.TunnelRule{
		ServerID: srv.ID, Mode: "local", ListenPort: 0, TargetHost: "127.0.0.1", TargetPort: 6379,
	}); err != nil {
		t.Fatal(err)
	}

	// Create pre-pairing snapshot
	preSnap, err := st.CreateSnapshot("配对前快照")
	if err != nil {
		t.Fatal(err)
	}
	if preSnap.TunnelCount != 1 || preSnap.TemplateCount == 0 {
		t.Fatalf("expected snapshot TunnelCount=1 and TemplateCount>0, got %+v", preSnap)
	}
	secInfo := st.GetSecurityInfo()
	if secInfo.TunnelCount != 1 || secInfo.TemplateCount == 0 {
		t.Fatalf("expected VaultSecurityInfo TunnelCount=1 and TemplateCount>0, got %+v", secInfo)
	}

	// Now unlock official relay (1001xxbox), generate seed, pair a device, advance ReplayWatermarkTS, and delete server
	ks := st.SyncKeyStore()
	seed, err := ks.LoadOrCreateMasterSeed()
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.SetOfficialRelayUnlocked(true); err != nil {
		t.Fatal(err)
	}
	if err := ks.SetLocalLabel("My-Desktop"); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.data.Sync.DeviceID = "dev-local-1"
	st.data.Sync.DeviceName = "My-Desktop"
	st.data.Sync.ReplayWatermarkTS = 987654321
	st.data.Settings.SyncRelayURL = "https://custom-relay.example.com"
	st.mu.Unlock()
	if err := ks.PutDevice(models_testDeviceCard("peer-iphone-1", "iPhone", "ios")); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteServer(srv.ID); err != nil {
		t.Fatal(err)
	}

	// Roll back to pre-pairing snapshot -> server & tunnel come back, AND 1001xxbox unlock + paired device + seed survive!
	restoredInfo, err := st.RestoreSnapshot(preSnap.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restoredInfo.TunnelCount != 1 || restoredInfo.TemplateCount == 0 {
		t.Fatalf("expected restored snapshot counts preserved, got %+v", restoredInfo)
	}
	unlocked, err := ks.IsOfficialRelayUnlocked()
	if err != nil || !unlocked {
		t.Fatalf("expected OfficialRelayUnlocked (1001xxbox) to survive RestoreSnapshot, got unlocked=%v err=%v", unlocked, err)
	}
	seedAfter, err := ks.LoadOrCreateMasterSeed()
	if err != nil || seedAfter != seed {
		t.Fatal("expected MasterSeedB64U to survive RestoreSnapshot")
	}
	devs, err := ks.ListDevices()
	if err != nil || len(devs) != 1 || devs[0].DeviceID != "peer-iphone-1" {
		t.Fatalf("expected paired device to survive RestoreSnapshot, got %+v (err=%v)", devs, err)
	}
	wm, err := ks.GetReplayWatermark()
	if err != nil || wm != 987654321 {
		t.Fatalf("expected ReplayWatermarkTS=987654321 preserved, got %d (err=%v)", wm, err)
	}
	if st.GetSettings().SyncRelayURL != "https://custom-relay.example.com" {
		t.Fatalf("expected live Settings.SyncRelayURL preserved across pre-pairing restore, got %q", st.GetSettings().SyncRelayURL)
	}

	// Also verify SaveSettings clamping alignment (FontSize 10..32, ScrollbackLines 500..100000, AutoLockMinutes 0..1440)
	clamped, err := st.SaveSettings(models.AppSettings{
		TerminalFontSize:  32,
		ScrollbackLines:   100000,
		AutoLockMinutes:   1440,
		MaxHistoryEntries: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if clamped.TerminalFontSize != 32 || clamped.ScrollbackLines != 100000 || clamped.AutoLockMinutes != 1440 || clamped.MaxHistoryEntries != 50 {
		t.Fatalf("SaveSettings bounds mismatch with schema: %+v", clamped)
	}
}

func TestDestructiveRestoreAbortsWhenPreBackupSnapshotFails(t *testing.T) {
	for _, mode := range []string{"webdav", "overwrite"} {
		t.Run(mode, func(t *testing.T) {
			st, dir := openTestVault(t)
			snapBlocker := filepath.Join(dir, "snapshots")
			if err := os.WriteFile(snapBlocker, []byte("not-a-dir"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := st.SaveServer(models.ServerSaveRequest{Name: "keep", Host: "127.0.0.1", Port: 22, Username: "demo", AuthType: models.AuthPassword, Password: "pw"}); err != nil {
				t.Fatal(err)
			}
			var err error
			if mode == "overwrite" {
				_, err = st.ImportSyncBundle(models.SyncBundle{SchemaVersion: 1}, "overwrite")
			} else {
				_, err = st.ApplyWebDAVRestore(models.WebDAVArchivePayload{SchemaVersion: 1}, models.WebDAVSyncConfig{}, time.Now().UTC().Format(time.RFC3339))
			}
			if err == nil {
				t.Fatalf("expected %s to fail when pre-restore snapshot cannot be created", mode)
			}
			if len(st.ListServers()) != 1 {
				t.Fatalf("expected server preserved on failed %s, got %d", mode, len(st.ListServers()))
			}
		})
	}
}

func TestSnapshotDigestInvalidatedAfterWebDAVRestoreAndDelete(t *testing.T) {
	mustSnaps := func(t *testing.T, st *Store) []models.VaultSnapshotInfo {
		t.Helper()
		snaps, err := st.ListSnapshots()
		if err != nil {
			t.Fatal(err)
		}
		return snaps
	}

	// 1. Empty vault restored from WebDAV: first delete (key or shortcut) must create a snapshot
	//    regardless of order, and restoring that snapshot brings back the deleted item.
	for _, deleteKeyFirst := range []bool{true, false} {
		name := "shortcut-then-key"
		if deleteKeyFirst {
			name = "key-then-shortcut"
		}
		t.Run(name, func(t *testing.T) {
			src, _ := openTestVault(t)
			k, err := src.GenerateSSHKey("backup-key", "ed25519", "", "")
			if err != nil {
				t.Fatal(err)
			}
			sc, err := src.SaveShortcut(models.CommandShortcut{Name: "top", Command: "htop"})
			if err != nil {
				t.Fatal(err)
			}
			wantShortcuts := len(src.ListShortcuts())
			payload, _, _, err := src.ExportWebDAVArchive("2.9.4")
			if err != nil {
				t.Fatal(err)
			}

			dst, _ := openTestVault(t)
			if _, err := dst.ApplyWebDAVRestore(payload, models.WebDAVSyncConfig{}, time.Now().UTC().Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
			if snaps := mustSnaps(t, dst); len(snaps) != 0 {
				t.Fatalf("expected 0 snapshots after restoring into empty vault, got %d", len(snaps))
			}

			if deleteKeyFirst {
				if err := dst.DeleteSSHKey(k.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := dst.DeleteShortcut(sc.ID); err != nil {
					t.Fatal(err)
				}
			}
			snaps := mustSnaps(t, dst)
			if len(snaps) != 1 {
				t.Fatalf("expected 1 auto-snapshot on first delete after WebDAV restore, got %d", len(snaps))
			}
			if _, err := dst.RestoreSnapshot(snaps[0].ID); err != nil {
				t.Fatal(err)
			}
			if len(dst.ListSSHKeys()) != 1 || len(dst.ListShortcuts()) != wantShortcuts {
				t.Fatalf("expected restored snapshot to recover deleted item, keys=%d shortcuts=%d (want %d)", len(dst.ListSSHKeys()), len(dst.ListShortcuts()), wantShortcuts)
			}
		})
	}

	// 2. Non-empty vault restored from WebDAV (pre-restore snapshot holds old data):
	//    deleting a newly restored unbound key must create a new snapshot containing it.
	t.Run("non-empty-vault-webdav-restore", func(t *testing.T) {
		src, _ := openTestVault(t)
		k, err := src.GenerateSSHKey("cloud-key", "ed25519", "", "")
		if err != nil {
			t.Fatal(err)
		}
		payload, _, _, err := src.ExportWebDAVArchive("2.9.4")
		if err != nil {
			t.Fatal(err)
		}

		dst, _ := openTestVault(t)
		if _, err := dst.SaveServer(models.ServerSaveRequest{Name: "old", Host: "10.0.0.1", Port: 22, Username: "root", AuthType: models.AuthPassword, Password: "pw"}); err != nil {
			t.Fatal(err)
		}
		if _, err := dst.ApplyWebDAVRestore(payload, models.WebDAVSyncConfig{}, time.Now().UTC().Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
		if snaps := mustSnaps(t, dst); len(snaps) != 1 {
			t.Fatalf("expected 1 pre-restore snapshot of old data, got %d", len(snaps))
		}
		if err := dst.DeleteSSHKey(k.ID); err != nil {
			t.Fatal(err)
		}
		snaps := mustSnaps(t, dst)
		if len(snaps) != 2 {
			t.Fatalf("expected 2nd snapshot created before deleting restored key, got %d", len(snaps))
		}
		if _, err := dst.RestoreSnapshot(snaps[0].ID); err != nil {
			t.Fatal(err)
		}
		if len(dst.ListSSHKeys()) != 1 {
			t.Fatalf("expected cloud key recovered from newest snapshot, got %d", len(dst.ListSSHKeys()))
		}
	})

	// 3. Manually deleting the latest snapshot invalidates lastSnapDigest so next delete backs up.
	t.Run("manual-delete-snapshot-invalidates-digest", func(t *testing.T) {
		st, _ := openTestVault(t)
		srv, err := st.SaveServer(models.ServerSaveRequest{Name: "s1", Host: "10.0.0.2", Port: 22, Username: "root", AuthType: models.AuthPassword, Password: "pw"})
		if err != nil {
			t.Fatal(err)
		}
		snap, err := st.CreateSnapshot("手动快照")
		if err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteSnapshot(snap.ID); err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteServer(srv.ID); err != nil {
			t.Fatal(err)
		}
		snaps := mustSnaps(t, st)
		if len(snaps) != 1 {
			t.Fatalf("expected auto-snapshot after manually deleting latest snapshot, got %d", len(snaps))
		}
		if _, err := st.RestoreSnapshot(snaps[0].ID); err != nil {
			t.Fatal(err)
		}
		if len(st.ListServers()) != 1 {
			t.Fatalf("expected server recovered after restoring auto-snapshot, got %d", len(st.ListServers()))
		}
	})
}
