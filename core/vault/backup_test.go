package vault

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestBackupExportInspectImportPlaintextAndEncrypted(t *testing.T) {
	srcPath := filepath.Join(testTempDir(t), "src.gsv")
	src, err := Open(srcPath, nil)
	if err != nil {
		t.Fatalf("open src: %v", err)
	}
	defer src.Close()

	keyMeta, err := src.GenerateSSHKey("prod-key", "ed25519", "", "test@1001ssh")
	if err != nil {
		t.Fatalf("GenerateSSHKey: %v", err)
	}
	srv, err := src.SaveServer(models.ServerSaveRequest{
		Name:     "Prod-1",
		Group:    "Core",
		Host:     "198.51.100.10",
		Port:     2222,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw-secret",
		SSHKeyID: keyMeta.ID,
	})
	if err != nil {
		t.Fatalf("SaveServer: %v", err)
	}
	if _, err := src.SaveTunnel(models.TunnelRule{
		ID:         "tun-1",
		ServerID:   srv.ID,
		Name:       "web",
		Mode:       models.TunnelModeLocal,
		BindHost:   "127.0.0.1",
		ListenPort: 18080,
		TargetHost: "127.0.0.1",
		TargetPort: 80,
	}); err != nil {
		t.Fatalf("SaveTunnel: %v", err)
	}
	settings := src.GetSettings()
	settings.TerminalFontSize = 18
	settings.SyncRelayURL = "synctool://relay?v=1&u=https%3A%2F%2Fx#k=secret"
	if _, err := src.SaveSettings(settings); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	// 1. Plaintext export + inspect + overwrite import
	plainRaw, expRes, err := src.ExportBackupBytes("WinDesktop", "")
	if err != nil {
		t.Fatalf("ExportBackupBytes plaintext: %v", err)
	}
	if expRes.Encrypted || expRes.ServerCount != 1 || expRes.KeyCount != 1 || expRes.TunnelCount != 1 {
		t.Fatalf("unexpected ExportBackupBytes result: %+v", expRes)
	}
	if strings.Contains(string(plainRaw), "synctool://relay") {
		t.Fatal("exported backup must strip SyncRelayURL secret")
	}

	insp, err := InspectBackupBytes(plainRaw)
	if err != nil {
		t.Fatalf("InspectBackupBytes plaintext: %v", err)
	}
	if insp.Encrypted || insp.ServerCount != 1 || insp.KeyCount != 1 || insp.TunnelCount != 1 || !insp.HasSettings {
		t.Fatalf("unexpected InspectBackupBytes plaintext: %+v", insp)
	}

	dstPath := filepath.Join(testTempDir(t), "dst.gsv")
	dst, err := Open(dstPath, nil)
	if err != nil {
		t.Fatalf("open dst: %v", err)
	}
	defer dst.Close()

	sumOver, err := dst.ImportBackupBytes(plainRaw, "", "overwrite")
	if err != nil {
		t.Fatalf("ImportBackupBytes overwrite: %v", err)
	}
	if sumOver.Mode != "overwrite" || sumOver.ServersAdded != 1 || sumOver.KeysAdded != 1 || sumOver.TunnelsAdded != 1 {
		t.Fatalf("unexpected overwrite summary: %+v", sumOver)
	}
	if got := dst.GetSettings().TerminalFontSize; got != 18 {
		t.Fatalf("expected overwritten TerminalFontSize=18, got %d", got)
	}
	if gotSrv, err := dst.GetServerInternal(dst.ListServers()[0].ID); err != nil || gotSrv.Password != "pw-secret" {
		t.Fatalf("expected server password preserved, err=%v srv=%+v", err, gotSrv)
	}

	// 2. Encrypted export + inspect + password checks + merge import
	encRaw, encRes, err := src.ExportBackupBytes("WinDesktop", "backup-pass-99")
	if err != nil {
		t.Fatalf("ExportBackupBytes encrypted: %v", err)
	}
	if !encRes.Encrypted || strings.Contains(string(encRaw), "pw-secret") {
		t.Fatal("encrypted backup must hide secrets and mark encrypted=true")
	}
	encInsp, err := InspectBackupBytes(encRaw)
	if err != nil {
		t.Fatalf("InspectBackupBytes encrypted: %v", err)
	}
	if !encInsp.Encrypted {
		t.Fatal("expected encrypted=true from InspectBackupBytes")
	}
	if _, err := dst.ImportBackupBytes(encRaw, "", "merge"); err == nil {
		t.Fatal("expected missing password error")
	}
	if _, err := dst.ImportBackupBytes(encRaw, "wrong-pass", "merge"); err == nil {
		t.Fatal("expected wrong password error")
	}
	dst2Path := filepath.Join(testTempDir(t), "dst2.gsv")
	dst2, err := Open(dst2Path, nil)
	if err != nil {
		t.Fatalf("open dst2: %v", err)
	}
	defer dst2.Close()

	sumMerge, err := dst2.ImportBackupBytes(encRaw, "backup-pass-99", "merge")
	if err != nil {
		t.Fatalf("ImportBackupBytes encrypted merge: %v", err)
	}
	if sumMerge.Mode != "merge" || sumMerge.ServersAdded != 1 || sumMerge.KeysAdded != 1 || sumMerge.TunnelsAdded != 1 {
		t.Fatalf("unexpected merge summary: %+v", sumMerge)
	}

	// 3. Raw SyncBundle JSON fallback + invalid input rejection
	bundle, err := src.ExportSyncBundle("WinDesktop")
	if err != nil {
		t.Fatalf("ExportSyncBundle: %v", err)
	}
	rawBundle, _ := json.Marshal(bundle)
	inspBundle, err := InspectBackupBytes(rawBundle)
	if err != nil || inspBundle.ServerCount != 1 {
		t.Fatalf("InspectBackupBytes raw SyncBundle failed: %+v err=%v", inspBundle, err)
	}
	if _, err := InspectBackupBytes([]byte("{}")); err == nil {
		t.Fatal("expected invalid backup rejection")
	}
}
