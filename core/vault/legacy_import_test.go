package vault

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

func openLegacyStore(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(testTempDir(t), "vault.gsv")
	s, err := Open(p, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, p
}

func TestImportLegacyDataMergesAllCollections(t *testing.T) {
	s, p := openLegacyStore(t)
	pem, parsed, err := sshkey.GenerateKeyPair("ed25519", "legacy", "pp")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	req := models.LegacyAndroidImportRequest{
		SSHKeys: []models.SSHKeyRecord{{ID: "k1", PrivateKeyPEM: pem, Passphrase: "pp"}},
		Servers: []models.ServerConfig{
			{ID: "s1", Host: "10.0.0.1", Username: "u", Password: "plain-pw", SSHKeyID: "k1", AuthType: models.AuthBoth, KeepAliveSeconds: 0},
			{ID: "s2", Host: "10.0.0.2", JumpHost: models.JumpHostConfig{Mode: models.JumpServer, ServerID: "s1"}},
			{ID: "s3", Host: "10.0.0.3", SSHKeyID: "missing", AuthType: models.AuthKey},
			{ID: "bad", Host: "  "},
		},
		Shortcuts: []models.CommandShortcut{{ID: "sc1", Command: " ls "}, {Command: ""}},
		Templates: []models.BuiltinTemplate{{ID: "t1", Name: "N", Command: "echo"}},
		Tunnels:   []models.TunnelRule{{ID: "tun1", ServerID: "s1", Mode: "local", ListenPort: 18080, TargetHost: "127.0.0.1", TargetPort: 80}},
		History: []models.CommandRecord{
			{ID: "h2", Command: "b", ExecutedAt: now},
			{ID: "h1", Command: "a", ExecutedAt: now.Add(-time.Hour)},
		},
		Settings: &models.AppSettings{TerminalFontSize: 18, SyncRelayURL: "synctool://relay"},
		Sync:     &models.VaultSyncState{MasterSeedB64U: "seed", DeviceID: "dev-legacy", LocalLabel: "phone", ReplayWatermarkTS: 777, Devices: map[string]envelope.DeviceCard{}},
	}
	if err := s.ImportLegacyData(req); err != nil {
		t.Fatalf("ImportLegacyData: %v", err)
	}

	keys := s.ListSSHKeys()
	if len(keys) != 1 || keys[0].Fingerprint != parsed.Fingerprint || keys[0].PublicKey == "" || !keys[0].HasPassphrase {
		t.Fatalf("unexpected keys: %+v", keys)
	}
	s1, err := s.GetServerInternal("s1")
	if err != nil || s1.Password != "plain-pw" || s1.SSHKeyID != "k1" || s1.KeepAliveSeconds != 0 {
		t.Fatalf("s1 wrong: %+v err=%v", s1, err)
	}
	s2, _ := s.GetServerInternal("s2")
	if s2 == nil || s2.JumpHost.Mode != models.JumpServer || s2.JumpHost.ServerID != "s1" {
		t.Fatalf("s2 jump lost: %+v", s2)
	}
	s3, _ := s.GetServerInternal("s3")
	if s3 == nil || s3.SSHKeyID != "" || s3.AuthType != models.AuthPassword {
		t.Fatalf("s3 should drop missing key: %+v", s3)
	}
	if len(s.ListServers()) != 3 {
		t.Fatalf("want 3 servers, got %d", len(s.ListServers()))
	}
	if sc, ok := s.GetShortcut("sc1"); !ok || sc.Command != "ls" {
		t.Fatalf("shortcut sc1: %+v ok=%v", sc, ok)
	}
	h := s.ListHistory("", 10)
	if len(h) != 2 || h[0].ID != "h2" || h[1].ID != "h1" {
		t.Fatalf("history order wrong: %+v", h)
	}
	if st := s.GetSettings(); st.TerminalFontSize != 18 || st.SyncRelayURL != "synctool://relay" {
		t.Fatalf("settings: %+v", st)
	}
	if len(s.ListTunnels("s1")) != 1 || s.ListTunnels("s1")[0].ID != "tun1" {
		t.Fatalf("tunnels not imported: %+v", s.ListTunnels(""))
	}
	if got := s.data.Sync; got.MasterSeedB64U != "seed" || got.DeviceID != "dev-legacy" || got.LocalLabel != "phone" || got.ReplayWatermarkTS != 777 {
		t.Fatalf("sync state not imported: %+v", got)
	}

	// Persisted: reopen sees the data.
	_ = s.Close()
	re, err := Open(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if g, err := re.GetServerInternal("s1"); err != nil || g.Password != "plain-pw" {
		t.Fatalf("not persisted: %v %v", g, err)
	}
}

func TestImportLegacyDataNeverOverwritesExisting(t *testing.T) {
	s, _ := openLegacyStore(t)
	local, err := s.SaveServer(models.ServerSaveRequest{Name: "local", Host: "1.1.1.1", Username: "root", Password: "keep"})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := s.GenerateSSHKey("mine", "ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := s.GetSSHKeyInternal(meta.ID)
	s.data.Sync.MasterSeedB64U = "local-seed"
	req := models.LegacyAndroidImportRequest{
		Servers:   []models.ServerConfig{{ID: local.ID, Host: "9.9.9.9", Password: "overwrite"}},
		SSHKeys:   []models.SSHKeyRecord{{ID: "dup", PrivateKeyPEM: rec.PrivateKeyPEM}},
		Settings:  nil,
		Sync:      &models.VaultSyncState{MasterSeedB64U: "legacy-seed"},
		Shortcuts: nil,
	}
	before := len(s.ListSSHKeys())
	if err := s.ImportLegacyData(req); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetServerInternal(local.ID)
	if got.Host != "1.1.1.1" || got.Password != "keep" || len(s.ListServers()) != 1 {
		t.Fatalf("existing server overwritten: %+v", got)
	}
	if len(s.ListSSHKeys()) != before {
		t.Fatal("duplicate-fingerprint key should not be added")
	}
	if s.data.Sync.MasterSeedB64U != "local-seed" {
		t.Fatalf("local sync state overwritten: %q", s.data.Sync.MasterSeedB64U)
	}
}

func TestImportLegacyDataRemapsDuplicateKeyReference(t *testing.T) {
	s, _ := openLegacyStore(t)
	meta, _ := s.GenerateSSHKey("mine", "ed25519", "", "")
	rec, _ := s.GetSSHKeyInternal(meta.ID)
	err := s.ImportLegacyData(models.LegacyAndroidImportRequest{
		SSHKeys: []models.SSHKeyRecord{{ID: "legacy-k", PrivateKeyPEM: rec.PrivateKeyPEM}},
		Servers: []models.ServerConfig{{ID: "s", Host: "h", SSHKeyID: "legacy-k", AuthType: models.AuthKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := s.GetServerInternal("s")
	if srv.SSHKeyID != meta.ID || srv.AuthType != models.AuthKey {
		t.Fatalf("expected remap to local key, got %+v", srv)
	}
}

func TestImportLegacyDataRequiresUnlockedVault(t *testing.T) {
	s, _ := openLegacyStore(t)
	if err := s.SetPassword("", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	err := s.ImportLegacyData(models.LegacyAndroidImportRequest{Servers: []models.ServerConfig{{ID: "x", Host: "h"}}})
	if !errors.Is(err, errVaultLocked) || diag.CodeOf(err) != diag.ErrVaultLocked {
		t.Fatalf("expected locked error, got %v", err)
	}
	if err := s.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	if len(s.ListServers()) != 0 {
		t.Fatal("locked import must not mutate")
	}
}

func TestImportLegacyDataRollsBackOnSaveFailure(t *testing.T) {
	s, _ := openLegacyStore(t)
	s.hasPassword = true // no salt/key -> saveLocked fails
	err := s.ImportLegacyData(models.LegacyAndroidImportRequest{Servers: []models.ServerConfig{{ID: "x", Host: "h"}}})
	if err == nil {
		t.Fatal("expected save failure")
	}
	if len(s.data.Servers) != 0 {
		t.Fatalf("state not rolled back: %+v", s.data.Servers)
	}
}

func TestImportLegacyDataDiagNoSecrets(t *testing.T) {
	diag.DefaultRecorder().Clear()
	s, _ := openLegacyStore(t)
	secret := "SuperSecretLegacyPw123"
	if err := s.ImportLegacyData(models.LegacyAndroidImportRequest{Servers: []models.ServerConfig{{ID: "x", Host: "h", Password: secret}}}); err != nil {
		t.Fatal(err)
	}
	txt := diag.DefaultRecorder().ExportText(0)
	if !strings.Contains(txt, "legacy-import") {
		t.Fatalf("missing legacy-import diag event:\n%s", txt)
	}
	if strings.Contains(txt, secret) {
		t.Fatal("diag leaked secret")
	}
}

func TestImportLegacyAdoptsSyncOnFreshlyInitializedStoreWithGeneratedSeed(t *testing.T) {
	s, _ := openLegacyStore(t)
	// Simulate GetSyncOverview() generating a random MasterSeedB64U on a fresh vault before legacy import runs.
	if _, err := s.SyncKeyStore().LoadOrCreateMasterSeed(); err != nil {
		t.Fatal(err)
	}
	legacySeed := strings.Repeat("a", 43)
	if err := s.ImportLegacyData(models.LegacyImportPayload{
		Sync: &models.VaultSyncState{
			MasterSeedB64U:    legacySeed,
			DeviceID:          "legacy-dev-01",
			DeviceName:        "Pixel-9",
			ReplayWatermarkTS: 123456,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if s.data.Sync.MasterSeedB64U != legacySeed || s.data.Sync.DeviceID != "legacy-dev-01" || s.data.Sync.LocalLabel != "Pixel-9" || s.data.Sync.ReplayWatermarkTS != 123456 {
		t.Fatalf("expected fresh store to adopt legacy sync identity, got %+v", s.data.Sync)
	}
}
