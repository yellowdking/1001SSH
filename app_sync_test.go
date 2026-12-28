package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshkey"
	"github.com/yellowdking/1001SSH/core/syncsvc"
	"github.com/yellowdking/1001SSH/core/testkit"
)

func sampleTestBundle() models.SyncBundle {
	now := time.Now().UTC()
	return models.SyncBundle{
		SchemaVersion:  1,
		ExportedAt:     now.Format(time.RFC3339),
		SourcePlatform: "windows",
		SourceDevice:   "test-host",
		Servers: []models.ServerConfig{
			{
				ID:              "srv-1",
				Name:            "prod-1",
				Host:            "10.0.0.1",
				Port:            22,
				Username:        "root",
				Password:        "s3cr3t-password",
				LastConnectedAt: &now,
			},
		},
		SSHKeys: []models.SSHKeyRecord{
			{
				ID:            "key-1",
				Name:          "prod-key",
				PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----",
				Passphrase:    "key-pass",
			},
		},
		Shortcuts: []models.CommandShortcut{
			{ID: "sc-1", Name: "top", Command: "htop"},
		},
		Templates: []models.BuiltinTemplate{
			{ID: "tpl-1", Name: "disk", Command: "df -h"},
		},
	}
}

func TestApplySyncReceiveCloneZeroAndKeepOnError(t *testing.T) {
	app, store := newTestAppWithVault(t)
	if err := store.SetPassword("", "vault-pw"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}

	pemStr, parsed, err := sshkey.GenerateKeyPair("ed25519", "sync@test", "")
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	bundle := models.SyncBundle{
		SchemaVersion:  1,
		ExportedAt:     time.Now().UTC().Format(time.RFC3339),
		SourcePlatform: "android",
		SourceDevice:   "Pixel",
		Servers: []models.ServerConfig{
			{ID: "srv-sync-1", Name: "SyncNode", Host: "10.9.0.1", Port: 22, Username: "root", Password: "top-secret-password"},
		},
		SSHKeys: []models.SSHKeyRecord{
			{
				ID:            "key-sync-1",
				Name:          "SyncKey",
				KeyType:       parsed.KeyType,
				Fingerprint:   parsed.Fingerprint,
				PublicKey:     parsed.PublicKey,
				PrivateKeyPEM: pemStr,
			},
		},
	}
	preview := app.buildSyncPreview(bundle)
	if preview.PreviewID == "" || preview.ServerCount != 1 || preview.KeyCount != 1 {
		t.Fatalf("unexpected buildSyncPreview: %+v", preview)
	}

	// Invalid mode fails ImportSyncBundle while keeping cached preview intact for retry.
	if _, err := app.ApplySyncReceive(preview.PreviewID, "unsupported-mode"); err == nil {
		t.Fatal("expected invalid mode error")
	}
	peeked, ok := app.syncCache.PeekClone(preview.PreviewID)
	if !ok || len(peeked.Servers) != 1 || peeked.Servers[0].Password != "top-secret-password" ||
		len(peeked.SSHKeys) != 1 || peeked.SSHKeys[0].PrivateKeyPEM != pemStr {
		t.Fatalf("cached preview corrupted after error: ok=%v bundle=%+v", ok, peeked)
	}
	syncsvc.ZeroSyncBundle(&peeked)

	// Valid apply succeeds and deletes preview from cache.
	sum, err := app.ApplySyncReceive(preview.PreviewID, "merge")
	if err != nil {
		t.Fatalf("ApplySyncReceive retry failed: %v", err)
	}
	if sum.ServersAdded != 1 || sum.KeysAdded != 1 {
		t.Fatalf("unexpected import summary: %+v", sum)
	}
	if _, ok := app.syncCache.PeekClone(preview.PreviewID); ok {
		t.Fatal("expected preview removed from cache after successful apply")
	}
	srv, err := store.GetServerInternal("srv-sync-1")
	if err != nil || srv.Password != "top-secret-password" {
		t.Fatalf("imported server mismatch: %+v err=%v", srv, err)
	}
}

func TestAppSyncOverviewCustomRelayRedactionAndDeviceLabel(t *testing.T) {
	app, _ := newTestAppWithVault(t)

	ov0, err := app.GetSyncOverview()
	if err != nil {
		t.Fatalf("GetSyncOverview failed: %v", err)
	}
	if len(ov0.LocalDeviceID) != 32 || ov0.Relay.Mode != "disabled" || ov0.Relay.OfficialUnlocked || ov0.Relay.Endpoint != "" {
		t.Fatalf("unexpected initial overview (expected disabled out-of-the-box): %+v", ov0)
	}
	if _, err := app.TestSyncRelay(""); err == nil || err.Error() != "未配置同步中继" {
		t.Fatalf("expected TestSyncRelay('') to fail with 未配置同步中继 when disabled, got %v", err)
	}

	if err := app.SetSyncDeviceLabel("My-Win11-Workstation"); err != nil {
		t.Fatalf("SetSyncDeviceLabel failed: %v", err)
	}
	if err := app.SetSyncDeviceLabel(strings.Repeat("汉", 65)); err == nil {
		t.Fatal("expected >64 rune label to be rejected")
	}

	// Reject bare URLs and leaked ?k= query secrets.
	if _, err := app.SetCustomSyncRelay("https://198.51.100.10:54843"); err == nil {
		t.Fatal("expected bare HTTPS URL without synctool://relay scheme to be rejected")
	}
	pin := strings.Repeat("c3", 32)
	secretKey := "SecretRelayAccessKey_NeverExposeToFrontend_987654"
	if _, err := app.SetCustomSyncRelay("synctool://relay?v=1&u=https%3A%2F%2F198.51.100.10%3A54843&pin=" + pin + "&k=" + secretKey); err == nil {
		t.Fatal("expected ?k= in query string to be rejected")
	}

	validURI := "synctool://relay?v=1&u=https%3A%2F%2F198.51.100.10%3A54843&pin=" + pin + "#k=" + secretKey
	relStatus, err := app.SetCustomSyncRelay(validURI)
	if err != nil {
		t.Fatalf("SetCustomSyncRelay valid failed: %v", err)
	}
	rawDTO, _ := json.Marshal(relStatus)
	if strings.Contains(string(rawDTO), secretKey) || relStatus.Mode != "custom" || relStatus.OfficialUnlocked || !strings.Contains(relStatus.RedactedURI, "#[REDACTED]") {
		t.Fatalf("SyncRelayStatus leaked secret or wrong mode: %s", string(rawDTO))
	}

	ov1, err := app.GetSyncOverview()
	if err != nil || ov1.LocalDeviceLabel != "My-Win11-Workstation" || ov1.Relay.Mode != "custom" || ov1.Relay.OfficialUnlocked {
		t.Fatalf("unexpected updated overview: %+v err=%v", ov1, err)
	}
	rawOV, _ := json.Marshal(ov1)
	if strings.Contains(string(rawOV), secretKey) {
		t.Fatalf("SyncOverview leaked AccessKey: %s", string(rawOV))
	}

	// Clearing custom relay while OfficialUnlocked == false transitions back to "disabled".
	disabledStatus, err := app.SetCustomSyncRelay("")
	if err != nil || disabledStatus.Mode != "disabled" || disabledStatus.OfficialUnlocked {
		t.Fatalf("clear custom relay while locked-gate failed: %+v err=%v", disabledStatus, err)
	}

	// Wrong unlock passphrase must return "口令错误" without unlocking.
	if _, err := app.UnlockOfficialSyncRelay("wrong-passphrase"); err == nil || err.Error() != "口令错误" {
		t.Fatalf("expected 口令错误 on wrong unlock code, got %v", err)
	}
	// Correct passphrase unlocks official relay immediately, persists OfficialUnlocked=true, and restores "default" on custom reset.
	unlockedStatus, err := app.UnlockOfficialSyncRelay(" 1001xxbox ")
	if err != nil || unlockedStatus.Mode != "default" || !unlockedStatus.OfficialUnlocked || unlockedStatus.Endpoint != "https://62.234.66.51:36125" {
		t.Fatalf("UnlockOfficialSyncRelay failed: %+v err=%v", unlockedStatus, err)
	}
	customAfterUnlock, err := app.SetCustomSyncRelay(validURI)
	if err != nil || customAfterUnlock.Mode != "custom" || !customAfterUnlock.OfficialUnlocked {
		t.Fatalf("SetCustomSyncRelay after unlock failed: %+v err=%v", customAfterUnlock, err)
	}
	resetStatus, err := app.SetCustomSyncRelay("")
	if err != nil || resetStatus.Mode != "default" || !resetStatus.OfficialUnlocked {
		t.Fatalf("reset custom relay after unlock failed: %+v err=%v", resetStatus, err)
	}
}

func TestLockVaultCancelsShortcutsSyncSessionsAndGatesSessionRPCs(t *testing.T) {
	app, store := newTestAppWithVault(t)

	// LockVault must reject when no vault password is configured.
	if err := app.LockVault(); err == nil {
		t.Fatal("expected LockVault to fail when no password is set")
	}

	// ImportSSHKeyFromPath validation checks
	tmpDir := t.TempDir()
	if _, err := app.ImportSSHKeyFromFile("k", "", ""); err == nil {
		t.Fatal("expected ImportSSHKeyFromFile with nil ctx to fail cleanly")
	}
	pemStr, parsed, err := sshkey.GenerateKeyPair("ed25519", "file@import", "pass-123")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(tmpDir, "prod_bastion.pem")
	if err := os.WriteFile(keyPath, []byte(pemStr), 0o600); err != nil {
		t.Fatal(err)
	}
	meta, err := app.importSSHKeyFromPath(store, keyPath, "", "pass-123", "from-file")
	if err != nil || meta == nil || meta.Fingerprint != parsed.Fingerprint {
		t.Fatalf("importSSHKeyFromPath failed: meta=%+v err=%v", meta, err)
	}

	if err := store.SetPassword("", "lock-pass-123"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}

	// Simulate an active multi-line paced shortcut runner + staged sync preview.
	var writes atomic.Int32
	runner := app.getShortcutRunner("sess-live")
	_ = runner.run(
		nil,
		nil,
		"echo 1\necho 2\necho 3\necho 4\necho 5",
		true,
		func(string) error {
			writes.Add(1)
			return nil
		},
	)
	pv := app.buildSyncPreview(sampleTestBundle())

	// LockVault must stop shortcut runners, clear sync previews/sessions, close SSH sessions, and lock store!
	if err := app.LockVault(); err != nil {
		t.Fatalf("LockVault failed: %v", err)
	}
	writesAtLock := writes.Load()
	time.Sleep(80 * time.Millisecond)
	if writes.Load() != writesAtLock {
		t.Fatalf("shortcut runner continued writing after LockVault: before=%d after=%d", writesAtLock, writes.Load())
	}
	if _, ok := app.syncCache.PeekClone(pv.PreviewID); ok {
		t.Fatal("expected pending sync preview wiped on LockVault")
	}

	// buildSyncPreview while locked must reject & zero bundle without inserting into syncCache!
	lockedPreview := app.buildSyncPreview(sampleTestBundle())
	if lockedPreview.PreviewID != "" {
		t.Fatalf("expected buildSyncPreview to return empty PreviewID while locked, got %+v", lockedPreview)
	}

	// WIN-P1-1: Every active session/SFTP/Sync RPC must reject while locked (except DisconnectSession).
	if err := app.DisconnectSession("sess-live"); err != nil {
		t.Fatalf("DisconnectSession must remain callable while locked, got %v", err)
	}
	lockedChecks := []struct {
		name string
		fn   func() error
	}{
		{"WriteTerminal", func() error { return app.WriteTerminal("s1", "id\r") }},
		{"ResizeTerminal", func() error { return app.ResizeTerminal("s1", 80, 24) }},
		{"SetSessionCWD", func() error { return app.SetSessionCWD("s1", "/root") }},
		{"GetSessionMetrics", func() error { _, e := app.GetSessionMetrics("s1"); return e }},
		{"SFTPList", func() error { _, e := app.SFTPList("s1", "/"); return e }},
		{"SFTPMkdir", func() error { return app.SFTPMkdir("s1", "/tmp/a") }},
		{"SFTPRename", func() error { return app.SFTPRename("s1", "/a", "/b") }},
		{"SFTPDelete", func() error { return app.SFTPDelete("s1", "/tmp/a") }},
		{"SFTPAlignPermissions", func() error { _, e := app.SFTPAlignPermissions("s1", "/tmp/a"); return e }},
		{"SFTPExtractArchive", func() error { _, e := app.SFTPExtractArchive("s1", "/tmp/a.tgz"); return e }},
		{"SFTPReadTextFile", func() error { _, e := app.SFTPReadTextFile("s1", "/etc/hosts"); return e }},
		{"SFTPWriteTextFile", func() error { return app.SFTPWriteTextFile("s1", "/tmp/a", "x") }},
		{"SFTPCompress", func() error { _, e := app.SFTPCompress("s1", "/tmp", []string{"a"}, "tgz"); return e }},
		{"SFTPUploadFiles", func() error { _, e := app.SFTPUploadFiles("s1", []string{"a"}, "/tmp"); return e }},
		{"GetSyncOverview", func() error { _, e := app.GetSyncOverview(); return e }},
		{"UnlockOfficialSyncRelay", func() error { _, e := app.UnlockOfficialSyncRelay("1001xxbox"); return e }},
		{"TestSyncRelay", func() error {
			_, e := app.TestSyncRelay("synctool://relay?v=1&u=https%3A%2F%2F127.0.0.1%3A54843&pin=" + strings.Repeat("a1", 32) + "#k=abc")
			return e
		}},
		{"ListSyncInbox", func() error { _, e := app.ListSyncInbox(); return e }},
		{"StartSyncOneShotSend", func() error { _, e := app.StartSyncOneShotSend(1, false); return e }},
		{"CancelSFTPTransfer", func() error { return app.CancelSFTPTransfer("xfer-1") }},
	}
	for _, tc := range lockedChecks {
		if err := tc.fn(); err == nil {
			t.Fatalf("expected %s to fail while vault is locked", tc.name)
		}
	}

	// Re-unlocking restores imported key cleanly.
	if err := app.UnlockVault("lock-pass-123"); err != nil {
		t.Fatalf("UnlockVault failed: %v", err)
	}
	keys, err := app.ListSSHKeys()
	if err != nil || len(keys) != 1 || keys[0].Fingerprint != parsed.Fingerprint {
		t.Fatalf("expected key restored after unlock, got %+v err=%v", keys, err)
	}
}

func TestCloneSyncBundleTunnelsTombstonesAndReconcile(t *testing.T) {
	app, store, _ := newTestAppWithEvents(t)
	khPath := filepath.Join(testAppTempDir(t), "known_hosts")
	app.sshMgr.SetKnownHostsPath(khPath)

	mock := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw"})
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "Node-1",
		Host:     mock.Host,
		Port:     mock.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	tun, err := app.SaveTunnel(models.TunnelRule{
		ServerID:   srv.ID,
		Name:       "Dyn-SOCKS",
		Mode:       models.TunnelModeDynamic,
		ListenPort: 0,
	})
	if err != nil {
		t.Fatalf("SaveTunnel failed: %v", err)
	}
	if _, err := app.StartTunnel(tun.ID); err != nil {
		t.Fatalf("StartTunnel failed: %v", err)
	}

	// Build a SyncBundle containing Tunnels + Tombstones (deleting tun.ID and adding tun-new)
	bundle := models.SyncBundle{
		SchemaVersion:  1,
		SourcePlatform: "android",
		SourceDevice:   "Pixel",
		Servers: []models.ServerConfig{
			{ID: srv.ID, Name: "Node-1", Host: mock.Host, Port: mock.Port, Username: "root", AuthType: models.AuthPassword, Password: "pw"},
		},
		Tunnels: []models.TunnelRule{
			{ID: "tun-new", ServerID: srv.ID, Name: "New-Local", Mode: models.TunnelModeLocal, ListenPort: 0, TargetHost: "127.0.0.1", TargetPort: 8080},
		},
		Tombstones: map[string]string{
			tun.ID: "2099-01-01T00:00:00Z",
		},
	}

	preview := app.buildSyncPreview(bundle)
	if preview.PreviewID == "" || preview.TunnelCount != 1 {
		t.Fatalf("expected TunnelCount=1 in preview, got %+v", preview)
	}

	// ApplySyncReceive must preserve Tunnels & Tombstones and call ReconcileTunnels!
	sum, err := app.ApplySyncReceive(preview.PreviewID, "merge")
	if err != nil {
		t.Fatalf("ApplySyncReceive failed: %v", err)
	}
	if sum.TunnelsAdded != 1 {
		t.Fatalf("expected TunnelsAdded=1, got %+v", sum)
	}
	if len(store.ListTunnels("")) != 1 || store.ListTunnels("")[0].ID != "tun-new" {
		t.Fatalf("expected old tunnel tombstoned and new tunnel imported, got %+v", store.ListTunnels(""))
	}
	views, err := app.ListTunnels("")
	if err != nil || len(views) != 1 || views[0].ID != "tun-new" {
		t.Fatalf("expected active deleted tunnel reconciled away, got %+v err=%v", views, err)
	}
}

func TestApplySyncReceivePreservesPreviewOnErrorAndDeletesOnSuccess(t *testing.T) {
	app, store := newTestAppWithVault(t)

	bundle := models.SyncBundle{
		SchemaVersion:  1,
		ExportedAt:     time.Now().UTC().Format(time.RFC3339),
		SourcePlatform: "android",
		SourceDevice:   "Pixel",
		Servers: []models.ServerConfig{
			{ID: "sync-srv-1", Name: "Synced", Host: "10.8.0.1", Port: 22, Username: "root", Password: "secret"},
		},
	}
	previewID := app.syncCache.Put(bundle)

	// Invalid mode fails ImportSyncBundle -> preview MUST remain intact for retry.
	if _, err := app.ApplySyncReceive(previewID, "invalid-mode"); err == nil {
		t.Fatal("expected error for invalid import mode")
	}

	// Retry with valid mode MUST succeed using preserved preview.
	sum, err := app.ApplySyncReceive(previewID, "merge")
	if err != nil || sum.ServersAdded != 1 || len(store.ListServers()) != 1 {
		t.Fatalf("expected retry ApplySyncReceive to succeed, sum=%+v err=%v", sum, err)
	}

	// Second apply after success must fail because preview was deleted & zeroed on success.
	if _, err := app.ApplySyncReceive(previewID, "merge"); err == nil {
		t.Fatal("expected preview to be removed after successful import")
	}

	// ClearSyncPreview("") safely clears remaining previews without error.
	p2 := app.syncCache.Put(sampleTestBundle())
	app.ClearSyncPreview("")
	if _, ok := app.syncCache.PeekClone(p2); ok {
		t.Fatal("expected ClearSyncPreview('') to wipe all previews")
	}
}
