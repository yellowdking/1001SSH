package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshkey"
)

func testTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		for range 30 {
			if os.RemoveAll(dir) == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return dir
}

func TestVaultEncryptedPersistenceAndSecretIsolation(t *testing.T) {
	tmpDir := testTempDir(t)
	vaultPath := filepath.Join(tmpDir, "vault.gsv")

	store, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("Open vault failed: %v", err)
	}
	defer store.Close()

	// Import an SSH key
	privPEM, _, err := sshkey.GenerateKeyPair("ed25519", "prod@srv", "key-secret-pass")
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	meta, err := store.ImportSSHKey("Prod Key", privPEM, "key-secret-pass", "production")
	if err != nil {
		t.Fatalf("ImportSSHKey failed: %v", err)
	}
	if !meta.HasPassphrase {
		t.Fatal("expected HasPassphrase=true")
	}

	// Save a server with password, proxy password, and jump host
	srv, err := store.SaveServer(models.ServerSaveRequest{
		Name:     "HK-Node",
		Group:    "Prod",
		Host:     "10.0.0.10",
		Port:     2222,
		Username: "ubuntu",
		AuthType: models.AuthBoth,
		Password: "super-secret-password-999",
		SSHKeyID: meta.ID,
		Proxy: models.ProxySaveReq{
			Type:     models.ProxySOCKS5,
			Host:     "127.0.0.1",
			Port:     1080,
			Username: "proxyuser",
			Password: "proxy-secret-password",
		},
	})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	if !srv.HasPassword || !srv.Proxy.HasPassword {
		t.Fatal("expected HasPassword flags to be true")
	}

	// Save a shortcut
	sc, err := store.SaveShortcut(models.CommandShortcut{
		Name:        "重启Nginx",
		Command:     "sudo nginx -t && sudo systemctl reload nginx",
		Category:    "运维",
		AutoExecute: true,
	})
	if err != nil {
		t.Fatalf("SaveShortcut failed: %v", err)
	}

	// Record a command and close store to flush debounced history writes
	if _, err := store.RecordCommand(srv.ID, srv.Name, "sess-1", "docker compose up -d"); err != nil {
		t.Fatalf("RecordCommand failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close vault failed: %v", err)
	}

	// Verify raw file on disk contains NO plaintext secrets (keys, passwords, shortcuts)
	diskBytes, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read vault file failed: %v", err)
	}
	for _, needle := range []string{
		"BEGIN OPENSSH PRIVATE KEY",
		"super-secret-password-999",
		"proxy-secret-password",
		"key-secret-pass",
		"sudo nginx -t",
		"docker compose up -d",
	} {
		if bytes.Contains(diskBytes, []byte(needle)) {
			t.Fatalf("plaintext secret %q leaked into encrypted vault file on disk!", needle)
		}
	}

	// Re-open vault from disk and verify everything loads back cleanly
	store2, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("Re-open vault failed: %v", err)
	}
	defer store2.Close()

	keys := store2.ListSSHKeys()
	if len(keys) != 1 || keys[0].ID != meta.ID || keys[0].UsageCount != 1 {
		t.Fatalf("unexpected keys after reload: %+v", keys)
	}
	internalKey, err := store2.GetSSHKeyInternal(meta.ID)
	if err != nil || internalKey.Passphrase != "key-secret-pass" {
		t.Fatalf("internal key reload mismatch: %v", err)
	}

	// Update server keeping existing password
	updated, err := store2.SaveServer(models.ServerSaveRequest{
		ID:                   srv.ID,
		Name:                 "HK-Node-Renamed",
		Host:                 "10.0.0.10",
		Port:                 2222,
		Username:             "ubuntu",
		AuthType:             models.AuthBoth,
		KeepExistingPassword: true,
		SSHKeyID:             meta.ID,
		Proxy: models.ProxySaveReq{
			Type:                 models.ProxySOCKS5,
			Host:                 "127.0.0.1",
			Port:                 1080,
			Username:             "proxyuser",
			KeepExistingPassword: true,
		},
	})
	if err != nil {
		t.Fatalf("update server failed: %v", err)
	}
	if !updated.HasPassword || !updated.Proxy.HasPassword {
		t.Fatal("KeepExistingPassword failed to preserve secrets")
	}
	internalSrv, err := store2.GetServerInternal(srv.ID)
	if err != nil || internalSrv.Password != "super-secret-password-999" || internalSrv.Proxy.Password != "proxy-secret-password" {
		t.Fatalf("preserved passwords mismatch")
	}

	// Verify shortcut and history persisted
	foundSc := false
	for _, item := range store2.ListShortcuts() {
		if item.ID == sc.ID && item.Command == "sudo nginx -t && sudo systemctl reload nginx" {
			foundSc = true
		}
	}
	if !foundSc {
		t.Fatal("shortcut not found after reload")
	}
	hist := store2.ListHistory(srv.ID, 10)
	if len(hist) != 1 || hist[0].Command != "docker compose up -d" {
		t.Fatalf("unexpected history: %+v", hist)
	}
	_ = store2.Close()
}

type failingProtector struct {
	failProtect bool
}

func (f *failingProtector) Protect(p []byte) ([]byte, error) {
	if f.failProtect {
		return nil, os.ErrPermission
	}
	return append([]byte(nil), p...), nil
}
func (f *failingProtector) Unprotect(c []byte) ([]byte, error) { return append([]byte(nil), c...), nil }
func (f *failingProtector) EngineName() string                 { return "test-mock" }
func (f *failingProtector) IsMachineBound() bool               { return false }
func (f *failingProtector) IsUserBound() bool                  { return false }

func TestVaultMutationRollbackOnSaveFailure(t *testing.T) {
	fp := &failingProtector{}
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	store, err := Open(vaultPath, fp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	srv, err := store.SaveServer(models.ServerSaveRequest{Name: "S1", Host: "10.0.0.1", Username: "root"})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}

	// Force saveLocked() to fail and verify RAM is rolled back cleanly
	fp.failProtect = true
	if _, err := store.SaveServer(models.ServerSaveRequest{Name: "S2", Host: "10.0.0.2", Username: "root"}); err == nil {
		t.Fatal("expected SaveServer to fail when protector fails")
	}
	if len(store.ListServers()) != 1 {
		t.Fatalf("expected rollback to 1 server, got %d", len(store.ListServers()))
	}
	if err := store.DeleteServer(srv.ID); err == nil {
		t.Fatal("expected DeleteServer to fail")
	}
	if len(store.ListServers()) != 1 {
		t.Fatalf("expected DeleteServer rollback to keep server, got %d", len(store.ListServers()))
	}

	// Verify UTF-8 rune slicing in SaveShortcut auto-name
	fp.failProtect = false
	chineseCmd := "echo 一二三四五六七八九十一二三四五六七八九十一二三四五六七八九十"
	sc, err := store.SaveShortcut(models.CommandShortcut{Command: chineseCmd})
	if err != nil {
		t.Fatalf("SaveShortcut failed: %v", err)
	}
	if !bytes.Equal([]byte(sc.Name), []byte(string([]rune(chineseCmd)[:32])+"...")) {
		t.Fatalf("expected clean UTF-8 rune truncation, got %q", sc.Name)
	}
}

type countingProtector struct {
	protectCalls int
}

func (c *countingProtector) Protect(p []byte) ([]byte, error) {
	c.protectCalls++
	return append([]byte(nil), p...), nil
}
func (c *countingProtector) Unprotect(b []byte) ([]byte, error) {
	return append([]byte(nil), b...), nil
}
func (c *countingProtector) EngineName() string   { return "counting-mock" }
func (c *countingProtector) IsMachineBound() bool { return false }
func (c *countingProtector) IsUserBound() bool    { return false }

func TestRecordCommandCoalescingAndCachedPasswordSave(t *testing.T) {
	cp := &countingProtector{}
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	store, err := Open(vaultPath, cp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()
	if err := store.SetPassword("", "fast-pw-123"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}

	callsBefore := cp.protectCalls
	for i := 0; i < 10; i++ {
		if _, err := store.RecordCommand("srv-1", "Node-1", "sess-1", "ls -la"); err != nil {
			t.Fatalf("RecordCommand #%d failed: %v", i, err)
		}
	}
	if cp.protectCalls != callsBefore {
		t.Fatalf("expected RecordCommand writes to coalesce instead of writing immediately: before=%d after=%d", callsBefore, cp.protectCalls)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if cp.protectCalls != callsBefore+1 {
		t.Fatalf("expected exactly 1 coalesced flush on Close, got %d extra writes", cp.protectCalls-callsBefore)
	}

	reopened, err := Open(vaultPath, cp)
	if err != nil {
		t.Fatalf("Reopen failed: %v", err)
	}
	defer reopened.Close()
	if err := reopened.Unlock("fast-pw-123"); err != nil {
		t.Fatalf("Unlock failed after cached-key save: %v", err)
	}
	if hist := reopened.ListHistory("srv-1", 20); len(hist) != 10 {
		t.Fatalf("expected 10 persisted history entries, got %d", len(hist))
	}
}

func TestMarkServerConnectedAndShortcutUseCoalesceAndBindKey(t *testing.T) {
	cp := &countingProtector{}
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	store, err := Open(vaultPath, cp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()
	srv, err := store.SaveServer(models.ServerSaveRequest{Name: "S1", Host: "10.0.0.1", Username: "root", Password: "pw"})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	sc, err := store.SaveShortcut(models.CommandShortcut{Name: "Uptime", Command: "uptime"})
	if err != nil {
		t.Fatalf("SaveShortcut failed: %v", err)
	}

	callsBefore := cp.protectCalls
	store.MarkServerConnected(srv.ID)
	store.IncrementShortcutUse(sc.ID)
	store.IncrementShortcutUse(sc.ID)
	if cp.protectCalls != callsBefore {
		t.Fatalf("expected MarkServerConnected and IncrementShortcutUse to coalesce instead of immediate disk encryption: before=%d after=%d", callsBefore, cp.protectCalls)
	}

	if err := store.BindSSHKeyToServer(srv.ID, "key-123"); err != nil {
		t.Fatalf("BindSSHKeyToServer failed: %v", err)
	}
	boundSrv, err := store.GetServerInternal(srv.ID)
	if err != nil {
		t.Fatalf("GetServerInternal failed: %v", err)
	}
	if boundSrv.SSHKeyID != "key-123" || boundSrv.AuthType != models.AuthBoth || boundSrv.LastConnectedAt == nil {
		t.Fatalf("unexpected bound server state: %+v", boundSrv)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	reopened, err := Open(vaultPath, cp)
	if err != nil {
		t.Fatalf("Reopen failed: %v", err)
	}
	defer reopened.Close()
	gotSrv, err := reopened.GetServerInternal(srv.ID)
	if err != nil || gotSrv.LastConnectedAt == nil || gotSrv.SSHKeyID != "key-123" {
		t.Fatalf("persisted server mismatch after coalesce+bind: %+v err=%v", gotSrv, err)
	}
	var gotUse int
	for _, item := range reopened.ListShortcuts() {
		if item.ID == sc.ID {
			gotUse = item.UseCount
		}
	}
	if gotUse != 2 {
		t.Fatalf("expected UseCount=2 persisted, got %d", gotUse)
	}
}

func TestVaultOpenRecoversFromDeterministicBackup(t *testing.T) {
	// Case 1: Mode 0x01 primary missing, valid vault.gsv.bak exists (crash during backup-and-swap).
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	bakPath := vaultBackupPath(vaultPath)

	s, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()
	srv, err := s.SaveServer(models.ServerSaveRequest{Name: "Prod-Recover", Host: "10.9.0.1", Username: "root", Password: "pw1"})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if err := os.Rename(vaultPath, bakPath); err != nil {
		t.Fatalf("simulate missing primary via rename: %v", err)
	}
	recovered, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("Open failed to recover from %s: %v", bakPath, err)
	}
	defer recovered.Close()
	gotSrv, err := recovered.GetServerInternal(srv.ID)
	if err != nil || gotSrv.Password != "pw1" {
		t.Fatalf("recovered server mismatch: %+v err=%v", gotSrv, err)
	}
	if _, err := os.Stat(vaultPath); err != nil {
		t.Fatalf("expected primary vault.gsv to be restored after recovery: %v", err)
	}
	_ = recovered.Close()

	// Case 2: Mode 0x02 password-protected primary missing, valid vault.gsv.bak exists.
	pwPath := filepath.Join(testTempDir(t), "vault.gsv")
	pwBak := vaultBackupPath(pwPath)
	s2, err := Open(pwPath, nil)
	if err != nil {
		t.Fatalf("Open pw vault failed: %v", err)
	}
	defer s2.Close()
	srv2, err := s2.SaveServer(models.ServerSaveRequest{Name: "Locked-Recover", Host: "10.9.0.2", Username: "admin", Password: "pw2"})
	if err != nil {
		t.Fatalf("SaveServer pw failed: %v", err)
	}
	if err := s2.SetPassword("", "vault-secret-pw"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	_ = s2.Close()

	if err := os.Rename(pwPath, pwBak); err != nil {
		t.Fatalf("rename pw vault to bak: %v", err)
	}
	rec2, err := Open(pwPath, nil)
	if err != nil {
		t.Fatalf("Open locked vault backup recovery failed: %v", err)
	}
	defer rec2.Close()
	if !rec2.IsLocked() || !rec2.LockState().HasPassword {
		t.Fatalf("expected recovered password vault to stay locked")
	}
	if err := rec2.Unlock("vault-secret-pw"); err != nil {
		t.Fatalf("Unlock recovered backup failed: %v", err)
	}
	if got2, err := rec2.GetServerInternal(srv2.ID); err != nil || got2.Password != "pw2" {
		t.Fatalf("recovered locked server mismatch: %+v err=%v", got2, err)
	}
	_ = rec2.Close()

	// Case 3: Corrupted primary with valid vault.gsv.bak recovers cleanly.
	rawValid, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read valid vault: %v", err)
	}
	if err := os.WriteFile(bakPath, rawValid, 0o600); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	if err := os.WriteFile(vaultPath, []byte("corrupted-bytes"), 0o600); err != nil {
		t.Fatalf("corrupt primary: %v", err)
	}
	rec3, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("expected Open to recover corrupted primary from backup: %v", err)
	}
	defer rec3.Close()
	if got3, err := rec3.GetServerInternal(srv.ID); err != nil || got3.Password != "pw1" {
		t.Fatalf("corrupted primary recovery mismatch: %+v err=%v", got3, err)
	}
	_ = rec3.Close()

	// Case 4: Primary missing and backup corrupted must return error (never silently wipe).
	badDir := testTempDir(t)
	badVault := filepath.Join(badDir, "vault.gsv")
	if err := os.WriteFile(vaultBackupPath(badVault), []byte("bad-bak"), 0o600); err != nil {
		t.Fatalf("write bad bak: %v", err)
	}
	if _, err := Open(badVault, nil); err == nil {
		t.Fatal("expected error when primary is missing and backup is corrupted")
	}
}

type threadSafeFailingProtector struct {
	mu          sync.Mutex
	failProtect bool
	calls       int
}

func (f *threadSafeFailingProtector) setFail(v bool) {
	f.mu.Lock()
	f.failProtect = v
	f.mu.Unlock()
}

func (f *threadSafeFailingProtector) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *threadSafeFailingProtector) Protect(p []byte) ([]byte, error) {
	f.mu.Lock()
	f.calls++
	fail := f.failProtect
	f.mu.Unlock()
	if fail {
		return nil, os.ErrPermission
	}
	return append([]byte(nil), p...), nil
}
func (f *threadSafeFailingProtector) Unprotect(c []byte) ([]byte, error) {
	return append([]byte(nil), c...), nil
}
func (f *threadSafeFailingProtector) EngineName() string   { return "ts-mock" }
func (f *threadSafeFailingProtector) IsMachineBound() bool { return false }
func (f *threadSafeFailingProtector) IsUserBound() bool    { return false }

func TestVaultFlushRetryBackoffAndClosedRejection(t *testing.T) {
	fp := &threadSafeFailingProtector{}
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	store, err := Open(vaultPath, fp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	// Speed up flush & retry delays for deterministic testing.
	store.mu.Lock()
	store.flushDelay = 15 * time.Millisecond
	store.maxRetryDelay = 40 * time.Millisecond
	store.mu.Unlock()

	// Force initial debounced flush to fail and verify it reschedules and eventually persists on recovery.
	fp.setFail(true)
	callsBefore := fp.callCount()
	if _, err := store.RecordCommand("srv-1", "Node", "sess-1", "uname -a"); err != nil {
		t.Fatalf("RecordCommand failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fp.callCount() >= callsBefore+2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if fp.callCount() < callsBefore+2 {
		t.Fatalf("expected debounced flush to retry after write failure, calls=%d", fp.callCount()-callsBefore)
	}

	// Allow disk write to succeed and wait for retry timer to clear dirty flag.
	fp.setFail(false)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		store.mu.RLock()
		dirty := store.dirty
		failures := store.flushFailures
		store.mu.RUnlock()
		if !dirty && failures == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	store.mu.RLock()
	stillDirty := store.dirty
	store.mu.RUnlock()
	if stillDirty {
		t.Fatal("expected retried debounced flush to persist and clear dirty flag")
	}

	// Verify stale timer #1 waiting on s.mu cannot clobber newer timer #2.
	store.mu.Lock()
	store.flushDelay = 20 * time.Millisecond
	store.startFlushTimerLocked(10 * time.Millisecond) // T1 fires while we hold s.mu
	time.Sleep(30 * time.Millisecond)                  // ensure T1 callback is spawned and blocked on s.mu
	store.flushTimer = nil                             // simulate Flush/saveLocked clearing T1
	store.dirty = true
	store.startFlushTimerLocked(500 * time.Millisecond) // T2 armed
	t2 := store.flushTimer
	store.mu.Unlock()

	time.Sleep(40 * time.Millisecond) // let T1 acquire s.mu and exit cleanly
	store.mu.RLock()
	curTimer := store.flushTimer
	curDirty := store.dirty
	store.mu.RUnlock()
	if curTimer != t2 || !curDirty {
		t.Fatalf("stale timer T1 clobbered T2 or flushed prematurely: sameTimer=%v dirty=%v", curTimer == t2, curDirty)
	}

	// Verify Close() is idempotent and rejects all subsequent mutations & saves.
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("second Close should be idempotent, got %v", err)
	}
	if err := store.Flush(); !errors.Is(err, errVaultClosed) {
		t.Fatalf("expected errVaultClosed on Flush after Close, got %v", err)
	}
	if _, err := store.SaveServer(models.ServerSaveRequest{Name: "PostClose", Host: "10.0.0.9"}); !errors.Is(err, errVaultClosed) {
		t.Fatalf("expected errVaultClosed on SaveServer after Close, got %v", err)
	}
	if err := store.SetPassword("", "should-not-set"); !errors.Is(err, errVaultClosed) {
		t.Fatalf("expected errVaultClosed on SetPassword after Close, got %v", err)
	}
	if _, err := store.RecordCommand("srv-1", "Node", "sess-1", "ls"); !errors.Is(err, errVaultClosed) {
		t.Fatalf("expected errVaultClosed on RecordCommand after Close, got %v", err)
	}
	if _, err := store.SaveShortcut(models.CommandShortcut{Command: "uptime"}); !errors.Is(err, errVaultClosed) {
		t.Fatalf("expected errVaultClosed on SaveShortcut after Close, got %v", err)
	}
	if _, err := store.SaveTemplate(models.BuiltinTemplate{Name: "T", Command: "echo 1"}); !errors.Is(err, errVaultClosed) {
		t.Fatalf("expected errVaultClosed on SaveTemplate after Close, got %v", err)
	}
	if _, err := store.ExportSyncBundle("PC"); !errors.Is(err, errVaultClosed) {
		t.Fatalf("expected errVaultClosed on ExportSyncBundle after Close, got %v", err)
	}
	if store.pwKey != nil || store.pwSalt != nil {
		t.Fatal("expected pwKey/pwSalt to remain nil after Close")
	}
}

func TestVaultTailAppendHistoryOrderingEvictionAndGetShortcut(t *testing.T) {
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	store, err := Open(vaultPath, nil)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	// Configure MaxHistoryEntries=100 (minimum allowed by SaveSettings).
	cfg := store.GetSettings()
	cfg.MaxHistoryEntries = 100
	if _, err := store.SaveSettings(cfg); err != nil {
		t.Fatalf("SaveSettings failed: %v", err)
	}

	for i := 1; i <= 115; i++ {
		if _, err := store.RecordCommand("srv-a", "A", "s1", "cmd-"+string(rune('0'+i%10))+"-"+time.Duration(i).String()); err != nil {
			t.Fatalf("RecordCommand %d failed: %v", i, err)
		}
	}
	all := store.ListHistory("srv-a", 200)
	if len(all) != 100 {
		t.Fatalf("expected history capped at 100, got %d", len(all))
	}
	// ListHistory must return newest-first: #115 first, #16 last (#1..#15 evicted).
	if all[0].Command != "cmd-5-115ns" || all[99].Command != "cmd-6-16ns" {
		t.Fatalf("unexpected newest-first ordering after tail-append cap: first=%q last=%q", all[0].Command, all[99].Command)
	}

	// Direct GetShortcut lookup finds saved shortcut without scanning ListShortcuts.
	sc, err := store.SaveShortcut(models.CommandShortcut{Name: "Ping", Command: "ping -c 1 1.1.1.1"})
	if err != nil {
		t.Fatalf("SaveShortcut failed: %v", err)
	}
	got, ok := store.GetShortcut(sc.ID)
	if !ok || got.Command != "ping -c 1 1.1.1.1" {
		t.Fatalf("GetShortcut failed: ok=%v got=%+v", ok, got)
	}
	if _, ok := store.GetShortcut("does-not-exist"); ok {
		t.Fatal("expected GetShortcut to return false for unknown ID")
	}

	// Legacy newest-first vault history is migrated to tail-append order by normalizeVault.
	tOld := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	legacy := models.VaultData{
		Version: 5,
		History: []models.CommandRecord{
			{ID: "new", Command: "newest", ExecutedAt: tNew},
			{ID: "old", Command: "oldest", ExecutedAt: tOld},
		},
	}
	normalizeVault(&legacy)
	if legacy.History[0].ID != "old" || legacy.History[1].ID != "new" {
		t.Fatalf("expected legacy newest-first history migrated to chronological tail-append order, got %+v", legacy.History)
	}
}

func TestSSHKeySequentialDefaultNamingRenameRollbackAndSync(t *testing.T) {
	fp := &failingProtector{}
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	store, err := Open(vaultPath, fp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	// 1. Unnamed GenerateSSHKey uses sequential "ed25519", "ed25519-2" with zero 1001SSH timestamp clutter.
	k1, err := store.GenerateSSHKey("", "ed25519", "", "")
	if err != nil {
		t.Fatalf("GenerateSSHKey #1 failed: %v", err)
	}
	if k1.Name != "ed25519" || k1.Comment != "" {
		t.Fatalf("expected clean 'ed25519' with empty comment, got name=%q comment=%q", k1.Name, k1.Comment)
	}

	k2, err := store.GenerateSSHKey("   ", "ed25519", "", "")
	if err != nil {
		t.Fatalf("GenerateSSHKey #2 failed: %v", err)
	}
	if k2.Name != "ed25519-2" {
		t.Fatalf("expected 'ed25519-2', got %q", k2.Name)
	}

	// Case-insensitive collision check: rename k1 -> "ED25519", then unnamed ImportSSHKey -> "ed25519-3".
	renamedUpper, err := store.RenameSSHKey(k1.ID, "ED25519")
	if err != nil || renamedUpper.Name != "ED25519" {
		t.Fatalf("RenameSSHKey to ED25519 failed: meta=%+v err=%v", renamedUpper, err)
	}
	rawPEM, _, err := sshkey.GenerateKeyPair("ed25519", "", "")
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	k3, err := store.ImportSSHKey("", rawPEM, "", "")
	if err != nil {
		t.Fatalf("ImportSSHKey unnamed failed: %v", err)
	}
	if k3.Name != "ed25519-3" {
		t.Fatalf("expected 'ed25519-3' with case-insensitive collision check, got %q", k3.Name)
	}

	// Imported key with file-derived name (e.g. id_ed25519_vps2) can be renamed cleanly,
	// stripping \x00/\r/\n, capping at 128 runes, and preserving accurate UsageCount.
	vpsPEM, vpsParsed, err := sshkey.GenerateKeyPair("ed25519", "", "")
	if err != nil {
		t.Fatalf("GenerateKeyPair vps failed: %v", err)
	}
	importedVPS, err := store.ImportSSHKey("id_ed25519_vps2", vpsPEM, "", "")
	if err != nil {
		t.Fatalf("ImportSSHKey vps2 failed: %v", err)
	}
	if _, err := store.SaveServer(models.ServerSaveRequest{
		Name: "MainSrv", Host: "10.0.0.10", Username: "root", AuthType: models.AuthKey, SSHKeyID: importedVPS.ID,
		JumpHost: models.JumpSaveReq{Mode: models.JumpCustom, Host: "10.0.0.254", Port: 22, Username: "jump", AuthType: models.AuthKey, SSHKeyID: importedVPS.ID},
	}); err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}

	// Bound key (even with 2 server references) MUST be locked against RenameSSHKey and DeleteSSHKey.
	if _, err := store.RenameSSHKey(importedVPS.ID, "ShouldBeLocked"); err == nil || !strings.Contains(err.Error(), "已锁定") {
		t.Fatalf("expected bound key RenameSSHKey rejection, got %v", err)
	}
	if err := store.DeleteSSHKey(importedVPS.ID); err == nil || !strings.Contains(err.Error(), "已锁定") {
		t.Fatalf("expected bound key DeleteSSHKey rejection, got %v", err)
	}

	// Unbound key can be renamed cleanly (stripping \x00/\r/\n, capping at 128 runes).
	renamedVPS, err := store.RenameSSHKey(k3.ID, "  香港生产机\r\n\x00  ")
	if err != nil {
		t.Fatalf("RenameSSHKey failed: %v", err)
	}
	if renamedVPS.Name != "香港生产机" || renamedVPS.UsageCount != 0 {
		t.Fatalf("expected Name='香港生产机' and UsageCount=0, got %+v", renamedVPS)
	}

	// Cap at 128 runes.
	longRunes := make([]rune, 150)
	for i := range longRunes {
		longRunes[i] = '甲'
	}
	cappedMeta, err := store.RenameSSHKey(k3.ID, string(longRunes))
	if err != nil {
		t.Fatalf("RenameSSHKey long name failed: %v", err)
	}
	if len([]rune(cappedMeta.Name)) != 128 {
		t.Fatalf("expected name capped at 128 runes, got %d", len([]rune(cappedMeta.Name)))
	}
	if _, err := store.RenameSSHKey(k3.ID, "Tokyo-VPS"); err != nil {
		t.Fatalf("RenameSSHKey restore name failed: %v", err)
	}

	// Reject empty / control-only names and unknown IDs.
	for _, bad := range []string{"", "   ", "\r\n\x00"} {
		if _, err := store.RenameSSHKey(k3.ID, bad); err == nil || err.Error() != "密钥名称不能为空" {
			t.Fatalf("expected empty key name error for %q, got %v", bad, err)
		}
	}
	if _, err := store.RenameSSHKey("missing-key-id", "Valid"); err == nil {
		t.Fatal("expected error for missing key ID")
	}

	// Rollback on saveLocked() failure.
	fp.failProtect = true
	if _, err := store.RenameSSHKey(k3.ID, "ShouldRollback"); err == nil {
		t.Fatal("expected RenameSSHKey to fail when protector fails")
	}
	fp.failProtect = false
	gotInternal, err := store.GetSSHKeyInternal(k3.ID)
	if err != nil || gotInternal.Name != "Tokyo-VPS" {
		t.Fatalf("expected rollback to preserve 'Tokyo-VPS', got %+v err=%v", gotInternal, err)
	}

	// Sync merge updates existing key Name and increments KeysUpdated.
	sum, err := store.ImportSyncBundle(models.SyncBundle{
		SchemaVersion:  1,
		SourcePlatform: "ios",
		SourceDevice:   "iPhone",
		SSHKeys: []models.SSHKeyRecord{{
			ID:            "ios-key-id",
			Name:          "Tokyo-VPS-Synced",
			KeyType:       vpsParsed.KeyType,
			Fingerprint:   vpsParsed.Fingerprint,
			PublicKey:     vpsParsed.PublicKey,
			PrivateKeyPEM: vpsPEM,
		}},
	}, "merge")
	if err != nil {
		t.Fatalf("ImportSyncBundle merge failed: %v", err)
	}
	if sum.KeysUpdated != 1 || sum.KeysAdded != 0 {
		t.Fatalf("expected KeysUpdated=1 KeysAdded=0, got %+v", sum)
	}
	if syncedKey, err := store.GetSSHKeyInternal(importedVPS.ID); err != nil || syncedKey.Name != "Tokyo-VPS-Synced" {
		t.Fatalf("expected synced Name 'Tokyo-VPS-Synced', got %+v err=%v", syncedKey, err)
	}

	// Reject RenameSSHKey while vault is locked or closed.
	if err := store.SetPassword("", "pw-lock"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	if err := store.Lock(); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	if _, err := store.RenameSSHKey(importedVPS.ID, "LockedRename"); !errors.Is(err, errVaultLocked) {
		t.Fatalf("expected errVaultLocked while locked, got %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := store.RenameSSHKey(importedVPS.ID, "ClosedRename"); !errors.Is(err, errVaultClosed) {
		t.Fatalf("expected errVaultClosed after Close, got %v", err)
	}
}

func TestSSHKeySequentialNamingRenameRollbackAndSyncMerge(t *testing.T) {
	fp := &failingProtector{}
	vaultPath := filepath.Join(testTempDir(t), "vault.gsv")
	store, err := Open(vaultPath, fp)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	// 1. Sequential default naming for GenerateSSHKey & ImportSSHKey (zero "1001SSH-" prefix)
	k1, err := store.GenerateSSHKey("", "ed25519", "", "")
	if err != nil {
		t.Fatalf("GenerateSSHKey #1 failed: %v", err)
	}
	if k1.Name != "ed25519" || k1.Comment != "" {
		t.Fatalf("expected clean sequential name 'ed25519' and empty comment, got name=%q comment=%q", k1.Name, k1.Comment)
	}

	pem2, _, err := sshkey.GenerateKeyPair("ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := store.ImportSSHKey("  \r\n\x00  ", pem2, "", "")
	if err != nil {
		t.Fatalf("ImportSSHKey #2 failed: %v", err)
	}
	if k2.Name != "ed25519-2" {
		t.Fatalf("expected sequential fallback 'ed25519-2' on blank import, got %q", k2.Name)
	}

	k3, err := store.GenerateSSHKey("", "ed25519", "", "")
	if err != nil || k3.Name != "ed25519-3" {
		t.Fatalf("expected 'ed25519-3', got %+v (err=%v)", k3, err)
	}

	r1, err := store.GenerateSSHKey("", "rsa2048", "", "")
	if err != nil || r1.Name != "rsa" {
		t.Fatalf("expected 'rsa', got %+v (err=%v)", r1, err)
	}
	r2, err := store.GenerateSSHKey("", "rsa2048", "", "")
	if err != nil || r2.Name != "rsa-2" {
		t.Fatalf("expected 'rsa-2', got %+v (err=%v)", r2, err)
	}

	// Bind k2 to a server so UsageCount is 1 and k2 is locked against rename & delete
	srv2, err := store.SaveServer(models.ServerSaveRequest{
		Name: "VPS-2", Host: "10.0.0.2", Username: "root", AuthType: models.AuthKey, SSHKeyID: k2.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RenameSSHKey(k2.ID, "LockedRename"); err == nil || !strings.Contains(err.Error(), "已锁定") {
		t.Fatalf("expected locked key RenameSSHKey rejection, got %v", err)
	}
	if err := store.DeleteSSHKey(k2.ID); err == nil || !strings.Contains(err.Error(), "已锁定") {
		t.Fatalf("expected locked key DeleteSSHKey rejection, got %v", err)
	}

	// RestoreServerPasswordAuth rejects empty / newline passwords & missing server IDs.
	if err := store.RestoreServerPasswordAuth(srv2.ID, k2.ID, ""); err == nil {
		t.Fatal("expected empty password error")
	}
	if err := store.RestoreServerPasswordAuth(srv2.ID, k2.ID, "bad\npass"); err == nil {
		t.Fatal("expected newline password error")
	}
	if err := store.RestoreServerPasswordAuth("missing-srv", k2.ID, "NewPass!123"); err == nil {
		t.Fatal("expected missing server error")
	}

	// RestoreServerPasswordAuth switches server to AuthPassword, clears SSHKeyID, and unlocks k2.
	if err := store.RestoreServerPasswordAuth(srv2.ID, k2.ID, "NewPass!123"); err != nil {
		t.Fatalf("RestoreServerPasswordAuth failed: %v", err)
	}
	srvAfter, err := store.GetServerInternal(srv2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if srvAfter.AuthType != models.AuthPassword || srvAfter.Password != "NewPass!123" || srvAfter.SSHKeyID != "" {
		t.Fatalf("expected password auth after restore, got %+v", srvAfter)
	}
	if _, err := store.RenameSSHKey(k2.ID, "UnlockedAfterRestore"); err != nil {
		t.Fatalf("expected k2 to be unlocked after RestoreServerPasswordAuth, got %v", err)
	}

	// Delete srv2 before remaining tests.
	if err := store.DeleteServer(srv2.ID); err != nil {
		t.Fatal(err)
	}

	// 2. RenameSSHKey validation (control chars, empty, 128-rune cap, missing ID)
	if _, err := store.RenameSSHKey(k2.ID, " \r\n\x00\t "); err == nil || !strings.Contains(err.Error(), "密钥名称不能为空") {
		t.Fatalf("expected empty/control-char rename rejection, got %v", err)
	}
	if _, err := store.RenameSSHKey("missing-id", "Valid"); err == nil {
		t.Fatal("expected missing key ID error")
	}

	longName := strings.Repeat("密", 150)
	renamedLong, err := store.RenameSSHKey(k2.ID, "  \x00"+longName+"\r\n ")
	if err != nil {
		t.Fatalf("RenameSSHKey 128-rune cap failed: %v", err)
	}
	if len([]rune(renamedLong.Name)) != 128 || renamedLong.UsageCount != 0 {
		t.Fatalf("expected 128 runes and UsageCount=0, got runes=%d usage=%d", len([]rune(renamedLong.Name)), renamedLong.UsageCount)
	}

	renamed, err := store.RenameSSHKey(k2.ID, "香港主力节点")
	if err != nil || renamed.Name != "香港主力节点" {
		t.Fatalf("RenameSSHKey failed: %+v err=%v", renamed, err)
	}

	// 3. Rollback on saveLocked() failure
	fp.failProtect = true
	if _, err := store.RenameSSHKey(k2.ID, "ShouldRollback"); err == nil {
		t.Fatal("expected RenameSSHKey error when saveLocked fails")
	}
	fp.failProtect = false
	recAfterRb, err := store.GetSSHKeyInternal(k2.ID)
	if err != nil || recAfterRb.Name != "香港主力节点" {
		t.Fatalf("expected RAM rollback to '香港主力节点', got %+v err=%v", recAfterRb, err)
	}

	// 4. Reject RenameSSHKey while vault is locked
	if err := store.LockBiometric(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RenameSSHKey(k2.ID, "WhileLocked"); err == nil {
		t.Fatal("expected RenameSSHKey error while vault locked")
	}
	if err := store.Unlock(""); err != nil {
		t.Fatal(err)
	}

	// 5. Sync merge updates Name and increments sum.KeysUpdated
	peerStore, err := Open(filepath.Join(testTempDir(t), "peer.gsv"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer peerStore.Close()
	if _, err := peerStore.ImportSSHKey("id_ed25519_vps2", pem2, "", ""); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.ExportSyncBundle("Device-A")
	if err != nil {
		t.Fatal(err)
	}
	sum, err := peerStore.ImportSyncBundle(bundle, "merge")
	if err != nil {
		t.Fatalf("ImportSyncBundle merge failed: %v", err)
	}
	if sum.KeysUpdated != 1 {
		t.Fatalf("expected KeysUpdated=1 when key Name changed via sync, got %+v", sum)
	}
	foundUpdated := false
	for _, pk := range peerStore.ListSSHKeys() {
		if pk.Fingerprint == k2.Fingerprint && pk.Name == "香港主力节点" {
			foundUpdated = true
		}
	}
	if !foundUpdated {
		t.Fatalf("expected peer vault key name updated to '香港主力节点', got %+v", peerStore.ListSSHKeys())
	}
}

func TestDeleteServerAutoUnbindsSSHKeys(t *testing.T) {
	store, err := Open(filepath.Join(testTempDir(t), "unbind_test.gsv"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	usageOf := func(keyID string) int {
		for _, k := range store.ListSSHKeys() {
			if k.ID == keyID {
				return k.UsageCount
			}
		}
		return -1
	}

	// 1. Direct AuthKey & AuthBoth bindings unbind cleanly on DeleteServer.
	for _, auth := range []models.AuthType{models.AuthKey, models.AuthBoth} {
		k, err := store.GenerateSSHKey("direct-"+string(auth), "ed25519", "", "")
		if err != nil {
			t.Fatal(err)
		}
		srv, err := store.SaveServer(models.ServerSaveRequest{
			Name:     "srv-" + string(auth),
			Host:     "10.0.1.10",
			Username: "root",
			AuthType: auth,
			Password: "pw",
			SSHKeyID: k.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := usageOf(k.ID); got != 1 {
			t.Fatalf("expected UsageCount=1 for %s, got %d", auth, got)
		}
		if _, err := store.RenameSSHKey(k.ID, "blocked"); err == nil || !strings.Contains(err.Error(), "已锁定") {
			t.Fatalf("expected RenameSSHKey locked for %s, got %v", auth, err)
		}
		if err := store.DeleteSSHKey(k.ID); err == nil || !strings.Contains(err.Error(), "已锁定") {
			t.Fatalf("expected DeleteSSHKey locked for %s, got %v", auth, err)
		}
		if err := store.DeleteServer(srv.ID); err != nil {
			t.Fatalf("DeleteServer failed for %s: %v", auth, err)
		}
		if got := usageOf(k.ID); got != 0 {
			t.Fatalf("expected UsageCount=0 after DeleteServer for %s, got %d", auth, got)
		}
		if _, err := store.RenameSSHKey(k.ID, "renamed-"+string(auth)); err != nil {
			t.Fatalf("RenameSSHKey after DeleteServer failed for %s: %v", auth, err)
		}
		if err := store.DeleteSSHKey(k.ID); err != nil {
			t.Fatalf("DeleteSSHKey after DeleteServer failed for %s: %v", auth, err)
		}
	}

	// 2. Custom jump-host binding unbinds cleanly on DeleteServer.
	kJump, err := store.GenerateSSHKey("jump-custom", "ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	srvJump, err := store.SaveServer(models.ServerSaveRequest{
		Name:     "target-with-custom-jump",
		Host:     "10.0.2.10",
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
		JumpHost: models.JumpSaveReq{
			Mode:     models.JumpCustom,
			Host:     "10.0.2.1",
			Username: "jump",
			AuthType: models.AuthKey,
			SSHKeyID: kJump.ID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := usageOf(kJump.ID); got != 1 {
		t.Fatalf("expected jump key UsageCount=1, got %d", got)
	}
	if err := store.DeleteServer(srvJump.ID); err != nil {
		t.Fatal(err)
	}
	if got := usageOf(kJump.ID); got != 0 {
		t.Fatalf("expected jump key UsageCount=0 after DeleteServer, got %d", got)
	}
	if err := store.DeleteSSHKey(kJump.ID); err != nil {
		t.Fatalf("expected DeleteSSHKey to succeed after deleting custom jump server, got %v", err)
	}

	// 3. Shared key across 2 servers + sibling JumpServer reference: deleting each server decrements UsageCount to 0.
	kShared, err := store.GenerateSSHKey("shared-key", "ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	srvA, err := store.SaveServer(models.ServerSaveRequest{
		Name: "srv-A", Host: "10.0.3.1", Username: "root", AuthType: models.AuthKey, SSHKeyID: kShared.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	srvB, err := store.SaveServer(models.ServerSaveRequest{
		Name:     "srv-B",
		Host:     "10.0.3.2",
		Username: "root",
		AuthType: models.AuthKey,
		SSHKeyID: kShared.ID,
		JumpHost: models.JumpSaveReq{Mode: models.JumpServer, ServerID: srvA.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := usageOf(kShared.ID); got != 2 {
		t.Fatalf("expected shared UsageCount=2, got %d", got)
	}
	if err := store.DeleteServer(srvA.ID); err != nil {
		t.Fatal(err)
	}
	if got := usageOf(kShared.ID); got != 1 {
		t.Fatalf("expected shared UsageCount=1 after deleting srvA, got %d", got)
	}
	srvBAfter, err := store.GetServerInternal(srvB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if srvBAfter.JumpHost.Mode != models.JumpNone || srvBAfter.JumpHost.ServerID != "" {
		t.Fatalf("expected srvB JumpHost reset to none after deleting srvA, got %+v", srvBAfter.JumpHost)
	}
	if err := store.DeleteSSHKey(kShared.ID); err == nil || !strings.Contains(err.Error(), "已锁定") {
		t.Fatalf("expected shared key still locked while srvB bound, got %v", err)
	}
	if err := store.DeleteServer(srvB.ID); err != nil {
		t.Fatal(err)
	}
	if got := usageOf(kShared.ID); got != 0 {
		t.Fatalf("expected shared UsageCount=0 after deleting srvB, got %d", got)
	}
	if err := store.DeleteSSHKey(kShared.ID); err != nil {
		t.Fatalf("expected DeleteSSHKey to succeed after all bound servers deleted, got %v", err)
	}
}
