package engine

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
)

func testTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		for i := 0; i < 25; i++ {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return dir
}

func newTestDeviceKeyHex(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func callRPC[T any](t *testing.T, eng *Engine, method, payload string) T {
	t.Helper()
	raw := eng.CallJSON(method, payload)
	var env struct {
		OK    bool            `json:"ok"`
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("CallJSON(%s) invalid json %q: %v", method, raw, err)
	}
	if !env.OK {
		t.Fatalf("CallJSON(%s) returned error: %s", method, env.Error)
	}
	var out T
	if err := json.Unmarshal(env.Data, &out); err != nil {
		t.Fatalf("CallJSON(%s) decode data %s failed: %v", method, string(env.Data), err)
	}
	return out
}

func TestCoreEngineVaultLifecycleLockUnlockResetAndBiometricLock(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "Library", "Application Support", "1001SSH")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)

	initRaw := eng.InitSimple(dataDir, tempDir, "Test-iPhone-16", "", keyHex, "")
	var initResp struct {
		OK    bool                  `json:"ok"`
		Data  models.VaultLockState `json:"data"`
		Error string                `json:"error"`
	}
	if err := json.Unmarshal([]byte(initRaw), &initResp); err != nil || !initResp.OK {
		t.Fatalf("Init failed: %s (err=%v)", initRaw, err)
	}
	if gotVer := eng.getAppVersion(); gotVer != defaultAppVersion {
		t.Fatalf("expected default getAppVersion() == %s, got %q", defaultAppVersion, gotVer)
	}
	if initResp.Data.Locked || initResp.Data.HasPassword {
		t.Fatalf("expected fresh vault unlocked without password, got %+v", initResp.Data)
	}

	// Save a server and generate an Ed25519 SSH key
	srv := callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"Prod-Edge","group":"HK","host":"198.51.100.10","port":2222,
		"username":"ubuntu","authType":"password","password":"edge-secret"
	}`)
	if srv.ID == "" || !srv.HasPassword {
		t.Fatalf("unexpected saved server: %+v", srv)
	}

	keyMeta := callRPC[models.SSHKeyMeta](t, eng, "generateSSHKey", `{
		"name":"iPhone-Key","algorithm":"ed25519","passphrase":"","comment":"ios@test"
	}`)
	if keyMeta.ID == "" || !strings.HasPrefix(keyMeta.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected generated key: %+v", keyMeta)
	}

	// 1) Biometric-only (zero-password) lock & unlock roundtrip
	_ = callRPC[bool](t, eng, "lockVault", `{}`)
	lockSt := callRPC[models.VaultLockState](t, eng, "getVaultLockState", `{}`)
	if !lockSt.Locked || lockSt.HasPassword {
		t.Fatalf("expected biometric lock state locked=true hasPassword=false, got %+v", lockSt)
	}
	// Verify vault:locked event was queued
	evJSON := eng.WaitEvents(0, 16)
	if !strings.Contains(evJSON, `"vault:locked"`) {
		t.Fatalf("expected vault:locked event, got %s", evJSON)
	}
	// Unlock Mode 0x01 with empty password after biometric check
	_ = callRPC[bool](t, eng, "unlockVault", `{"password":""}`)
	serversAfterBio := callRPC[[]models.ServerView](t, eng, "listServers", `{}`)
	if len(serversAfterBio) != 1 || serversAfterBio[0].ID != srv.ID {
		t.Fatalf("expected 1 server after biometric unlock, got %+v", serversAfterBio)
	}

	// 2) Master Password set -> lock -> reject wrong password -> unlock -> resetVaultWithBackup
	_ = callRPC[bool](t, eng, "setVaultPassword", `{"currentPassword":"","newPassword":"master-pw-999"}`)
	_ = callRPC[bool](t, eng, "lockVault", `{}`)

	wrongRaw := eng.CallJSON("unlockVault", `{"password":"wrong"}`)
	if strings.Contains(wrongRaw, `"ok":true`) {
		t.Fatalf("expected wrong password rejection, got %s", wrongRaw)
	}

	_ = callRPC[bool](t, eng, "unlockVault", `{"password":"master-pw-999"}`)
	unlockedRelay := callRPC[models.SyncRelayStatus](t, eng, "unlockOfficialSyncRelay", `{"code":"1001xxbox"}`)
	if unlockedRelay.Mode != "default" || !unlockedRelay.OfficialUnlocked {
		t.Fatalf("expected unlockOfficialSyncRelay -> default/true, got %+v", unlockedRelay)
	}
	_ = callRPC[bool](t, eng, "lockVault", `{}`)

	// Reset locked vault with backup
	backupPath := callRPC[string](t, eng, "resetVaultWithBackup", `{}`)
	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("expected backup file at %s: %v", backupPath, err)
	}
	afterResetSt := callRPC[models.VaultLockState](t, eng, "getVaultLockState", `{}`)
	if afterResetSt.Locked || afterResetSt.HasPassword {
		t.Fatalf("expected clean unlocked vault after reset, got %+v", afterResetSt)
	}
	afterResetOv := callRPC[models.SyncOverview](t, eng, "getSyncOverview", `{}`)
	if afterResetOv.Relay.Mode != "disabled" || afterResetOv.Relay.OfficialUnlocked {
		t.Fatalf("expected official relay reset back to disabled after vault reset, got %+v", afterResetOv.Relay)
	}
	if got := callRPC[[]models.ServerView](t, eng, "listServers", `{}`); len(got) != 0 {
		t.Fatalf("expected 0 servers after reset, got %d", len(got))
	}
}

func TestCoreEngineSyncOverviewShortcutsAutocompleteAndSSHCache(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "My-iPad-Pro", "2.1.0", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}

	// Out-of-the-box sync overview must be disabled with zero network traffic, and unlockOfficialSyncRelay enables default
	ov := callRPC[models.SyncOverview](t, eng, "getSyncOverview", `{}`)
	if ov.LocalDeviceID == "" || ov.LocalDeviceLabel != "My-iPad-Pro" || ov.Relay.Mode != "disabled" || ov.Relay.OfficialUnlocked {
		t.Fatalf("unexpected initial sync overview: %+v", ov)
	}
	if inbox := callRPC[[]models.SyncInboxItem](t, eng, "listSyncInbox", `{}`); len(inbox) != 0 {
		t.Fatalf("expected empty inbox when disabled, got %+v", inbox)
	}
	_ = callRPC[bool](t, eng, "startWatchSyncInbox", `{}`)
	disabledPing := eng.CallJSON("testSyncRelay", `{"rawUri":""}`)
	if !strings.Contains(disabledPing, `"ok":false`) || !strings.Contains(disabledPing, "未配置同步中继") {
		t.Fatalf("expected testSyncRelay(empty) to fail with 未配置同步中继 when disabled, got %s", disabledPing)
	}
	wrongUnlock := eng.CallJSON("unlockOfficialSyncRelay", `{"code":"wrong-pass"}`)
	if !strings.Contains(wrongUnlock, `"ok":false`) || !strings.Contains(wrongUnlock, "口令错误") {
		t.Fatalf("expected wrong unlock code to return 口令错误, got %s", wrongUnlock)
	}
	unlockedSt := callRPC[models.SyncRelayStatus](t, eng, "unlockOfficialSyncRelay", `{"code":"1001xxbox"}`)
	if unlockedSt.Mode != "default" || !unlockedSt.OfficialUnlocked {
		t.Fatalf("expected unlockOfficialSyncRelay -> default/true, got %+v", unlockedSt)
	}
	ovUnlocked := callRPC[models.SyncOverview](t, eng, "getSyncOverview", `{}`)
	if ovUnlocked.Relay.Mode != "default" || !ovUnlocked.Relay.OfficialUnlocked {
		t.Fatalf("unexpected unlocked sync overview: %+v", ovUnlocked)
	}
	ovBytes, _ := json.Marshal(ovUnlocked)
	if bytes.Contains(ovBytes, []byte("#k=")) {
		t.Fatal("CRITICAL: getSyncOverview leaked relay secret!")
	}

	_ = callRPC[bool](t, eng, "setSyncDeviceLabel", `{"label":"Ops-iPhone"}`)
	ov2 := callRPC[models.SyncOverview](t, eng, "getSyncOverview", `{}`)
	if ov2.LocalDeviceLabel != "Ops-iPhone" {
		t.Fatalf("expected updated device label Ops-iPhone, got %q", ov2.LocalDeviceLabel)
	}

	// Shortcuts (including Swift empty createdAt/updatedAt strings), templates, settings, autocomplete, and known_hosts cache
	sc := callRPC[models.CommandShortcut](t, eng, "saveShortcut", `{"id":"","name":"Disk","command":"df -h","createdAt":"","updatedAt":""}`)
	if sc.ID == "" {
		t.Fatal("expected shortcut ID")
	}
	_ = callRPC[bool](t, eng, "deleteShortcut", `{"id":"`+sc.ID+`"}`)

	presets := callRPC[models.PresetLoadResult](t, eng, "loadPresetTemplates", `{}`)
	if len(presets.Templates) == 0 {
		t.Fatal("expected builtin templates")
	}

	comps := callRPC[[]models.CompletionItem](t, eng, "suggestCommands", `{"input":"dock","serverId":"","sessionId":""}`)
	if len(comps) == 0 {
		t.Fatal("expected autocomplete suggestions for 'dock'")
	}

	khFile := filepath.Join(dataDir, "ssh", "known_hosts")
	if err := os.WriteFile(khFile, []byte("10.20.30.40 ssh-ed25519 AAAAC3NzaTest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheRaw := eng.CallJSON("getSSHCacheInfo", `{}`)
	if !strings.Contains(cacheRaw, `"entries"`) || !strings.Contains(cacheRaw, `"10.20.30.40:22"`) {
		t.Fatalf("expected entries and hostPort in getSSHCacheInfo: %s", cacheRaw)
	}
	_ = callRPC[map[string]any](t, eng, "clearSSHHostCache", `{"host":"10.20.30.40","port":22}`)
	afterClear := callRPC[map[string]any](t, eng, "getSSHCacheInfo", `{}`)
	if int(afterClear["count"].(float64)) != 0 {
		t.Fatalf("expected count=0 after clearSSHHostCache, got %+v", afterClear)
	}

	// Unknown method returns ok=false cleanly
	unk := eng.CallJSON("nonExistentMethod", `{}`)
	if !strings.Contains(unk, `"ok":false`) {
		t.Fatalf("expected ok=false for unknown method, got %s", unk)
	}
}

func TestEventQueueCoalescesTerminalChunksUpTo32KiBAndPreservesOrdering(t *testing.T) {
	q := newEventQueue()

	// Push 3 small chunks for s1 (10 KiB + 15 KiB + 12 KiB = 37 KiB -> must coalesce into 32 KiB + 5 KiB!)
	c1 := bytes.Repeat([]byte("A"), 10*1024)
	c2 := bytes.Repeat([]byte("B"), 15*1024)
	c3 := bytes.Repeat([]byte("C"), 12*1024)
	q.pushTerminalData("s1", c1)
	q.pushTerminalData("s1", c2)
	q.pushTerminalData("s1", c3)

	// Push a session:status event, then another chunk for s1 (must NOT coalesce across session:status!)
	info := models.SessionInfo{SessionID: "s1", Status: "disconnected"}
	q.pushEnvelope(CoreEventEnvelope{Type: "session:status", Session: &info})
	q.pushTerminalData("s1", []byte("TAIL"))

	rawJSON := q.waitJSON(50, 64)
	var batch []CoreEventEnvelope
	if err := json.Unmarshal([]byte(rawJSON), &batch); err != nil {
		t.Fatalf("unmarshal events failed: %v", err)
	}
	if len(batch) != 4 {
		t.Fatalf("expected 4 batched events (32KiB, 5KiB, session:status, TAIL), got %d", len(batch))
	}
	b0, _ := base64.StdEncoding.DecodeString(batch[0].DataB64)
	b1, _ := base64.StdEncoding.DecodeString(batch[1].DataB64)
	b3, _ := base64.StdEncoding.DecodeString(batch[3].DataB64)
	if len(b0) != 32*1024 || len(b1) != 5*1024 {
		t.Fatalf("unexpected coalesced chunk sizes: %d, %d", len(b0), len(b1))
	}
	wantCombined := append(append(append([]byte(nil), c1...), c2...), c3...)
	if !bytes.Equal(append(b0, b1...), wantCombined) {
		t.Fatal("coalesced payload corrupted bytes!")
	}
	if batch[2].Type != "session:status" || batch[3].Type != "terminal:data" || string(b3) != "TAIL" {
		t.Fatalf("event ordering broken across session:status: %+v", batch)
	}
}

func TestCoreEngineSessionCWDTerminalDataSinkAndDeployPortValidation(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "iPhone-16-Pro", "2.1.0", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}

	// 1. EmitTerminalData fast-path, session:cwd, and autocomplete:dir-ready forwarding contract
	eng.EmitTerminalData("sess-cwd-1", []byte("PROMPT$ "))
	eng.Emit("session:cwd", map[string]string{
		"sessionId": "sess-cwd-1",
		"path":      "/var/www/app",
	})
	eng.Emit("autocomplete:dir-ready", map[string]string{
		"sessionId": "sess-cwd-1",
		"path":      "/var/www/app/logs",
	})
	rawEv := eng.WaitEvents(50, 16)
	var batch []CoreEventEnvelope
	if err := json.Unmarshal([]byte(rawEv), &batch); err != nil {
		t.Fatalf("unmarshal events: %v", err)
	}
	if len(batch) != 3 {
		t.Fatalf("expected 3 events (terminal:data, session:cwd, autocomplete:dir-ready), got %d: %s", len(batch), rawEv)
	}
	if batch[0].Type != "terminal:data" || batch[0].SessionID != "sess-cwd-1" {
		t.Fatalf("unexpected terminal:data envelope: %+v", batch[0])
	}
	if batch[1].Type != "session:cwd" || batch[1].SessionID != "sess-cwd-1" || batch[1].Path != "/var/www/app" {
		t.Fatalf("unexpected session:cwd envelope: %+v", batch[1])
	}
	if batch[2].Type != "autocomplete:dir-ready" || batch[2].SessionID != "sess-cwd-1" || batch[2].Path != "/var/www/app/logs" {
		t.Fatalf("unexpected autocomplete:dir-ready envelope: %+v", batch[2])
	}

	// 2. deploySSHKey accepts { keyId, serverIds, newPort, clearOldKeys } and renameSSHKey + sequential naming
	seqKey1 := callRPC[models.SSHKeyMeta](t, eng, "generateSSHKey", `{"name":"","algorithm":"ed25519","passphrase":"","comment":""}`)
	seqKey2 := callRPC[models.SSHKeyMeta](t, eng, "generateSSHKey", `{"name":"  ","algorithm":"ed25519","passphrase":"","comment":""}`)
	if seqKey1.Name != "ed25519" || seqKey2.Name != "ed25519-2" {
		t.Fatalf("expected sequential key names ed25519 / ed25519-2, got %q / %q", seqKey1.Name, seqKey2.Name)
	}
	renamedKey := callRPC[models.SSHKeyMeta](t, eng, "renameSSHKey", `{"id":"`+seqKey2.ID+`","name":"  主备密钥\r\n "}`)
	if renamedKey.Name != "主备密钥" {
		t.Fatalf("expected renamed key '主备密钥', got %q", renamedKey.Name)
	}
	emptyRenameResp := eng.CallJSON("renameSSHKey", `{"id":"`+seqKey2.ID+`","name":" \r\n\u0000 "}`)
	if !strings.Contains(emptyRenameResp, `"ok":false`) || !strings.Contains(emptyRenameResp, "密钥名称不能为空") {
		t.Fatalf("expected empty renameSSHKey rejection, got %s", emptyRenameResp)
	}

	keyMeta := callRPC[models.SSHKeyMeta](t, eng, "generateSSHKey", `{
		"name":"Deploy-Ed","algorithm":"ed25519","passphrase":"","comment":"ios"
	}`)
	badPortResp := eng.CallJSON("deploySSHKey", `{"keyId":"`+keyMeta.ID+`","serverIds":["s1"],"newPort":99999}`)
	if !strings.Contains(badPortResp, `"ok":false`) || !strings.Contains(badPortResp, "1-65535") {
		t.Fatalf("expected invalid newPort error from deploySSHKey, got %s", badPortResp)
	}
	clearTrueResp := callRPC[[]models.KeyDeployResult](t, eng, "deploySSHKey", `{"keyId":"`+keyMeta.ID+`","serverIds":["missing-srv"],"newPort":0,"clearOldKeys":true}`)
	if len(clearTrueResp) != 1 || clearTrueResp[0].OK {
		t.Fatalf("unexpected deploySSHKey clearOldKeys=true response: %+v", clearTrueResp)
	}
	emptyInboxResp := eng.CallJSON("applyInboxSync", `{"itemId":"   ","importMode":"merge"}`)
	if !strings.Contains(emptyInboxResp, `"ok":false`) || !strings.Contains(emptyInboxResp, "收件箱条目 ID 不能为空") {
		t.Fatalf("expected empty applyInboxSync itemId rejection, got %s", emptyInboxResp)
	}

	// 3. buildSyncPreview must refuse caching plaintext bundles while vault is locked
	_ = callRPC[bool](t, eng, "lockVault", `{}`)
	lockedRenameResp := eng.CallJSON("renameSSHKey", `{"id":"`+seqKey2.ID+`","name":"Blocked"}`)
	if !strings.Contains(lockedRenameResp, `"ok":false`) || !strings.Contains(lockedRenameResp, "保险库已锁定") {
		t.Fatalf("expected renameSSHKey rejected while vault locked, got %s", lockedRenameResp)
	}
	pv := eng.buildSyncPreview(models.SyncBundle{
		SchemaVersion: 1,
		Servers:       []models.ServerConfig{{ID: "s1", Host: "10.0.0.1", Password: "secret"}},
	})
	if pv.PreviewID != "" {
		t.Fatalf("expected buildSyncPreview to reject caching while vault is locked, got %+v", pv)
	}

	// 4. testSyncRelay (even with explicit rawUri) and suggestCommands must be rejected while vault is locked
	lockedTestResp := eng.CallJSON("testSyncRelay", `{"rawUri":"synctool://relay?v=1&u=https%3A%2F%2F127.0.0.1%3A54843&pin=0000000000000000000000000000000000000000000000000000000000000000#k=test"}`)
	if !strings.Contains(lockedTestResp, `"ok":false`) || !strings.Contains(lockedTestResp, "保险库已锁定") {
		t.Fatalf("expected testSyncRelay to reject while vault is locked, got %s", lockedTestResp)
	}
	lockedSuggestResp := eng.CallJSON("suggestCommands", `{"input":"dock","serverId":"","sessionId":""}`)
	if !strings.Contains(lockedSuggestResp, `"ok":false`) || !strings.Contains(lockedSuggestResp, "保险库已锁定") {
		t.Fatalf("expected suggestCommands to reject while vault is locked, got %s", lockedSuggestResp)
	}
}

func TestCoreEngineSuspendedVaultFlushCancelledBgContextAndInboxLockOrdering(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)

	// Uninitialized bgContext() must return an already-cancelled context.
	if err := eng.bgContext().Err(); err == nil {
		t.Fatal("expected uninitialized bgContext() to be cancelled")
	}

	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "iPhone-Suspend-Test", "2.1.0", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}
	if err := eng.bgContext().Err(); err != nil {
		t.Fatalf("expected active bgContext() after Init, got %v", err)
	}

	// Record a debounced command in vault.Store, then immediately suspend -> SetSuspended(true) must flush to disk.
	store, _, err := eng.unlockedDeps()
	if err != nil {
		t.Fatalf("unlockedDeps failed: %v", err)
	}
	if _, recErr := store.RecordCommand("srv-1", "Edge", "sess-1", "kubectl get pods"); recErr != nil {
		t.Fatalf("RecordCommand failed: %v", recErr)
	}
	eng.SetSuspended(true)

	// Re-open vault from disk via fresh engine without closing cleanly first to prove SetSuspended(true) flushed!
	verifyTmpDir := filepath.Join(testTempDir(t), "tmp2")
	engVerify := NewEngine()
	t.Cleanup(engVerify.teardownExisting)
	if raw := engVerify.InitSimple(dataDir, verifyTmpDir, "iPhone-Verify", "2.1.0", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("engVerify.Init failed: %s", raw)
	}
	hist := callRPC[[]models.CommandRecord](t, engVerify, "listCommandHistory", `{"serverId":"srv-1","limit":10}`)
	if len(hist) != 1 || hist[0].Command != "kubectl get pods" {
		t.Fatalf("expected SetSuspended(true) to flush dirty history to disk, got %+v", hist)
	}

	// Fire a burst of sync:inbox_updated events followed immediately by lockVault;
	// verify no sync:inbox event is ever emitted after vault:locked, and teardown waits cleanly.
	eng.SetSuspended(false)
	for i := 0; i < 8; i++ {
		eng.handleSyncEvent("sync:inbox_updated", map[string]any{"itemId": "burst"})
	}
	_ = callRPC[bool](t, eng, "lockVault", `{}`)
	eng.inboxWg.Wait()

	rawEvents := eng.WaitEvents(0, 64)
	var batch []CoreEventEnvelope
	if err := json.Unmarshal([]byte(rawEvents), &batch); err != nil {
		t.Fatalf("unmarshal events: %v", err)
	}
	sawLocked := false
	for _, ev := range batch {
		if ev.Type == "vault:locked" {
			sawLocked = true
		} else if sawLocked && ev.Type == "sync:inbox" {
			t.Fatalf("CRITICAL: sync:inbox event emitted after vault:locked: %+v", batch)
		}
	}
	if !sawLocked {
		t.Fatalf("expected vault:locked in event batch, got %+v", batch)
	}

	eng.teardownExisting()
	if err := eng.bgContext().Err(); err == nil {
		t.Fatal("expected bgContext() to be cancelled after teardownExisting")
	}
	_ = os.RemoveAll(tempDir)
	engVerify.teardownExisting()
	if gotTmp, ok := os.LookupEnv("TMPDIR"); ok && (gotTmp == tempDir || gotTmp == verifyTmpDir) {
		t.Fatalf("expected TMPDIR not to retain torn-down engine dir, got %q", gotTmp)
	}
	if afterTmp := t.TempDir(); afterTmp == "" {
		t.Fatal("expected t.TempDir() to succeed after out-of-order multi-Engine teardown")
	}
}

func TestShortcutFillRejectsMultilineAndExecUsesCRWithoutLF(t *testing.T) {
	fillSingle, err := formatShortcutFillInput("    docker\tps -a\r\n")
	if err != nil {
		t.Fatalf("unexpected error for single-line fill: %v", err)
	}
	if fillSingle != "    docker\tps -a" {
		t.Fatalf("expected leading spaces and tab preserved, got %q", fillSingle)
	}
	if strings.Contains(fillSingle, "\n") || strings.Contains(fillSingle, "\x1b[200~") {
		t.Fatalf("unexpected raw newline or bracketed paste marker in single-line fill: %q", fillSingle)
	}

	stripped, err := formatShortcutFillInput("\x1b[20\x1b[201~1~echo safe")
	if err != nil || stripped != "echo safe" {
		t.Fatalf("expected nested bracketed paste markers stripped, got %q (err=%v)", stripped, err)
	}

	if _, err := formatShortcutFillInput("echo line1\necho line2"); err == nil {
		t.Fatal("expected multi-line raw PTY fill (execute=false) to return error")
	}

	var runner sessionShortcutRunner
	var written []string
	doneCh := make(chan struct{})
	stopCh := make(chan struct{})
	if err := runner.run(doneCh, stopCh, "  echo 1\r\n\techo 2\n", true, func(s string) error {
		written = append(written, s)
		return nil
	}); err != nil {
		t.Fatalf("runner.run(execute=true) failed: %v", err)
	}
	runner.cancelAndWait()
	// Wait briefly if second line goroutine is still completing; cancelAndWait waits if still active,
	// or run a synchronous single-line check plus verify no \n ever written.
	for _, chunk := range written {
		if strings.Contains(chunk, "\n") {
			t.Fatalf("shortcut execution leaked 0x0A LF byte: %q", chunk)
		}
		if !strings.HasSuffix(chunk, "\r") {
			t.Fatalf("expected trailing CR on executed line, got %q", chunk)
		}
	}
}

func TestDeleteServerRPCAutoUnbindsSSHKey(t *testing.T) {
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)

	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	initResp := eng.InitSimple(dataDir, tempDir, "TestNode", defaultAppVersion, "", "yellowdking/1001SSH")
	if !strings.Contains(initResp, `"ok":true`) {
		t.Fatalf("InitSimple failed: %s", initResp)
	}

	key := callRPC[models.SSHKeyMeta](t, eng, "generateSSHKey", `{"name":"rpc-unbind","algorithm":"ed25519","passphrase":"","comment":""}`)
	srv := callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"BoundNode","host":"10.0.10.2","port":22,"username":"root","authType":"key","sshKeyId":"`+key.ID+`"
	}`)

	keysBefore := callRPC[[]models.SSHKeyMeta](t, eng, "listSSHKeys", `{}`)
	if len(keysBefore) != 1 || keysBefore[0].UsageCount != 1 {
		t.Fatalf("expected usageCount=1 before deleteServer, got %+v", keysBefore)
	}

	_ = callRPC[bool](t, eng, "deleteServer", `{"id":"`+srv.ID+`"}`)

	keysAfter := callRPC[[]models.SSHKeyMeta](t, eng, "listSSHKeys", `{}`)
	if len(keysAfter) != 1 || keysAfter[0].UsageCount != 0 {
		t.Fatalf("expected usageCount=0 after deleteServer, got %+v", keysAfter)
	}

	renamed := callRPC[models.SSHKeyMeta](t, eng, "renameSSHKey", `{"id":"`+key.ID+`","name":"rpc-unbind-renamed"}`)
	if renamed.Name != "rpc-unbind-renamed" {
		t.Fatalf("expected renameSSHKey to succeed after deleteServer, got %+v", renamed)
	}
	_ = callRPC[bool](t, eng, "deleteSSHKey", `{"id":"`+key.ID+`"}`)
	keysFinal := callRPC[[]models.SSHKeyMeta](t, eng, "listSSHKeys", `{}`)
	if len(keysFinal) != 0 {
		t.Fatalf("expected key list empty after deleteSSHKey, got %+v", keysFinal)
	}
}

func TestEngineLockDiagWipeVaultSecurityInfoSessionCWDAndCancelTransfer(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}
	if gotVer := eng.getAppVersion(); gotVer != defaultAppVersion {
		t.Fatalf("expected defaultAppVersion %s, got %q", defaultAppVersion, gotVer)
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
