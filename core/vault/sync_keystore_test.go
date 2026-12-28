package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/crypto"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshkey"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

func TestVaultSchemaV6LegacyRelayMigrationAndSecretIsolation(t *testing.T) {
	enc := crypto.NewEnvelopeCrypto(nil)

	// 1. Legacy v5 vault with bare gssh-sync-v2 URL -> must clear SyncRelayURL and leave CustomRelay nil.
	barePath := filepath.Join(testTempDir(t), "legacy_bare.gsv")
	bareRaw := []byte(`{"version":5,"settings":{"syncRelayUrl":"https://62.234.66.51:36125"}}`)
	bareSealed, err := enc.Seal(bareRaw)
	if err != nil {
		t.Fatalf("seal bare legacy vault: %v", err)
	}
	if err := os.WriteFile(barePath, bareSealed, 0o600); err != nil {
		t.Fatal(err)
	}
	stBare, err := Open(barePath, nil)
	if err != nil {
		t.Fatalf("Open bare legacy vault: %v", err)
	}
	defer stBare.Close()
	if stBare.LockState().SchemaVersion != vaultSchemaVersion {
		t.Fatalf("expected schemaVersion=%d, got %d", vaultSchemaVersion, stBare.LockState().SchemaVersion)
	}
	if got := stBare.GetSettings().SyncRelayURL; got != "" {
		t.Fatalf("expected Settings.SyncRelayURL cleared, got %q", got)
	}
	if custom, err := stBare.SyncKeyStore().GetCustomRelay(); err != nil || custom != nil {
		t.Fatalf("expected nil CustomRelay for legacy bare URL, got %+v err=%v", custom, err)
	}

	// 2. Legacy v5 vault with valid synctool://relay URI -> migrates to Sync.CustomRelay and clears Settings.SyncRelayURL.
	validPin := strings.Repeat("a1", 32)
	validKey := "custom_access_key_with_at_least_32_characters_xyz"
	validURI := fmt.Sprintf("synctool://relay?v=1&u=https%%3A%%2F%%2F198.51.100.7%%3A54843&pin=%s#k=%s", validPin, validKey)
	uriPath := filepath.Join(testTempDir(t), "legacy_uri.gsv")
	uriRaw, _ := json.Marshal(map[string]any{
		"version":  5,
		"settings": map[string]any{"syncRelayUrl": validURI},
	})
	uriSealed, err := enc.Seal(uriRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(uriPath, uriSealed, 0o600); err != nil {
		t.Fatal(err)
	}
	stURI, err := Open(uriPath, nil)
	if err != nil {
		t.Fatalf("Open valid URI legacy vault: %v", err)
	}
	defer stURI.Close()
	if stURI.GetSettings().SyncRelayURL != "" {
		t.Fatalf("expected Settings.SyncRelayURL cleared after migration")
	}
	migrated, err := stURI.SyncKeyStore().GetCustomRelay()
	if err != nil || migrated == nil || migrated.Endpoint != "https://198.51.100.7:54843" || migrated.AccessKey != validKey || migrated.SPKISHA256 != validPin {
		t.Fatalf("unexpected migrated CustomRelay: %+v err=%v", migrated, err)
	}

	// SaveSettings must never persist SyncRelayURL in plaintext settings.
	cfg := stURI.GetSettings()
	cfg.SyncRelayURL = validURI
	savedCfg, err := stURI.SaveSettings(cfg)
	if err != nil || savedCfg.SyncRelayURL != "" || stURI.GetSettings().SyncRelayURL != "" {
		t.Fatalf("SaveSettings must strip SyncRelayURL: saved=%+v err=%v", savedCfg, err)
	}
}

func TestVaultSyncKeyStorePersistenceOverwriteSafetyAndLockWipe(t *testing.T) {
	vp := filepath.Join(testTempDir(t), "vault.gsv")
	store, err := Open(vp, nil)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()
	ks := store.SyncKeyStore()

	seed1, err := ks.LoadOrCreateMasterSeed()
	if err != nil {
		t.Fatalf("LoadOrCreateMasterSeed failed: %v", err)
	}
	seed2, err := ks.LoadOrCreateMasterSeed()
	if err != nil || seed1 != seed2 {
		t.Fatalf("expected deterministic master seed across calls")
	}
	if err := ks.SetLocalLabel("  Office-Workstation  "); err != nil {
		t.Fatalf("SetLocalLabel failed: %v", err)
	}
	if initUnlocked, err := ks.IsOfficialRelayUnlocked(); err != nil || initUnlocked {
		t.Fatalf("expected new vault OfficialRelayUnlocked=false, got (%v, %v)", initUnlocked, err)
	}
	if err := ks.SetOfficialRelayUnlocked(true); err != nil {
		t.Fatalf("SetOfficialRelayUnlocked(true) failed: %v", err)
	}
	if gotUnlocked, err := ks.IsOfficialRelayUnlocked(); err != nil || !gotUnlocked {
		t.Fatalf("expected OfficialRelayUnlocked=true, got (%v, %v)", gotUnlocked, err)
	}

	customProf, err := envelope.ParseRelayURI("synctool://relay?v=1&u=https%3A%2F%2F203.0.113.9%3A54843&pin=" + strings.Repeat("b2", 32) + "#k=" + strings.Repeat("K", 43))
	if err != nil {
		t.Fatalf("ParseRelayURI failed: %v", err)
	}
	if err := ks.SaveRelayProfile(*customProf); err != nil {
		t.Fatalf("SaveRelayProfile failed: %v", err)
	}

	card := envelope.DeviceCard{
		DeviceID:             strings.Repeat("ab", 16),
		Label:                "Pixel-9-Pro",
		Platform:             "android",
		SignPK:               strings.Repeat("S", 43),
		KEMPK:                strings.Repeat("M", 43),
		IssuedAt:             1700000000,
		CardSig:              strings.Repeat("C", 86),
		RelayID:              customProf.RelayID,
		MailboxID:            strings.Repeat("ef", 16),
		OutboundDepositToken: "super_secret_deposit_token_0123456789abcdef",
		InboundTokenID:       "dt_1122334455667788",
		InboundTokenHash:     strings.Repeat("9", 64),
		PairedAt:             1700000100,
	}
	if err := ks.PutDevice(card); err != nil {
		t.Fatalf("PutDevice failed: %v", err)
	}
	if err := ks.AddPendingTokenDelete("dt_revoked_01"); err != nil {
		t.Fatalf("AddPendingTokenDelete failed: %v", err)
	}
	if err := ks.MarkSeenMsgID(strings.Repeat("12", 16), 1700000200, time.Now().Unix()); err != nil {
		t.Fatalf("MarkSeenMsgID failed: %v", err)
	}

	// RAM-only ManifestCache & Checkpoints must NOT be written into vault.gsv JSON.
	if err := ks.PutCachedManifest(envelope.CachedManifestEntry{
		ItemID: "item-ram-only",
		Manifest: envelope.Manifest{
			EnvelopeVersion: 1,
			MsgID:           strings.Repeat("34", 16),
			AppID:           "com.yellowdking.ssh1001",
			Schema:          "ssh1001.vault.v1",
			InlinePayload:   map[string]any{"ramMarker": "RAM_ONLY_SENTINEL"},
		},
	}); err != nil {
		t.Fatalf("PutCachedManifest failed: %v", err)
	}
	if err := ks.PutCheckpoint(envelope.TransferCheckpoint{
		Direction:   "recv",
		MsgID:       strings.Repeat("34", 16),
		PartID:      1,
		NextTxIdx:   3,
		UploadToken: "RAM_UPLOAD_TOKEN_SENTINEL",
		ExpiresAt:   time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("PutCheckpoint failed: %v", err)
	}

	// Concurrent race exercise on VaultSyncKeyStore.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = ks.GetLocalLabel()
			_, _ = ks.ListDevices()
			_, _ = ks.HasSeenMsgID(strings.Repeat("12", 16))
			_, _ = ks.GetCachedManifest("item-ram-only")
			_ = ks.PutCheckpoint(envelope.TransferCheckpoint{
				Direction: "recv",
				MsgID:     fmt.Sprintf("%032x", idx+100),
				PartID:    1,
				NextTxIdx: idx,
				ExpiresAt: time.Now().Add(time.Minute).Unix(),
			})
		}(g)
	}
	wg.Wait()

	// ExportSyncBundle must NEVER export VaultData.Sync.
	exported, err := store.ExportSyncBundle("PC")
	if err != nil {
		t.Fatalf("ExportSyncBundle failed: %v", err)
	}
	expJSON, _ := json.Marshal(exported)
	for _, secret := range []string{"super_secret_deposit_token", strings.Repeat("K", 43), "dt_revoked_01"} {
		if bytes.Contains(expJSON, []byte(secret)) {
			t.Fatalf("ExportSyncBundle leaked sync secret %q!", secret)
		}
	}

	// ImportSyncBundle("overwrite") MUST preserve VaultData.Sync completely intact!
	overwriteBundle := models.SyncBundle{
		SchemaVersion:  1,
		SourcePlatform: "android",
		SourceDevice:   "Phone",
		Servers:        []models.ServerConfig{{ID: "ow-1", Name: "OnlySrv", Host: "10.9.9.9", Port: 22, Username: "root"}},
	}
	if _, err := store.ImportSyncBundle(overwriteBundle, "overwrite"); err != nil {
		t.Fatalf("ImportSyncBundle overwrite failed: %v", err)
	}
	gotSeedAfterOW, err := ks.LoadOrCreateMasterSeed()
	if err != nil || gotSeedAfterOW != seed1 {
		t.Fatalf("overwrite wiped MasterSeed!")
	}
	devsAfterOW, err := ks.ListDevices()
	if err != nil || len(devsAfterOW) != 1 || devsAfterOW[0].OutboundDepositToken != card.OutboundDepositToken {
		t.Fatalf("overwrite wiped paired devices: %+v err=%v", devsAfterOW, err)
	}
	relAfterOW, err := ks.GetCustomRelay()
	if err != nil || relAfterOW == nil || relAfterOW.AccessKey != customProf.AccessKey {
		t.Fatalf("overwrite wiped CustomRelay: %+v err=%v", relAfterOW, err)
	}
	pendAfterOW, err := ks.ListPendingTokenDeletes()
	if err != nil || len(pendAfterOW) != 1 || pendAfterOW[0] != "dt_revoked_01" {
		t.Fatalf("overwrite wiped PendingTokenDeletes: %+v err=%v", pendAfterOW, err)
	}
	seenAfterOW, err := ks.HasSeenMsgID(strings.Repeat("12", 16))
	if err != nil || !seenAfterOW {
		t.Fatalf("overwrite wiped SeenMsgs")
	}
	unlockedAfterOW, err := ks.IsOfficialRelayUnlocked()
	if err != nil || !unlockedAfterOW {
		t.Fatalf("overwrite wiped OfficialRelayUnlocked: (%v, %v)", unlockedAfterOW, err)
	}

	// Verify disk file is encrypted and contains zero plaintext sync secrets.
	diskBytes, err := os.ReadFile(vp)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{
		"super_secret_deposit_token",
		strings.Repeat("K", 43),
		"Pixel-9-Pro",
		"RAM_ONLY_SENTINEL",
		"RAM_UPLOAD_TOKEN_SENTINEL",
	} {
		if bytes.Contains(diskBytes, []byte(needle)) {
			t.Fatalf("plaintext sync secret %q leaked to disk!", needle)
		}
	}

	// Set password -> Lock() -> verify all in-memory secrets & RAM caches are wiped and KeyStore rejects calls!
	if err := store.SetPassword("", "sync-lock-pw"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	if err := store.Lock(); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	store.mu.RLock()
	if store.data.Sync.MasterSeedB64U != "" || store.data.Sync.OfficialRelayUnlocked || store.data.Sync.CustomRelay != nil || len(store.data.Sync.Devices) != 0 {
		store.mu.RUnlock()
		t.Fatalf("clearVaultDataSecrets failed to zero Sync secrets on Lock: %+v", store.data.Sync)
	}
	store.mu.RUnlock()

	if _, err := ks.IsOfficialRelayUnlocked(); !envelope.IsCode(err, envelope.ErrCodeKeystoreError) {
		t.Fatalf("expected ERR_KEYSTORE_ERROR on IsOfficialRelayUnlocked while locked, got %v", err)
	}

	if _, err := ks.LoadOrCreateMasterSeed(); !envelope.IsCode(err, envelope.ErrCodeKeystoreError) {
		t.Fatalf("expected ERR_KEYSTORE_ERROR while locked, got %v", err)
	}
	if _, err := ks.ListDevices(); !envelope.IsCode(err, envelope.ErrCodeKeystoreError) {
		t.Fatalf("expected ERR_KEYSTORE_ERROR on ListDevices while locked, got %v", err)
	}
	if _, err := ks.GetCachedManifest("item-ram-only"); !envelope.IsCode(err, envelope.ErrCodeKeystoreError) {
		t.Fatalf("expected ERR_KEYSTORE_ERROR on GetCachedManifest while locked, got %v", err)
	}

	// Unlock() restores persisted Sync state, while RAM-only caches were wiped cleanly!
	if err := store.Unlock("sync-lock-pw"); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	if cm, err := ks.GetCachedManifest("item-ram-only"); err != nil || cm != nil {
		t.Fatalf("expected RAM ManifestCache wiped across Lock/Unlock, got %+v err=%v", cm, err)
	}
	if cp, err := ks.GetCheckpoint("recv", strings.Repeat("34", 16), 1); err != nil || cp != nil {
		t.Fatalf("expected RAM Checkpoints wiped across Lock/Unlock, got %+v err=%v", cp, err)
	}
	restoredSeed, err := ks.LoadOrCreateMasterSeed()
	if err != nil || restoredSeed != seed1 {
		t.Fatalf("expected MasterSeed restored on Unlock, err=%v", err)
	}
	restoredLbl, _ := ks.GetLocalLabel()
	if restoredLbl != "Office-Workstation" {
		t.Fatalf("expected LocalLabel restored, got %q", restoredLbl)
	}
	if restoredUnlocked, err := ks.IsOfficialRelayUnlocked(); err != nil || !restoredUnlocked {
		t.Fatalf("expected OfficialRelayUnlocked restored on Unlock, got (%v, %v)", restoredUnlocked, err)
	}
	if err := ks.RemovePendingTokenDelete("dt_revoked_01"); err != nil {
		t.Fatalf("RemovePendingTokenDelete failed: %v", err)
	}
	if list, _ := ks.ListPendingTokenDeletes(); len(list) != 0 {
		t.Fatalf("expected empty PendingTokenDeletes after remove, got %+v", list)
	}
	_ = store.Close()
}

func TestSeenMsgsPruningAdvancesReplayWatermark(t *testing.T) {
	store, err := Open(filepath.Join(testTempDir(t), "vault.gsv"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ks := store.SyncKeyStore()

	oldSeen := time.Now().Unix() - int64(40*86400)
	// Seed 4,096 old entries directly so we test pruning deterministically in <5ms.
	store.mu.Lock()
	for i := 0; i < envelope.DefaultSeenMsgMinEntries; i++ {
		id := fmt.Sprintf("%032x", i+1)
		store.data.Sync.SeenMsgs[id] = envelope.SeenMsgEntry{
			MsgID:     id,
			CreatedAt: int64(1000 + i),
			SeenAt:    oldSeen,
		}
	}
	store.mu.Unlock()

	// Adding 1 fresh entry pushes len > 4096 and evicts the oldest expired entry, advancing ReplayWatermarkTS.
	freshID := strings.Repeat("ff", 16)
	now := time.Now().Unix()
	if err := ks.MarkSeenMsgID(freshID, now, now); err != nil {
		t.Fatalf("MarkSeenMsgID failed: %v", err)
	}
	wm, err := ks.GetReplayWatermark()
	if err != nil || wm < 1000 {
		t.Fatalf("expected ReplayWatermarkTS >= 1000 after eviction, got %d err=%v", wm, err)
	}
	if ok, _ := ks.HasSeenMsgID(freshID); !ok {
		t.Fatal("expected fresh msg_id retained")
	}
}

func TestMinSeenAtCacheO1EvictionWatermarkAndReset(t *testing.T) {
	vp := filepath.Join(testTempDir(t), "vault_min_seen.gsv")
	store, err := Open(vp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ks := store.SyncKeyStore()

	now := time.Now().Unix()
	baseSeen := now - 3600

	// 1. Seed 4,096 non-expired entries directly; first MarkSeenMsgID (>4096) warms MinSeenAtCache.
	store.mu.Lock()
	for i := 0; i < envelope.DefaultSeenMsgMinEntries; i++ {
		id := fmt.Sprintf("%032x", i+1)
		store.data.Sync.SeenMsgs[id] = envelope.SeenMsgEntry{
			MsgID:     id,
			CreatedAt: int64(2000 + i),
			SeenAt:    baseSeen + int64(i),
		}
	}
	store.mu.Unlock()

	id4097 := fmt.Sprintf("%032x", envelope.DefaultSeenMsgMinEntries+1)
	if err := ks.MarkSeenMsgID(id4097, 9000, now); err != nil {
		t.Fatalf("MarkSeenMsgID #4097 failed: %v", err)
	}
	ks.ramMu.Lock()
	gotMin, gotHas := ks.minSeenAtCache, ks.hasMinSeenAt
	ks.ramMu.Unlock()
	if !gotHas || gotMin != baseSeen {
		t.Fatalf("expected warm MinSeenAtCache=(%d, true), got (%d, %v)", baseSeen, gotMin, gotHas)
	}

	// 2. Inserting an older (still non-expired) SeenAt updates minSeenAtCache in O(1).
	olderSeen := baseSeen - 120
	idOlder := strings.Repeat("aa", 16)
	if err := ks.MarkSeenMsgID(idOlder, 9001, olderSeen); err != nil {
		t.Fatalf("MarkSeenMsgID older failed: %v", err)
	}
	ks.ramMu.Lock()
	gotMin, gotHas = ks.minSeenAtCache, ks.hasMinSeenAt
	ks.ramMu.Unlock()
	if !gotHas || gotMin != olderSeen {
		t.Fatalf("expected MinSeenAtCache updated to %d, got (%d, %v)", olderSeen, gotMin, gotHas)
	}

	// 3. Re-marking the exact minimum entry with a newer SeenAt invalidates stale min and recomputes accurately.
	if err := ks.MarkSeenMsgID(idOlder, 9001, now+10); err != nil {
		t.Fatalf("MarkSeenMsgID bump min entry failed: %v", err)
	}
	ks.ramMu.Lock()
	gotMin, gotHas = ks.minSeenAtCache, ks.hasMinSeenAt
	ks.ramMu.Unlock()
	if !gotHas || gotMin != baseSeen {
		t.Fatalf("expected recomputed MinSeenAtCache=(%d, true) after bumping previous min, got (%d, %v)", baseSeen, gotMin, gotHas)
	}

	// 4. Verify Vault Close + Reopen resets MinSeenAtCache until next >4096 MarkSeenMsgID,
	//    and SetPassword + Lock + Unlock also resets MinSeenAtCache cleanly.
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	store, err = Open(vp, nil)
	if err != nil {
		t.Fatalf("Reopen failed: %v", err)
	}
	ks = store.SyncKeyStore()
	ks.ramMu.Lock()
	if ks.hasMinSeenAt || ks.minSeenAtCache != 0 {
		ks.ramMu.Unlock()
		t.Fatalf("expected cold MinSeenAtCache after Open, got (%d, %v)", ks.minSeenAtCache, ks.hasMinSeenAt)
	}
	ks.ramMu.Unlock()

	if err := ks.MarkSeenMsgID(strings.Repeat("bb", 16), 9002, now+20); err != nil {
		t.Fatalf("MarkSeenMsgID after reopen failed: %v", err)
	}
	if err := store.SetPassword("", "cache-reset-pw"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	if err := store.Lock(); err != nil {
		t.Fatalf("Lock failed: %v", err)
	}
	ks.ramMu.Lock()
	if ks.hasMinSeenAt || ks.minSeenAtCache != 0 {
		ks.ramMu.Unlock()
		t.Fatalf("expected MinSeenAtCache cleared on Lock, got (%d, %v)", ks.minSeenAtCache, ks.hasMinSeenAt)
	}
	ks.ramMu.Unlock()
	if err := store.Unlock("cache-reset-pw"); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	ks.ramMu.Lock()
	if ks.hasMinSeenAt || ks.minSeenAtCache != 0 {
		ks.ramMu.Unlock()
		t.Fatalf("expected MinSeenAtCache reset on Unlock, got (%d, %v)", ks.minSeenAtCache, ks.hasMinSeenAt)
	}
	ks.ramMu.Unlock()
	_ = store.Close()

	// 5. Verify 65,536 cap single-entry fast eviction (overMax == 1) with deterministic (SeenAt, CreatedAt, MsgID) tie-breaking!
	capStore, err := Open(filepath.Join(testTempDir(t), "vault_cap.gsv"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer capStore.Close()
	capKS := capStore.SyncKeyStore()

	tiedMinSeen := now - 7200
	nextMinSeen := tiedMinSeen + 50
	capStore.mu.Lock()
	clear(capStore.data.Sync.SeenMsgs)
	// Two entries tied at tiedMinSeen with CreatedAt 5000 vs 5001; remaining 65,533 entries >= nextMinSeen.
	idTieVictim := "00000000000000000000000000000002"
	idTieSecond := "00000000000000000000000000000001"
	capStore.data.Sync.SeenMsgs[idTieVictim] = envelope.SeenMsgEntry{
		MsgID:     idTieVictim,
		CreatedAt: 5000, // smaller CreatedAt must be evicted first despite larger MsgID!
		SeenAt:    tiedMinSeen,
	}
	capStore.data.Sync.SeenMsgs[idTieSecond] = envelope.SeenMsgEntry{
		MsgID:     idTieSecond,
		CreatedAt: 5001,
		SeenAt:    tiedMinSeen,
	}
	const hexDigits = "0123456789abcdef"
	for i := 2; i < envelope.DefaultSeenMsgMaxEntries-1; i++ {
		v := i + 10
		hexID := strings.Repeat("0", 24) + string([]byte{
			hexDigits[(v>>28)&0xf], hexDigits[(v>>24)&0xf],
			hexDigits[(v>>20)&0xf], hexDigits[(v>>16)&0xf],
			hexDigits[(v>>12)&0xf], hexDigits[(v>>8)&0xf],
			hexDigits[(v>>4)&0xf], hexDigits[v&0xf],
		})
		capStore.data.Sync.SeenMsgs[hexID] = envelope.SeenMsgEntry{
			MsgID:     hexID,
			CreatedAt: int64(10000 + i),
			SeenAt:    nextMinSeen + int64(i),
		}
	}
	capStore.mu.Unlock()

	// Entry #65,536 warms MinSeenAtCache without evicting yet.
	if err := capKS.MarkSeenMsgID(strings.Repeat("cc", 16), now, now); err != nil {
		t.Fatalf("MarkSeenMsgID #65536 failed: %v", err)
	}
	if wm, _ := capKS.GetReplayWatermark(); wm != 0 {
		t.Fatalf("expected watermark=0 at exact 65536 cap, got %d", wm)
	}

	// Entry #65,537 hits overMax==1 fast path -> evicts idTieVictim (CreatedAt=5000), keeps idTieSecond (minSeen stays tiedMinSeen).
	if err := capKS.MarkSeenMsgID(strings.Repeat("dd", 16), now, now); err != nil {
		t.Fatalf("MarkSeenMsgID #65537 failed: %v", err)
	}
	if seen, _ := capKS.HasSeenMsgID(idTieVictim); seen {
		t.Fatal("expected idTieVictim (CreatedAt=5000) to be evicted first")
	}
	if seen, _ := capKS.HasSeenMsgID(idTieSecond); !seen {
		t.Fatal("expected idTieSecond (CreatedAt=5001) to remain after first cap eviction")
	}
	if wm, _ := capKS.GetReplayWatermark(); wm != 5000 {
		t.Fatalf("expected ReplayWatermarkTS=5000, got %d", wm)
	}
	capKS.ramMu.Lock()
	if !capKS.hasMinSeenAt || capKS.minSeenAtCache != tiedMinSeen {
		capKS.ramMu.Unlock()
		t.Fatalf("expected secondSeen=%d after evicting first tied victim, got (%d, %v)", tiedMinSeen, capKS.minSeenAtCache, capKS.hasMinSeenAt)
	}
	capKS.ramMu.Unlock()

	// Entry #65,538 hits overMax==1 fast path again -> evicts idTieSecond (CreatedAt=5001) and advances minSeenAtCache to nextMinSeen+2!
	if err := capKS.MarkSeenMsgID(strings.Repeat("ee", 16), now, now); err != nil {
		t.Fatalf("MarkSeenMsgID #65538 failed: %v", err)
	}
	if seen, _ := capKS.HasSeenMsgID(idTieSecond); seen {
		t.Fatal("expected idTieSecond to be evicted on second cap eviction")
	}
	if wm, _ := capKS.GetReplayWatermark(); wm != 5001 {
		t.Fatalf("expected ReplayWatermarkTS=5001, got %d", wm)
	}
	capKS.ramMu.Lock()
	if !capKS.hasMinSeenAt || capKS.minSeenAtCache != nextMinSeen+2 {
		capKS.ramMu.Unlock()
		t.Fatalf("expected minSeenAtCache=%d after evicting second tied victim, got (%d, %v)", nextMinSeen+2, capKS.minSeenAtCache, capKS.hasMinSeenAt)
	}
	capKS.ramMu.Unlock()
}

func TestDeviceCardFieldsAndManifestCacheParity(t *testing.T) {
	vp := filepath.Join(testTempDir(t), "vault_device_cards.gsv")
	store, err := Open(vp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ks := store.SyncKeyStore()

	activeCard := envelope.DeviceCard{
		DeviceID:             strings.Repeat("a1", 16),
		Label:                "MacBook-Pro-M4",
		Platform:             "macos",
		SignPK:               strings.Repeat("S", 43),
		KEMPK:                strings.Repeat("K", 43),
		IssuedAt:             1760000100,
		CardSig:              strings.Repeat("C", 86),
		RelayOrigin:          "https://62.234.66.51:36125",
		RelayID:              "relay_official_01",
		MailboxID:            strings.Repeat("b2", 16),
		OutboundDepositToken: "dep_tok_active_0123456789abcdef0123456789",
		InboundTokenID:       "dt_active_00112233",
		InboundTokenHash:     strings.Repeat("e", 64),
		PendingTokenDelete:   false,
		PairedAt:             1760000200,
		Revoked:              false,
	}
	tombstoneCard := envelope.DeviceCard{
		DeviceID:           strings.Repeat("c3", 16),
		Label:              "Old-iPhone",
		Platform:           "ios",
		SignPK:             strings.Repeat("X", 43),
		KEMPK:              strings.Repeat("Y", 43),
		IssuedAt:           1760000050,
		CardSig:            strings.Repeat("Z", 86),
		RelayOrigin:        "https://62.234.66.51:36125",
		RelayID:            "relay_official_01",
		InboundTokenID:     "dt_revoked_99887766",
		InboundTokenHash:   strings.Repeat("d", 64),
		PendingTokenDelete: true,
		PairedAt:           1760000060,
		Revoked:            true,
	}
	if err := ks.PutDevice(activeCard); err != nil {
		t.Fatalf("PutDevice active failed: %v", err)
	}
	if err := ks.PutDevice(tombstoneCard); err != nil {
		t.Fatalf("PutDevice tombstone failed: %v", err)
	}

	// Verify CachedManifestEntry.ManifestSHA256 preservation & expiry pruning.
	now := time.Now().Unix()
	manifestSHA := strings.Repeat("7", 64)
	if err := ks.PutCachedManifest(envelope.CachedManifestEntry{
		ItemID:         "itm_valid",
		CachedAt:       now,
		ExpiresAt:      now + 3600,
		ManifestSHA256: manifestSHA,
		Manifest: envelope.Manifest{
			EnvelopeVersion: 1,
			MsgID:           strings.Repeat("12", 16),
			AppID:           "com.yellowdking.ssh1001",
			Schema:          "ssh1001.vault.v1",
		},
	}); err != nil {
		t.Fatalf("PutCachedManifest valid failed: %v", err)
	}
	if err := ks.PutCachedManifest(envelope.CachedManifestEntry{
		ItemID:         "itm_expired",
		CachedAt:       now - 7200,
		ExpiresAt:      now - 10,
		ManifestSHA256: manifestSHA,
	}); err != nil {
		t.Fatalf("PutCachedManifest expired failed: %v", err)
	}
	if gotExpired, err := ks.GetCachedManifest("itm_expired"); err != nil || gotExpired != nil {
		t.Fatalf("expected expired CachedManifestEntry pruned, got %+v err=%v", gotExpired, err)
	}
	gotValid, err := ks.GetCachedManifest("itm_valid")
	if err != nil || gotValid == nil || gotValid.ManifestSHA256 != manifestSHA {
		t.Fatalf("expected ManifestSHA256=%q preserved, got %+v err=%v", manifestSHA, gotValid, err)
	}

	// Close & reopen encrypted vault from disk and verify v0.5.0 DeviceCard fields on ListDevices vs ListAllDevices.
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	reopened, err := Open(vp, nil)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer reopened.Close()
	rks := reopened.SyncKeyStore()

	visible, err := rks.ListDevices()
	if err != nil || len(visible) != 1 {
		t.Fatalf("expected 1 non-revoked device in ListDevices, got %+v err=%v", visible, err)
	}
	if visible[0].RelayOrigin != activeCard.RelayOrigin ||
		visible[0].InboundTokenHash != activeCard.InboundTokenHash ||
		visible[0].PendingTokenDelete != false {
		t.Fatalf("active DeviceCard v0.5.0 fields lost across disk reload: %+v", visible[0])
	}

	allDevs, err := rks.ListAllDevices()
	if err != nil || len(allDevs) != 2 {
		t.Fatalf("expected 2 devices (including tombstone) in ListAllDevices, got %+v err=%v", allDevs, err)
	}
	gotTomb, err := rks.GetDevice(tombstoneCard.DeviceID)
	if err != nil || gotTomb == nil ||
		!gotTomb.Revoked ||
		!gotTomb.PendingTokenDelete ||
		gotTomb.RelayOrigin != tombstoneCard.RelayOrigin ||
		gotTomb.InboundTokenHash != tombstoneCard.InboundTokenHash {
		t.Fatalf("tombstone DeviceCard v0.5.0 fields lost across disk reload: %+v err=%v", gotTomb, err)
	}
}

func TestDeleteSSHKeyDowngradesAuthBothAndMacAppBundlePathGuard(t *testing.T) {
	// WIN-P1-2: DeleteSSHKey downgrades AuthBoth -> AuthPassword when Password != "".
	store, err := Open(filepath.Join(testTempDir(t), "vault.gsv"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	pemStr, _, err := sshkey.GenerateKeyPair("ed25519", "k@test", "")
	if err != nil {
		t.Fatal(err)
	}
	keyMeta, err := store.ImportSSHKey("MyKey", pemStr, "", "")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := store.SaveServer(models.ServerSaveRequest{
		Name:     "DualAuth",
		Host:     "10.0.0.50",
		Port:     22,
		Username: "root",
		AuthType: models.AuthBoth,
		Password: "keep-my-password",
		SSHKeyID: keyMeta.ID,
		JumpHost: models.JumpSaveReq{
			Mode:     models.JumpCustom,
			Host:     "10.0.0.1",
			Port:     22,
			Username: "bastion",
			AuthType: models.AuthBoth,
			Password: "keep-jump-password",
			SSHKeyID: keyMeta.ID,
		},
	})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	// Bound key (server + jumpHost) MUST be locked against DeleteSSHKey.
	if err := store.DeleteSSHKey(keyMeta.ID); err == nil || !strings.Contains(err.Error(), "已锁定") {
		t.Fatalf("expected DeleteSSHKey blocked while key is bound, got: %v", err)
	}
	// Switching authType to AuthPassword (even while stale SSHKeyID field remains) unlocks key,
	// and DeleteSSHKey cleanly wipes the stale SSHKeyID references while preserving passwords.
	if _, err := store.SaveServer(models.ServerSaveRequest{
		ID:       srv.ID,
		Name:     "DualAuth",
		Host:     "10.0.0.50",
		Port:     22,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "keep-my-password",
		SSHKeyID: keyMeta.ID,
		JumpHost: models.JumpSaveReq{
			Mode:     models.JumpCustom,
			Host:     "10.0.0.1",
			Port:     22,
			Username: "bastion",
			AuthType: models.AuthPassword,
			Password: "keep-jump-password",
			SSHKeyID: keyMeta.ID,
		},
	}); err != nil {
		t.Fatalf("SaveServer password switch failed: %v", err)
	}
	if err := store.DeleteSSHKey(keyMeta.ID); err != nil {
		t.Fatalf("DeleteSSHKey failed after switching to password auth: %v", err)
	}
	gotSrv, err := store.GetServerInternal(srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSrv.SSHKeyID != "" || gotSrv.AuthType != models.AuthPassword || gotSrv.Password != "keep-my-password" {
		t.Fatalf("expected Server stale SSHKeyID cleared with password intact, got %+v", gotSrv)
	}
	if gotSrv.JumpHost.SSHKeyID != "" || gotSrv.JumpHost.AuthType != models.AuthPassword || gotSrv.JumpHost.Password != "keep-jump-password" {
		t.Fatalf("expected JumpHost stale SSHKeyID cleared with password intact, got %+v", gotSrv.JumpHost)
	}

	// WIN-P1-3: macOS .app/Contents/MacOS must skip portable exeDir/gsshconfig to preserve Gatekeeper signature.
	macBundleExeDir := filepath.Join(testTempDir(t), "1001SSH.app", "Contents", "MacOS")
	if err := os.MkdirAll(macBundleExeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	macAppSupport := filepath.Join(testTempDir(t), "Library", "Application Support")
	resolvedMac, err := resolveDefaultVaultPathForOS("darwin", macBundleExeDir, macAppSupport)
	wantMac := filepath.Join(macAppSupport, "1001SSH", "gsshconfig", "vault.gsv")
	if err != nil || resolvedMac != wantMac {
		t.Fatalf("expected macOS .app bundle to resolve to %q, got (%q, %v)", wantMac, resolvedMac, err)
	}
	if _, statErr := os.Stat(filepath.Join(macBundleExeDir, "gsshconfig")); !os.IsNotExist(statErr) {
		t.Fatal("must NEVER create gsshconfig inside 1001SSH.app/Contents/MacOS!")
	}
}

func TestManifestCacheAndCheckpointExpiryPruningAndCaps(t *testing.T) {
	store, err := Open(filepath.Join(testTempDir(t), "vault.gsv"), nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	ks := store.SyncKeyStore()
	now := time.Now().Unix()

	// Expired checkpoint is discarded on PutCheckpoint; active checkpoints are capped at maxCheckpointEntries.
	if err := ks.PutCheckpoint(envelope.TransferCheckpoint{
		Direction: "down",
		MsgID:     "expired-msg",
		PartID:    1,
		ExpiresAt: now - 10,
	}); err != nil {
		t.Fatalf("PutCheckpoint expired: %v", err)
	}
	if got, _ := ks.GetCheckpoint("down", "expired-msg", 1); got != nil {
		t.Fatalf("expected expired checkpoint ignored, got %+v", got)
	}

	for i := 0; i < maxCheckpointEntries+20; i++ {
		if err := ks.PutCheckpoint(envelope.TransferCheckpoint{
			Direction: "down",
			MsgID:     fmt.Sprintf("msg-%04d", i),
			PartID:    1,
			ExpiresAt: now + int64(60+i),
		}); err != nil {
			t.Fatalf("PutCheckpoint %d: %v", i, err)
		}
	}
	ks.ramMu.Lock()
	cpLen := len(ks.checkpoints)
	ks.ramMu.Unlock()
	if cpLen != maxCheckpointEntries {
		t.Fatalf("expected checkpoints capped at %d, got %d", maxCheckpointEntries, cpLen)
	}
	if oldest, _ := ks.GetCheckpoint("down", "msg-0000", 1); oldest != nil {
		t.Fatalf("expected earliest-expiring checkpoint evicted, got %+v", oldest)
	}
	if newest, _ := ks.GetCheckpoint("down", fmt.Sprintf("msg-%04d", maxCheckpointEntries+19), 1); newest == nil {
		t.Fatal("expected newest checkpoint retained")
	}

	for i := 0; i < maxManifestCacheEntries+20; i++ {
		if err := ks.PutCachedManifest(envelope.CachedManifestEntry{
			ItemID:    fmt.Sprintf("item-%04d", i),
			ExpiresAt: now + int64(60+i),
		}); err != nil {
			t.Fatalf("PutCachedManifest %d: %v", i, err)
		}
	}
	ks.ramMu.Lock()
	mcLen := len(ks.manifestCache)
	ks.ramMu.Unlock()
	if mcLen != maxManifestCacheEntries {
		t.Fatalf("expected manifestCache capped at %d, got %d", maxManifestCacheEntries, mcLen)
	}
	if oldestM, _ := ks.GetCachedManifest("item-0000"); oldestM != nil {
		t.Fatalf("expected earliest-expiring manifest evicted, got %+v", oldestM)
	}
	if newestM, _ := ks.GetCachedManifest(fmt.Sprintf("item-%04d", maxManifestCacheEntries+19)); newestM == nil {
		t.Fatal("expected newest manifest retained")
	}
}

func TestMinSeenAtCacheEvictionConsistencyAndDeviceCardFields(t *testing.T) {
	vp := filepath.Join(testTempDir(t), "sync_cache_vault.gsv")
	store, err := Open(vp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ks := store.SyncKeyStore()

	// 1. Verify v0.5.0 DeviceCard fields (RelayOrigin, InboundTokenHash, PendingTokenDelete) & ListAllDevices.
	activeCard := envelope.DeviceCard{
		DeviceID:             strings.Repeat("a1", 16),
		Label:                "MacBook-Pro",
		Platform:             "macos",
		SignPK:               strings.Repeat("S", 43),
		KEMPK:                strings.Repeat("K", 43),
		IssuedAt:             1710000000,
		CardSig:              strings.Repeat("C", 86),
		RelayOrigin:          "https://62.234.66.51:36125",
		RelayID:              "rel_official",
		MailboxID:            strings.Repeat("b2", 16),
		OutboundDepositToken: "dep_tok_active",
		InboundTokenID:       "dt_active_01",
		InboundTokenHash:     strings.Repeat("d", 64),
		PendingTokenDelete:   false,
		PairedAt:             1710000010,
		Revoked:              false,
	}
	tombstoneCard := envelope.DeviceCard{
		DeviceID:           strings.Repeat("c3", 16),
		Label:              "Old-Android",
		Platform:           "android",
		SignPK:             strings.Repeat("T", 43),
		KEMPK:              strings.Repeat("M", 43),
		IssuedAt:           1710000020,
		CardSig:            strings.Repeat("D", 86),
		RelayOrigin:        "https://198.51.100.7:54843",
		RelayID:            "rel_custom",
		InboundTokenID:     "dt_revoked_99",
		InboundTokenHash:   strings.Repeat("e", 64),
		PendingTokenDelete: true,
		PairedAt:           1710000030,
		Revoked:            true,
	}
	if err := ks.PutDevice(activeCard); err != nil {
		t.Fatalf("PutDevice active failed: %v", err)
	}
	if err := ks.PutDevice(tombstoneCard); err != nil {
		t.Fatalf("PutDevice tombstone failed: %v", err)
	}

	// Verify CachedManifestEntry.ManifestSHA256 preservation & expiry pruning.
	now := time.Now().Unix()
	if err := ks.PutCachedManifest(envelope.CachedManifestEntry{
		ItemID:         "itm_manifest",
		CachedAt:       now,
		ExpiresAt:      now + 3600,
		ManifestSHA256: strings.Repeat("7", 64),
		Manifest: envelope.Manifest{
			EnvelopeVersion: 1,
			MsgID:           strings.Repeat("5", 32),
			AppID:           "com.yellowdking.ssh1001",
			Schema:          "ssh1001.vault.v1",
		},
	}); err != nil {
		t.Fatalf("PutCachedManifest failed: %v", err)
	}
	if err := ks.PutCachedManifest(envelope.CachedManifestEntry{
		ItemID:    "itm_expired",
		CachedAt:  now - 200,
		ExpiresAt: now - 10,
	}); err != nil {
		t.Fatalf("PutCachedManifest expired failed: %v", err)
	}
	if gotCM, err := ks.GetCachedManifest("itm_manifest"); err != nil || gotCM == nil || gotCM.ManifestSHA256 != strings.Repeat("7", 64) {
		t.Fatalf("expected ManifestSHA256 preserved, got %+v err=%v", gotCM, err)
	}
	if expCM, err := ks.GetCachedManifest("itm_expired"); err != nil || expCM != nil {
		t.Fatalf("expected expired cached manifest pruned, got %+v err=%v", expCM, err)
	}

	// 2. Verify MinSeenAtCache tracking on single insert, lower timestamp, and overwrite of minimum.
	id0 := fmt.Sprintf("%032x", 1)
	if err := ks.MarkSeenMsgID(id0, 500, now-100); err != nil {
		t.Fatal(err)
	}
	ks.ramMu.Lock()
	if !ks.hasMinSeenAt || ks.minSeenAtCache != now-100 {
		ks.ramMu.Unlock()
		t.Fatalf("expected minSeenAtCache=%d hasMinSeenAt=true, got %d/%v", now-100, ks.minSeenAtCache, ks.hasMinSeenAt)
	}
	ks.ramMu.Unlock()

	// Updating id0 (the current minimum) to a newer SeenAt invalidates hasMinSeenAt cleanly.
	if err := ks.MarkSeenMsgID(id0, 500, now-20); err != nil {
		t.Fatal(err)
	}
	ks.ramMu.Lock()
	if ks.hasMinSeenAt {
		ks.ramMu.Unlock()
		t.Fatal("expected hasMinSeenAt invalidated when overwriting min entry with larger SeenAt")
	}
	ks.ramMu.Unlock()

	// Close & reopen to verify DeviceCard v0.5.0 fields persist across encrypted disk round-trip and cache resets on load.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store2, err := Open(vp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	ks2 := store2.SyncKeyStore()

	visibleDevs, err := ks2.ListDevices()
	if err != nil || len(visibleDevs) != 1 || visibleDevs[0].DeviceID != activeCard.DeviceID {
		t.Fatalf("ListDevices mismatch: %+v err=%v", visibleDevs, err)
	}
	if visibleDevs[0].RelayOrigin != activeCard.RelayOrigin || visibleDevs[0].InboundTokenHash != activeCard.InboundTokenHash || visibleDevs[0].PendingTokenDelete {
		t.Fatalf("activeCard v0.5.0 fields lost after reopen: %+v", visibleDevs[0])
	}
	allDevs, err := ks2.ListAllDevices()
	if err != nil || len(allDevs) != 2 {
		t.Fatalf("expected ListAllDevices=2 (including tombstoned card), got %+v err=%v", allDevs, err)
	}
	gotTomb, err := ks2.GetDevice(tombstoneCard.DeviceID)
	if err != nil || gotTomb == nil || !gotTomb.Revoked || !gotTomb.PendingTokenDelete ||
		gotTomb.RelayOrigin != tombstoneCard.RelayOrigin || gotTomb.InboundTokenHash != tombstoneCard.InboundTokenHash {
		t.Fatalf("tombstoneCard v0.5.0 fields lost after reopen: %+v err=%v", gotTomb, err)
	}

	// 3. Seed 65,536 fresh entries in RAM (within 30d window) with deterministic tie-breaker on oldest SeenAt,
	// then verify O(1) cache population (<=65536) and overMax==1 single-victim eviction (65537 -> 65536).
	baseSeen := now - 7200
	store2.mu.Lock()
	store2.data.Sync.SeenMsgs = make(map[string]envelope.SeenMsgEntry, envelope.DefaultSeenMsgMaxEntries)
	// Two entries share the minimum SeenAt=baseSeen, differing in CreatedAt (2000 vs 2005); CreatedAt=2000 must be evicted first!
	tieVictimID := strings.Repeat("00", 15) + "02"
	tieSurvivorID := strings.Repeat("00", 15) + "01"
	store2.data.Sync.SeenMsgs[tieVictimID] = envelope.SeenMsgEntry{
		MsgID:     tieVictimID,
		CreatedAt: 2000,
		SeenAt:    baseSeen,
	}
	store2.data.Sync.SeenMsgs[tieSurvivorID] = envelope.SeenMsgEntry{
		MsgID:     tieSurvivorID,
		CreatedAt: 2005,
		SeenAt:    baseSeen,
	}
	for i := 2; i < envelope.DefaultSeenMsgMaxEntries-1; i++ {
		const hexDigits = "0123456789abcdef"
		id := strings.Repeat("1", 24) + string([]byte{
			hexDigits[(i>>28)&0xf], hexDigits[(i>>24)&0xf],
			hexDigits[(i>>20)&0xf], hexDigits[(i>>16)&0xf],
			hexDigits[(i>>12)&0xf], hexDigits[(i>>8)&0xf],
			hexDigits[(i>>4)&0xf], hexDigits[i&0xf],
		})
		store2.data.Sync.SeenMsgs[id] = envelope.SeenMsgEntry{
			MsgID:     id,
			CreatedAt: int64(3000 + i),
			SeenAt:    baseSeen + 10 + int64(i),
		}
	}
	store2.mu.Unlock()

	// Entry #65536 (overMax == 0): populates minSeenAtCache = baseSeen without evicting anything.
	fillID := strings.Repeat("aa", 16)
	if err := ks2.MarkSeenMsgID(fillID, now, now); err != nil {
		t.Fatalf("MarkSeenMsgID #65536 failed: %v", err)
	}
	ks2.ramMu.Lock()
	gotMin65536, gotHas65536 := ks2.minSeenAtCache, ks2.hasMinSeenAt
	ks2.ramMu.Unlock()
	if !gotHas65536 || gotMin65536 != baseSeen {
		t.Fatalf("expected minSeenAtCache=%d after #65536, got %d (has=%v)", baseSeen, gotMin65536, gotHas65536)
	}
	if wm, _ := ks2.GetReplayWatermark(); wm != 0 {
		t.Fatalf("expected ReplayWatermarkTS=0 at exact cap 65536, got %d", wm)
	}

	// Entry #65537 (overMax == 1): evicts tieVictimID (CreatedAt=2000), keeps tieSurvivorID (SeenAt=baseSeen, CreatedAt=2005),
	// sets ReplayWatermarkTS=2000 and keeps minSeenAtCache=baseSeen!
	overflow1 := strings.Repeat("bb", 16)
	if err := ks2.MarkSeenMsgID(overflow1, now, now); err != nil {
		t.Fatalf("MarkSeenMsgID #65537 failed: %v", err)
	}
	if seen, _ := ks2.HasSeenMsgID(tieVictimID); seen {
		t.Fatal("expected tieVictimID (CreatedAt=2000) to be evicted first")
	}
	if seen, _ := ks2.HasSeenMsgID(tieSurvivorID); !seen {
		t.Fatal("expected tieSurvivorID (CreatedAt=2005) to remain")
	}
	if wm, _ := ks2.GetReplayWatermark(); wm != 2000 {
		t.Fatalf("expected ReplayWatermarkTS=2000, got %d", wm)
	}
	ks2.ramMu.Lock()
	if !ks2.hasMinSeenAt || ks2.minSeenAtCache != baseSeen {
		ks2.ramMu.Unlock()
		t.Fatalf("expected secondSeen=%d retained after tie eviction, got %d/%v", baseSeen, ks2.minSeenAtCache, ks2.hasMinSeenAt)
	}
	ks2.ramMu.Unlock()

	// Next overflow evicts tieSurvivorID (CreatedAt=2005) and advances minSeenAtCache to baseSeen+12 (i=2)!
	overflow2 := strings.Repeat("cc", 16)
	if err := ks2.MarkSeenMsgID(overflow2, now, now); err != nil {
		t.Fatalf("MarkSeenMsgID #65538 failed: %v", err)
	}
	if wm, _ := ks2.GetReplayWatermark(); wm != 2005 {
		t.Fatalf("expected ReplayWatermarkTS=2005, got %d", wm)
	}
	ks2.ramMu.Lock()
	if !ks2.hasMinSeenAt || ks2.minSeenAtCache != baseSeen+12 {
		ks2.ramMu.Unlock()
		t.Fatalf("expected minSeenAtCache=%d after second eviction, got %d/%v", baseSeen+12, ks2.minSeenAtCache, ks2.hasMinSeenAt)
	}
	ks2.ramMu.Unlock()

	// ClearRAMCaches / LockBiometric resets minSeenAtCache & hasMinSeenAt cleanly.
	if err := store2.LockBiometric(); err != nil {
		t.Fatalf("LockBiometric failed: %v", err)
	}
	ks2.ramMu.Lock()
	clearedOK := !ks2.hasMinSeenAt && ks2.minSeenAtCache == 0 && ks2.cachedSeenCount == 0
	ks2.ramMu.Unlock()
	if !clearedOK {
		t.Fatal("expected LockBiometric/ClearRAMCaches to reset minSeenAtCache & hasMinSeenAt")
	}
}
