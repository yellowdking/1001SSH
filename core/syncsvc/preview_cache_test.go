package syncsvc

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

func samplePreviewTestBundle() models.SyncBundle {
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

func TestPreviewCacheCloneIsolationEvictionAndZeroing(t *testing.T) {
	cache := NewPreviewCache()
	defer cache.Close()

	orig := samplePreviewTestBundle()
	id1 := cache.Put(orig)
	if id1 == "" {
		t.Fatal("expected non-empty preview ID")
	}
	ZeroSyncBundle(&orig)

	cloned, ok := cache.PeekClone(id1)
	if !ok {
		t.Fatal("expected PeekClone to find id1")
	}
	defer ZeroSyncBundle(&cloned)
	if len(cloned.Servers) != 1 || cloned.Servers[0].Password != "s3cr3t-password" ||
		len(cloned.SSHKeys) != 1 || cloned.SSHKeys[0].Passphrase != "key-pass" {
		t.Fatalf("unexpected PeekClone bundle: %+v", cloned)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 100 {
			raw, err := json.Marshal(cloned)
			if err != nil {
				t.Errorf("marshal failed: %v", err)
				return
			}
			var dec models.SyncBundle
			if err := json.Unmarshal(raw, &dec); err != nil || len(dec.Servers) != 1 {
				t.Errorf("unmarshal mismatch: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		cache.Clear(id1)
	}()
	wg.Wait()

	if _, ok := cache.PeekClone(id1); ok {
		t.Fatal("expected id1 cleared")
	}

	var ids []string
	for range maxSyncPreviewEntries + 3 {
		ids = append(ids, cache.Put(samplePreviewTestBundle()))
	}
	if _, ok := cache.PeekClone(ids[0]); ok {
		t.Fatal("expected oldest preview evicted past maxSyncPreviewEntries")
	}
	if _, ok := cache.PeekClone(ids[len(ids)-1]); !ok {
		t.Fatal("expected newest preview retained")
	}
}

func TestPreviewCacheClaimExclusiveAndRetrySemantics(t *testing.T) {
	cache := NewPreviewCache()
	defer cache.Close()

	id := cache.Put(samplePreviewTestBundle())

	b1, ok1, inProg1 := cache.Claim(id)
	if !ok1 || inProg1 || len(b1.Servers) != 1 {
		t.Fatalf("first Claim failed: ok=%v inProg=%v servers=%d", ok1, inProg1, len(b1.Servers))
	}
	ZeroSyncBundle(&b1)

	// Concurrent second claim must be rejected as in-progress.
	_, ok2, inProg2 := cache.Claim(id)
	if ok2 || !inProg2 {
		t.Fatalf("second Claim should report inProgress: ok=%v inProg=%v", ok2, inProg2)
	}

	// Releasing after an import failure permits retry.
	cache.Release(id)
	b3, ok3, inProg3 := cache.Claim(id)
	if !ok3 || inProg3 || len(b3.Servers) != 1 {
		t.Fatalf("retry Claim after Release failed: ok=%v inProg=%v", ok3, inProg3)
	}
	ZeroSyncBundle(&b3)

	// Clearing all (e.g., on vault lock) invalidates even an in-progress preview; Release must not revive it.
	cache.Clear("")
	cache.Release(id)
	if _, ok, inProg := cache.Claim(id); ok || inProg {
		t.Fatalf("cleared preview must not be claimable: ok=%v inProg=%v", ok, inProg)
	}
}

func TestPreviewCacheTTLExpiration(t *testing.T) {
	cache := NewPreviewCache()
	defer cache.Close()

	id := cache.Put(samplePreviewTestBundle())
	cache.mu.Lock()
	e := cache.entries[id]
	e.expiresAt = time.Now().Add(-time.Second)
	cache.entries[id] = e
	cache.mu.Unlock()

	if _, ok := cache.PeekClone(id); ok {
		t.Fatal("expected expired preview to be pruned on PeekClone")
	}
}
