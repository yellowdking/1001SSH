package syncsvc

import (
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/1001SSH/core/models"
)

const (
	syncPreviewTTL        = 10 * time.Minute
	maxSyncPreviewEntries = 8
)

type previewEntry struct {
	bundle    models.SyncBundle
	expiresAt time.Time
	seq       uint64
	inUse     bool
}

func cloneSyncBundle(b models.SyncBundle) models.SyncBundle {
	cp := b
	if b.Servers != nil {
		cp.Servers = make([]models.ServerConfig, len(b.Servers))
		copy(cp.Servers, b.Servers)
		for i := range cp.Servers {
			if cp.Servers[i].LastConnectedAt != nil {
				t := *cp.Servers[i].LastConnectedAt
				cp.Servers[i].LastConnectedAt = &t
			}
		}
	}
	if b.SSHKeys != nil {
		cp.SSHKeys = make([]models.SSHKeyRecord, len(b.SSHKeys))
		copy(cp.SSHKeys, b.SSHKeys)
	}
	if b.Shortcuts != nil {
		cp.Shortcuts = make([]models.CommandShortcut, len(b.Shortcuts))
		copy(cp.Shortcuts, b.Shortcuts)
	}
	if b.Templates != nil {
		cp.Templates = make([]models.BuiltinTemplate, len(b.Templates))
		copy(cp.Templates, b.Templates)
	}
	if b.Tunnels != nil {
		cp.Tunnels = make([]models.TunnelRule, len(b.Tunnels))
		copy(cp.Tunnels, b.Tunnels)
	}
	if b.Tombstones != nil {
		cp.Tombstones = make(map[string]string, len(b.Tombstones))
		for k, v := range b.Tombstones {
			cp.Tombstones[k] = v
		}
	}
	return cp
}

// PreviewCache holds decrypted incoming sync bundles in RAM with TTL expiration,
// bounded capacity, defensive cloning, zeroization, and exclusive claim semantics
// so the same preview cannot be imported concurrently twice.
type PreviewCache struct {
	mu      sync.Mutex
	entries map[string]previewEntry
	nextSeq uint64
	timer   *time.Timer
	closed  bool
}

func NewPreviewCache() *PreviewCache {
	return &PreviewCache{
		entries: make(map[string]previewEntry),
	}
}

func (c *PreviewCache) Put(bundle models.SyncBundle) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		ZeroSyncBundle(&bundle)
		return ""
	}
	now := time.Now()
	c.pruneLocked(now)
	for len(c.entries) >= maxSyncPreviewEntries {
		var oldestKey string
		var oldestExp time.Time
		var oldestSeq uint64
		for k, v := range c.entries {
			if v.inUse {
				continue
			}
			if oldestKey == "" || v.expiresAt.Before(oldestExp) || (v.expiresAt.Equal(oldestExp) && v.seq < oldestSeq) {
				oldestKey = k
				oldestExp = v.expiresAt
				oldestSeq = v.seq
			}
		}
		if oldestKey == "" {
			// Fallback if all entries are somehow inUse.
			for k, v := range c.entries {
				if oldestKey == "" || v.expiresAt.Before(oldestExp) || (v.expiresAt.Equal(oldestExp) && v.seq < oldestSeq) {
					oldestKey = k
					oldestExp = v.expiresAt
					oldestSeq = v.seq
				}
			}
		}
		if oldestKey == "" {
			break
		}
		victim := c.entries[oldestKey]
		ZeroSyncBundle(&victim.bundle)
		delete(c.entries, oldestKey)
	}
	c.nextSeq++
	id := uuid.NewString()
	c.entries[id] = previewEntry{
		bundle:    cloneSyncBundle(bundle),
		expiresAt: now.Add(syncPreviewTTL),
		seq:       c.nextSeq,
	}
	ZeroSyncBundle(&bundle)
	c.rescheduleLocked(now)
	return id
}

func (c *PreviewCache) PeekClone(id string) (models.SyncBundle, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.pruneLocked(now)
	entry, ok := c.entries[strings.TrimSpace(id)]
	c.rescheduleLocked(now)
	if !ok {
		return models.SyncBundle{}, false
	}
	return cloneSyncBundle(entry.bundle), true
}

// Claim atomically marks a preview as in-progress and returns a defensive clone.
// If another import is already running for the same preview, inProgress is true.
func (c *PreviewCache) Claim(id string) (bundle models.SyncBundle, ok bool, inProgress bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.pruneLocked(now)
	cleanID := strings.TrimSpace(id)
	entry, exists := c.entries[cleanID]
	c.rescheduleLocked(now)
	if !exists {
		return models.SyncBundle{}, false, false
	}
	if entry.inUse {
		return models.SyncBundle{}, false, true
	}
	entry.inUse = true
	c.entries[cleanID] = entry
	return cloneSyncBundle(entry.bundle), true, false
}

// Release clears the in-progress mark after a failed import so the caller may retry
// within the same unlock session before TTL expiration. If the preview was cleared
// (e.g., on lock) or expired, Release is a no-op.
func (c *PreviewCache) Release(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.pruneLocked(now)
	cleanID := strings.TrimSpace(id)
	if entry, exists := c.entries[cleanID]; exists {
		entry.inUse = false
		c.entries[cleanID] = entry
	}
	c.rescheduleLocked(now)
}

func (c *PreviewCache) Clear(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		for k, e := range c.entries {
			ZeroSyncBundle(&e.bundle)
			delete(c.entries, k)
		}
	} else if e, ok := c.entries[cleanID]; ok {
		ZeroSyncBundle(&e.bundle)
		delete(c.entries, cleanID)
	}
	c.rescheduleLocked(time.Now())
}

func (c *PreviewCache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	for k, e := range c.entries {
		ZeroSyncBundle(&e.bundle)
		delete(c.entries, k)
	}
}

func (c *PreviewCache) pruneLocked(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.expiresAt) {
			ZeroSyncBundle(&e.bundle)
			delete(c.entries, k)
		}
	}
}

func (c *PreviewCache) rescheduleLocked(now time.Time) {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.closed || len(c.entries) == 0 {
		return
	}
	var earliest time.Time
	for _, e := range c.entries {
		if earliest.IsZero() || e.expiresAt.Before(earliest) {
			earliest = e.expiresAt
		}
	}
	d := time.Until(earliest)
	if d < 10*time.Millisecond {
		d = 10 * time.Millisecond
	}
	c.timer = time.AfterFunc(d, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed {
			return
		}
		now := time.Now()
		c.pruneLocked(now)
		c.rescheduleLocked(now)
	})
}
