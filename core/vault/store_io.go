package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

func (s *Store) saveLocked() error {
	return s.saveLockedInternal(true)
}

func (s *Store) saveLockedInternal(notifyMutation bool) error {
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	if s.hasPassword && (len(s.pwSalt) == 0 || len(s.pwKey) == 0) {
		return errors.New("加密密钥状态异常，请重新解锁配置文件")
	}
	if s.data.Version < vaultSchemaVersion {
		s.data.Version = vaultSchemaVersion
	}
	plain, err := json.Marshal(s.data)
	if err != nil {
		return fmt.Errorf("marshal vault: %w", err)
	}
	defer clear(plain)

	var sealed []byte
	if s.hasPassword {
		sealed, err = s.enc.SealV2WithCachedKey(plain, s.pwSalt, s.pwKey)
	} else {
		sealed, err = s.enc.SealV2WithCachedKey(plain, nil, nil)
	}
	if err != nil {
		return fmt.Errorf("encrypt vault: %w", err)
	}

	if err := writeFileAtomic(s.filePath, sealed); err != nil {
		return err
	}
	if s.flushTimer != nil {
		s.flushTimer.Stop()
		s.flushTimer = nil
	}
	s.flushFailures = 0
	s.dirty = false
	if notifyMutation && s.onConfigMutated != nil &&
		s.data.WebDAV.Enabled &&
		strings.TrimSpace(s.data.WebDAV.URL) != "" &&
		s.data.WebDAV.SyncPassword != "" {
		if vaultSyncableDigestLocked(s.data) != s.data.WebDAV.LastSyncDigest {
			fn := s.onConfigMutated
			go fn()
		}
	}
	return nil
}

// writeFileAtomic writes data to a unique temp file in the target directory,
// flushes it to disk via Sync+Close, and replaces targetPath without ever
// deleting the existing vault file before the new copy is safely in place.
func writeFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp vault: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp vault: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp vault: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp vault: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp vault: %w", err)
	}

	bakPath := vaultBackupPath(targetPath)

	// Retry direct rename briefly to absorb transient Windows AV/indexer locks.
	var renameErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*20) * time.Millisecond)
		}
		renameErr = os.Rename(tmpPath, targetPath)
		if renameErr == nil {
			cleanupTmp = false
			_ = os.Remove(bakPath)
			return nil
		}
	}

	// Safe backup-and-swap fallback: move old file to deterministic vault.gsv.bak
	// instead of deleting it, and restore or report if moving the new temp file fails.
	if _, statErr := os.Stat(targetPath); statErr == nil {
		_ = os.Remove(bakPath)
		if bakErr := os.Rename(targetPath, bakPath); bakErr == nil {
			if err2 := os.Rename(tmpPath, targetPath); err2 == nil {
				cleanupTmp = false
				_ = os.Remove(bakPath)
				return nil
			} else {
				if restoreErr := os.Rename(bakPath, targetPath); restoreErr != nil {
					return fmt.Errorf("commit vault file: %w (restore backup failed: %v; backup preserved at %s)", err2, restoreErr, bakPath)
				}
				return fmt.Errorf("commit vault file: %w", err2)
			}
		} else {
			return fmt.Errorf("commit vault file: %w (backup rename failed: %v)", renameErr, bakErr)
		}
	}
	return fmt.Errorf("commit vault file: %w", renameErr)
}

func (s *Store) scheduleFlushLocked() {
	if s.closed {
		return
	}
	s.dirty = true
	if s.flushTimer != nil {
		return
	}
	delay := s.flushDelay
	if delay <= 0 {
		delay = defaultRecordFlushDelay
	}
	s.startFlushTimerLocked(delay)
}

func (s *Store) nextFlushRetryDelayLocked() time.Duration {
	base := s.flushDelay
	if base <= 0 {
		base = defaultRecordFlushDelay
	}
	maxDelay := s.maxRetryDelay
	if maxDelay <= 0 {
		maxDelay = maxFlushRetryDelay
	}
	delay := base
	for i := 0; i < s.flushFailures && delay < maxDelay; i++ {
		if delay > maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	return delay
}

func (s *Store) startFlushTimerLocked(delay time.Duration) {
	if s.closed {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(delay, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.flushTimer != t {
			return
		}
		s.flushTimer = nil
		if s.closed || !s.dirty || s.locked {
			return
		}
		if err := s.saveLocked(); err != nil {
			s.flushFailures++
			s.startFlushTimerLocked(s.nextFlushRetryDelayLocked())
		}
	})
	s.flushTimer = t
}

// Flush immediately persists any coalesced dirty writes (such as recent command history).
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.flushTimer != nil {
		s.flushTimer.Stop()
		s.flushTimer = nil
	}
	if !s.dirty || s.locked {
		return nil
	}
	return s.saveLocked()
}

// Close flushes pending writes, stops background timers, and zeros cached key material.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if s.flushTimer != nil {
		s.flushTimer.Stop()
		s.flushTimer = nil
	}
	var err error
	if s.dirty && !s.locked {
		err = s.saveLocked()
	}
	s.closed = true
	clear(s.pwKey)
	clear(s.pwSalt)
	s.pwKey = nil
	s.pwSalt = nil
	clearVaultDataSecrets(&s.data)
	if s.syncKS != nil {
		s.syncKS.ClearRAMCaches()
	}
	return err
}

func (s *Store) SecurityInfo() models.VaultSecurityInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.enc.Protector()
	return models.VaultSecurityInfo{
		Encrypted:     true,
		Engine:        p.EngineName(),
		MachineBound:  p.IsMachineBound(),
		UserBound:     p.IsUserBound(),
		VaultPath:     s.filePath,
		KeyCount:      len(s.data.SSHKeys),
		ShortcutCount: len(s.data.Shortcuts),
		ServerCount:   len(s.data.Servers),
		TemplateCount: len(s.data.Templates),
		TunnelCount:   len(s.data.Tunnels),
	}
}

func (s *Store) GetSecurityInfo() models.VaultSecurityInfo {
	return s.SecurityInfo()
}

func (s *Store) ItemCounts() (servers, keys, shortcuts, templates, tunnels int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.Servers), len(s.data.SSHKeys), len(s.data.Shortcuts), len(s.data.Templates), len(s.data.Tunnels)
}
