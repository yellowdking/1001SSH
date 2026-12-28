package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/syncsvc"
	"github.com/yellowdking/1001SSH/core/vault"
)

func (a *App) currentLockState(store *vault.Store) models.VaultLockState {
	st := store.LockState()
	if !st.Locked && a.screenLocked.Load() && st.HasPassword {
		st.Locked = true
		st.ScreenLocked = true
	}
	return st
}

func (a *App) GetVaultLockState() (models.VaultLockState, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return models.VaultLockState{}, err
	}
	a.checkAutoLockOnce(time.Now())
	return a.currentLockState(store), nil
}

func (a *App) UnlockVault(password string) error {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return err
	}
	if store.IsLocked() {
		a.resetUserActivity()
		if err := store.Unlock(password); err != nil {
			return err
		}
		a.screenLocked.Store(false)
	} else if a.screenLocked.Load() {
		if err := store.VerifyPassword(password); err != nil {
			return err
		}
		a.resetUserActivity()
		a.screenLocked.Store(false)
	} else {
		if err := store.Unlock(password); err != nil {
			return err
		}
	}
	a.resetUserActivity()
	a.syncCachedSettings(store)
	if a.webdavMgr != nil {
		a.webdavMgr.TriggerCatchUpIfNeeded()
	}
	return nil
}

// LockVault immediately locks the vault store first (gating all new RPCs and wiping
// decrypted secrets from memory), then terminates active shortcut runners, sync flows,
// and SSH/SFTP sessions.
func (a *App) LockVault() error {
	store, sshMgr, _, err := a.readyDeps()
	if err != nil {
		return err
	}
	if err := store.Lock(); err != nil {
		return err
	}
	a.screenLocked.Store(false)
	a.cancelAllShortcutRuns()
	a.resetComposeThrottle()
	a.cancelAllSyncOnLock()
	if a.webdavMgr != nil {
		a.webdavMgr.CancelOnLock()
	}
	if sshMgr != nil {
		sshMgr.CloseAll()
	}
	if a.syncCache != nil {
		a.syncCache.Clear("")
	}
	diag.DefaultRecorder().Clear()
	a.emitEvent("vault:locked", a.currentLockState(store))
	return nil
}

// LockApp locks the UI and gates backend RPCs while keeping active SSH sessions,
// SFTP transfers, and port-forwarding tunnels alive; when no active connections
// exist, it delegates to full LockVault.
func (a *App) LockApp() error {
	store, sshMgr, _, err := a.readyDeps()
	if err != nil {
		return err
	}
	if !store.LockState().HasPassword {
		return errors.New("未设置解锁密码，无法手动锁定配置文件")
	}
	if a.isAppLocked(store) {
		return nil
	}
	if sshMgr != nil && sshMgr.HasActiveConnections() {
		a.screenLocked.Store(true)
		a.cancelAllShortcutRuns()
		a.resetComposeThrottle()
		a.cancelAllSyncOnLock()
		a.emitEvent("vault:locked", a.currentLockState(store))
		return nil
	}
	return a.LockVault()
}

// ResetVaultWithBackup backs up the existing encrypted vault file, resets in-memory sessions,
// sync caches, and diagnostics, and initializes a fresh unlocked vault.
func (a *App) ResetVaultWithBackup() (string, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return "", err
	}
	vaultPath := store.LockState().VaultPath

	a.cancelAllShortcutRuns()
	a.resetComposeThrottle()
	a.cancelAllSyncOnLock()
	if a.webdavMgr != nil {
		a.webdavMgr.CancelOnLock()
	}

	a.mu.Lock()
	if a.closing {
		a.mu.Unlock()
		return "", fmt.Errorf("应用正在关闭")
	}
	oldSSH := a.sshMgr
	oldStore := a.store
	oldCache := a.syncCache
	a.sshMgr = nil
	a.store = nil
	a.syncCache = syncsvc.NewPreviewCache()
	a.mu.Unlock()

	if oldSSH != nil {
		oldSSH.CloseAll()
	}
	if oldCache != nil {
		oldCache.Close()
	}
	if oldStore != nil {
		_ = oldStore.Close()
	}
	diag.DefaultRecorder().Clear()

	restoreExisting := func() {
		if reopened, rErr := vault.Open(vaultPath, nil); rErr == nil {
			a.mu.RLock()
			sink := a.eventSink
			a.mu.RUnlock()
			reSSH := a.newSSHManager(reopened, sink)
			a.mu.Lock()
			if !a.closing {
				a.store = reopened
				a.sshMgr = reSSH
				a.bindStoreHooks(reopened)
			} else {
				_ = reopened.Close()
			}
			a.mu.Unlock()
		}
	}

	backupPath := fmt.Sprintf("%s.bak.%d", vaultPath, time.Now().Unix())
	for {
		if _, statErr := os.Stat(backupPath); os.IsNotExist(statErr) {
			break
		}
		backupPath = fmt.Sprintf("%s.bak.%d", vaultPath, time.Now().UnixNano())
	}

	if raw, readErr := os.ReadFile(vaultPath); readErr == nil {
		writeErr := os.WriteFile(backupPath, raw, 0o600)
		clear(raw)
		if writeErr != nil {
			restoreExisting()
			return "", fmt.Errorf("备份配置文件失败: %w", writeErr)
		}
		_ = os.Remove(vaultPath)
	} else if !os.IsNotExist(readErr) {
		restoreExisting()
		return "", fmt.Errorf("读取旧配置文件失败: %w", readErr)
	}
	_ = os.Remove(vaultPath + ".bak")

	newStore, err := vault.Open(vaultPath, nil)
	if err != nil {
		return "", fmt.Errorf("重建配置文件失败: %w", err)
	}
	a.mu.RLock()
	sink := a.eventSink
	a.mu.RUnlock()
	newSSH := a.newSSHManager(newStore, sink)

	a.mu.Lock()
	if a.closing {
		a.mu.Unlock()
		_ = newStore.Close()
		return "", fmt.Errorf("应用正在关闭")
	}
	a.store = newStore
	a.sshMgr = newSSH
	a.screenLocked.Store(false)
	a.mu.Unlock()
	a.bindStoreHooks(newStore)

	return backupPath, nil
}

func (a *App) SetVaultPassword(currentPassword, newPassword string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	if err := store.SetPassword(currentPassword, newPassword); err != nil {
		return err
	}
	if newPassword == "" {
		a.screenLocked.Store(false)
	}
	return nil
}

func (a *App) GetVaultSecurityInfo() (models.VaultSecurityInfo, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return models.VaultSecurityInfo{}, err
	}
	info := store.SecurityInfo()
	if a.isAppLocked(store) {
		info.KeyCount = 0
		info.ShortcutCount = 0
		info.ServerCount = 0
		info.TemplateCount = 0
		info.TunnelCount = 0
	}
	return info, nil
}
