package main

import (
	"github.com/yellowdking/GravitySSH/core/models"
)

func (a *App) GetVaultLockState() (models.VaultLockState, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return models.VaultLockState{}, err
	}
	return store.LockState(), nil
}

func (a *App) UnlockVault(password string) error {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return err
	}
	return store.Unlock(password)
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
	a.cancelAllShortcutRuns()
	a.cancelAllSyncOnLock()
	if sshMgr != nil {
		sshMgr.CloseAll()
	}
	if a.syncCache != nil {
		a.syncCache.clear("")
	}
	return nil
}

func (a *App) SetVaultPassword(currentPassword, newPassword string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return store.SetPassword(currentPassword, newPassword)
}

func (a *App) GetVaultSecurityInfo() (models.VaultSecurityInfo, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return models.VaultSecurityInfo{}, err
	}
	return store.SecurityInfo(), nil
}
