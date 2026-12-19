package main

import (
	"github.com/yellowdking/1001SSH/core/models"
)

func (a *App) ListVaultSnapshots() ([]models.VaultSnapshotInfo, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	list, err := store.ListSnapshots()
	if list == nil {
		list = []models.VaultSnapshotInfo{}
	}
	return list, err
}

func (a *App) CreateVaultSnapshot(reason string) (models.VaultSnapshotInfo, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.VaultSnapshotInfo{}, err
	}
	return store.CreateSnapshot(reason)
}

func (a *App) RestoreVaultSnapshot(id string) (models.VaultSnapshotInfo, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.VaultSnapshotInfo{}, err
	}
	sshMgr.StopAllTunnels()
	info, err := store.RestoreSnapshot(id)
	if err != nil {
		return models.VaultSnapshotInfo{}, err
	}
	a.syncCachedSettings(store)
	return info, nil
}

func (a *App) DeleteVaultSnapshot(id string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return store.DeleteSnapshot(id)
}
