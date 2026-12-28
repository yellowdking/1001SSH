package engine

import "github.com/yellowdking/1001SSH/core/models"

func (e *Engine) dispatchSnapshotsRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "listVaultSnapshots":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		list, err := store.ListSnapshots()
		if list == nil {
			list = []models.VaultSnapshotInfo{}
		}
		return list, true, err

	case "createVaultSnapshot":
		var req struct {
			Reason string `json:"reason"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		info, err := store.CreateSnapshot(req.Reason)
		return info, true, err

	case "restoreVaultSnapshot":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		info, err := store.RestoreSnapshot(req.ID)
		if err != nil {
			return info, true, err
		}
		sshMgr.StopAllTunnels()
		return info, true, nil

	case "deleteVaultSnapshot":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		if err := store.DeleteSnapshot(req.ID); err != nil {
			return nil, true, err
		}
		return true, true, nil

	default:
		return nil, false, nil
	}
}
