package engine

import (
	"strings"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/vault"
)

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
		sshMgr.StopAllTunnels()
		info, err := store.RestoreSnapshot(req.ID)
		return info, true, err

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

	case "exportVaultBackup":
		var req struct {
			Password string `json:"password"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		e.mu.RLock()
		devName := e.deviceName
		e.mu.RUnlock()
		raw, meta, err := store.ExportBackupBytes(devName, req.Password)
		if err != nil {
			return nil, true, err
		}
		content := string(raw)
		clear(raw)
		return models.BackupExportRPCResult{
			Content:       content,
			Encrypted:     meta.Encrypted,
			ServerCount:   meta.ServerCount,
			KeyCount:      meta.KeyCount,
			ShortcutCount: meta.ShortcutCount,
			TemplateCount: meta.TemplateCount,
			TunnelCount:   meta.TunnelCount,
		}, true, nil

	case "inspectVaultBackup":
		var req struct {
			Content string `json:"content"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if _, err := e.unlockedStore(); err != nil {
			return nil, true, err
		}
		res, err := vault.InspectBackupBytes([]byte(req.Content))
		return res, true, err

	case "importVaultBackup":
		var req struct {
			Content  string `json:"content"`
			Password string `json:"password"`
			Mode     string `json:"mode"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if strings.EqualFold(strings.TrimSpace(req.Mode), "overwrite") {
			sshMgr.StopAllTunnels()
		}
		summary, err := store.ImportBackupBytes([]byte(req.Content), req.Password, req.Mode)
		if err != nil {
			return nil, true, err
		}
		reconcileEngineTunnels(store, sshMgr)
		return summary, true, nil

	default:
		return nil, false, nil
	}
}
