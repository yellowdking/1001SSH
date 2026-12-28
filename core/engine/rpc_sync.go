package engine

import (
	"errors"
	"strings"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshclient"
	"github.com/yellowdking/1001SSH/core/syncsvc"
	"github.com/yellowdking/1001SSH/core/vault"
)

func reconcileEngineTunnels(store *vault.Store, sshMgr *sshclient.Manager) {
	if store == nil || sshMgr == nil || store.IsLocked() {
		return
	}
	servers := store.ListServers()
	validServers := make(map[string]bool, len(servers))
	for _, s := range servers {
		validServers[s.ID] = true
	}
	sshMgr.ReconcileTunnels(store.ListTunnels(""), validServers)
}

func (e *Engine) cancelAllSyncOnLock() {
	e.bumpInboxEpochAndStopRefresh()
	if e.syncMgr != nil {
		e.syncMgr.CloseAllOnLock()
	}
	e.mu.RLock()
	sc := e.syncCache
	e.mu.RUnlock()
	if sc != nil {
		sc.Clear("")
	}
}

func (e *Engine) clearStagedSyncPreview(previewID string) {
	id := strings.TrimSpace(previewID)
	if id == "" {
		return
	}
	e.mu.RLock()
	scCache := e.syncCache
	e.mu.RUnlock()
	if scCache != nil {
		scCache.Clear(id)
	}
}

func (e *Engine) buildSyncPreview(bundle models.SyncBundle) models.SyncReceivePreview {
	if _, err := e.unlockedStore(); err != nil {
		syncsvc.ZeroSyncBundle(&bundle)
		return models.SyncReceivePreview{}
	}
	e.mu.RLock()
	scCache := e.syncCache
	e.mu.RUnlock()
	if scCache == nil {
		syncsvc.ZeroSyncBundle(&bundle)
		return models.SyncReceivePreview{}
	}
	sc := len(bundle.Servers)
	kc := len(bundle.SSHKeys)
	shc := len(bundle.Shortcuts)
	tc := len(bundle.Templates)
	tunc := len(bundle.Tunnels)
	ver := bundle.SchemaVersion
	exp := bundle.ExportedAt
	plat := bundle.SourcePlatform
	dev := bundle.SourceDevice
	id := scCache.Put(bundle)
	if id == "" {
		return models.SyncReceivePreview{}
	}
	return models.SyncReceivePreview{
		PreviewID:      id,
		SchemaVersion:  ver,
		ExportedAt:     exp,
		SourcePlatform: plat,
		SourceDevice:   dev,
		ServerCount:    sc,
		KeyCount:       kc,
		ShortcutCount:  shc,
		TemplateCount:  tc,
		TunnelCount:    tunc,
	}
}

func (e *Engine) dispatchSyncRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "getSyncOverview":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		ov, err := e.syncMgr.GetOverview(store)
		return ov, true, err

	case "setCustomSyncRelay":
		var req struct {
			RawURI string `json:"rawUri"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		e.bumpInboxEpoch()
		st, err := e.syncMgr.SetCustomRelay(store, req.RawURI)
		return st, true, err

	case "unlockOfficialSyncRelay":
		var req struct {
			Code string `json:"code"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		e.bumpInboxEpoch()
		st, err := e.syncMgr.UnlockOfficialRelay(store, req.Code)
		return st, true, err

	case "testSyncRelay":
		var req struct {
			RawURI string `json:"rawUri"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		info, err := e.syncMgr.TestRelay(e.bgContext(), store, req.RawURI)
		return info, true, err

	case "setSyncDeviceLabel":
		var req struct {
			Label string `json:"label"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		return true, true, e.syncMgr.SetDeviceLabel(store, req.Label)

	case "listSyncInbox":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		e.bumpInboxEpoch()
		items, err := e.syncMgr.ListInbox(e.bgContext(), store)
		if items == nil {
			items = []models.SyncInboxItem{}
		}
		return items, true, err

	case "startWatchSyncInbox":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		return true, true, e.syncMgr.StartWatchInbox(e.bgContext(), store)

	case "restartWatchSyncInbox":
		if _, err := e.unlockedStore(); err != nil {
			return nil, true, err
		}
		e.syncMgr.RestartWatchInboxIfDesired()
		return true, true, nil

	case "stopWatchSyncInbox":
		e.syncMgr.StopWatchInbox()
		return true, true, nil

	case "sendSyncToDevice":
		var req struct {
			DeviceID     string `json:"deviceId"`
			DeliveryMode string `json:"deliveryMode"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		res, err := e.syncMgr.SendToDevice(e.bgContext(), store, req.DeviceID, req.DeliveryMode)
		return res, true, err

	case "applyInboxSync":
		var req struct {
			ItemID     string `json:"itemId"`
			ImportMode string `json:"importMode"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		e.bumpInboxEpoch()
		sum, err := e.syncMgr.ApplyInboxItem(e.bgContext(), store, req.ItemID, req.ImportMode)
		if err == nil {
			reconcileEngineTunnels(store, sshMgr)
		}
		return sum, true, err

	case "dismissInboxItem":
		var req struct {
			ItemID string `json:"itemId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		e.bumpInboxEpoch()
		return true, true, e.syncMgr.DismissInboxItem(e.bgContext(), store, req.ItemID)

	case "revokeSyncDevice":
		var req struct {
			DeviceID string `json:"deviceId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		return true, true, e.syncMgr.RevokeDevice(e.bgContext(), store, req.DeviceID)

	case "startSyncDeviceBind":
		var req struct {
			Mode         int  `json:"mode"`
			IncludeRelay bool `json:"includeRelay"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		sess, err := e.syncMgr.StartDeviceBind(e.bgContext(), store, req.Mode, req.IncludeRelay)
		return sess, true, err

	case "acceptSyncDeviceBind":
		var req struct {
			CodeOrURI string `json:"codeOrUri"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		sess, err := e.syncMgr.AcceptDeviceBind(e.bgContext(), store, req.CodeOrURI)
		return sess, true, err

	case "startSyncOneShotSend":
		var req struct {
			Mode         int  `json:"mode"`
			IncludeRelay bool `json:"includeRelay"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		sess, err := e.syncMgr.StartOneShotSend(e.bgContext(), store, req.Mode, req.IncludeRelay)
		return sess, true, err

	case "startSyncReceive":
		var req struct {
			CodeOrURI string `json:"codeOrUri"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		sess, err := e.syncMgr.StartReceive(e.bgContext(), store, req.CodeOrURI)
		return sess, true, err

	case "getSyncFlowStatus":
		var req struct {
			SessionID string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if _, err := e.unlockedStore(); err != nil {
			return nil, true, err
		}
		st, err := e.syncMgr.GetFlowStatus(req.SessionID)
		return st, true, err

	case "submitSyncSASInput":
		var req struct {
			SessionID string `json:"sessionId"`
			SASCode   string `json:"sasCode"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if _, err := e.unlockedStore(); err != nil {
			return nil, true, err
		}
		return true, true, e.syncMgr.SubmitSASInput(req.SessionID, req.SASCode)

	case "confirmSyncSAS":
		var req struct {
			SessionID string `json:"sessionId"`
			Approved  bool   `json:"approved"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if _, err := e.unlockedStore(); err != nil {
			return nil, true, err
		}
		return true, true, e.syncMgr.ConfirmSAS(req.SessionID, req.Approved)

	case "cancelSyncFlow":
		var req struct {
			SessionID string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		return true, true, e.syncMgr.CancelFlow(req.SessionID)

	case "applySyncReceive":
		var req struct {
			PreviewID string `json:"previewId"`
			Mode      string `json:"mode"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		e.mu.RLock()
		scCache := e.syncCache
		e.mu.RUnlock()
		if scCache == nil {
			return nil, true, errors.New("同步缓存未初始化")
		}
		bundle, ok, inProgress := scCache.Claim(req.PreviewID)
		if inProgress {
			return nil, true, errors.New("同步预览正在导入，请勿重复提交")
		}
		if !ok {
			return nil, true, errors.New("预览已过期或已导入，请重新接收")
		}
		defer syncsvc.ZeroSyncBundle(&bundle)

		sum, err := store.ImportSyncBundle(bundle, req.Mode)
		if err != nil {
			scCache.Release(req.PreviewID)
			return nil, true, err
		}
		scCache.Clear(req.PreviewID)
		reconcileEngineTunnels(store, sshMgr)
		return sum, true, nil

	case "clearSyncPreview":
		var req struct {
			PreviewID string `json:"previewId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		e.mu.RLock()
		scCache := e.syncCache
		e.mu.RUnlock()
		if scCache != nil {
			scCache.Clear(req.PreviewID)
		}
		return true, true, nil

	default:
		return nil, false, nil
	}
}
