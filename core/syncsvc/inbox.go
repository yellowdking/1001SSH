package syncsvc

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/vault"
	"github.com/yellowdking/synctool/sdk/go/client"
	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

// ListInbox lists Phase-1 Manifest summaries in this device's Mode B mailbox without downloading blobs.
func (m *Manager) listInbox(ctx context.Context, store *vault.Store) ([]models.SyncInboxItem, error) {
	if store != nil && store.IsLocked() {
		return nil, errVaultLocked
	}
	if store == nil {
		return nil, FormatSyncError(envelope.NewError(envelope.ErrCodeKeystoreError, false, 0, "vault store is nil", nil))
	}
	if prof, mode, rErr := ResolveActiveRelay(store.SyncKeyStore()); rErr != nil {
		return nil, FormatSyncError(rErr)
	} else if mode == "disabled" || prof == nil {
		return []models.SyncInboxItem{}, nil
	}
	h, err := m.acquireClient(store)
	if err != nil {
		return nil, FormatSyncError(err)
	}
	defer h.release()
	reqCtx, cancel := m.bindOpContext(ctx, defaultControlTimeout)
	defer cancel()

	previews, err := h.cli.ListInbox(reqCtx, AppID)
	if err != nil {
		if envelope.IsCode(err, envelope.ErrCodeSpoolDisabled) {
			return []models.SyncInboxItem{}, nil
		}
		return nil, FormatSyncError(err)
	}

	ks := store.SyncKeyStore()
	out := make([]models.SyncInboxItem, 0, len(previews))
	for _, pv := range previews {
		item := models.SyncInboxItem{
			ItemID:         pv.ItemID,
			MsgID:          pv.Manifest.MsgID,
			SenderDeviceID: pv.Manifest.Sender.DeviceID,
			SenderLabel:    pv.Manifest.Sender.Label,
			SenderPlatform: pv.Manifest.Sender.Platform,
			CreatedAt:      pv.CreatedAt,
			ExpiresAt:      pv.ExpiresAt,
			TotalBytes:     pv.TotalBytes,
		}
		if card, _ := ks.GetDevice(pv.Manifest.Sender.DeviceID); card != nil && !card.Revoked {
			if strings.TrimSpace(card.Label) != "" {
				item.SenderLabel = card.Label
			}
			if strings.TrimSpace(card.Platform) != "" {
				item.SenderPlatform = card.Platform
			}
		} else {
			item.PairingBroken = true
		}
		if pv.Manifest.Schema != Schema {
			item.ErrorMessage = "不支持的数据格式"
		} else {
			ps := ParseManifestParcelSummary(pv.Manifest)
			item.ServerCount = ps.ServerCount
			item.KeyCount = ps.KeyCount
			item.ShortcutCount = ps.ShortcutCount
			item.TemplateCount = ps.TemplateCount
			item.TunnelCount = ps.TunnelCount
			if item.SenderPlatform == "" {
				item.SenderPlatform = ps.SourcePlatform
			}
			if item.SenderLabel == "" {
				item.SenderLabel = ps.SourceDevice
			}
		}
		out = append(out, item)
	}
	return out, nil
}

// StartWatchInbox starts a background SSE/Long-Poll inbox watcher emitting "sync:inbox_updated".
func (m *Manager) StartWatchInbox(ctx context.Context, store *vault.Store) error {
	if store != nil && store.IsLocked() {
		return errVaultLocked
	}
	if store == nil {
		return FormatSyncError(envelope.NewError(envelope.ErrCodeKeystoreError, false, 0, "vault store is nil", nil))
	}
	prof, mode, err := ResolveActiveRelay(store.SyncKeyStore())
	if err != nil {
		return FormatSyncError(err)
	}
	if mode == "disabled" || prof == nil {
		m.watchMu.Lock()
		cancel := m.watchCancel
		m.watchCancel = nil
		m.watchDesired = true
		m.watchPaused = false
		m.watchStore = store
		m.watchCtx = ctx
		m.watchSeq++
		m.watchMu.Unlock()
		if cancel != nil {
			cancel()
		}
		return nil
	}

	m.watchMu.Lock()
	if m.watchCancel != nil && m.watchStore == store {
		m.watchDesired = true
		m.watchPaused = false
		m.watchCtx = ctx
		m.watchMu.Unlock()
		return nil
	}
	m.watchDesired = true
	m.watchPaused = false
	m.watchStore = store
	m.watchCtx = ctx
	m.watchSeq++
	mySeq := m.watchSeq
	m.watchMu.Unlock()

	h, err := m.acquireClient(store)
	if err != nil {
		m.watchMu.Lock()
		if m.watchSeq == mySeq && m.watchCancel == nil {
			m.watchDesired = false
			m.watchStore = nil
			m.watchCtx = nil
		}
		m.watchMu.Unlock()
		return FormatSyncError(err)
	}

	m.watchMu.Lock()
	if !m.watchDesired || m.watchSeq != mySeq || m.watchStore != store {
		m.watchMu.Unlock()
		h.release()
		return nil
	}
	if m.watchCancel != nil {
		m.watchCancel()
		m.watchCancel = nil
	}
	watchCtx, cancel := context.WithCancel(ctx)
	m.watchCancel = cancel
	m.watchMu.Unlock()

	go func() {
		defer h.release()
		_ = h.cli.WatchInbox(watchCtx, func(ev client.InboxWatchEvent) error {
			if watchCtx.Err() != nil || store.IsLocked() {
				return context.Canceled
			}
			m.emitEvent("sync:inbox_updated", map[string]any{
				"itemId":     ev.ItemID,
				"totalBytes": ev.TotalBytes,
				"createdAt":  ev.CreatedAt,
				"expiresAt":  ev.ExpiresAt,
			})
			return nil
		})
		m.watchMu.Lock()
		if m.watchSeq == mySeq {
			m.watchCancel = nil
		}
		m.watchMu.Unlock()
	}()
	return nil
}

// StopWatchInbox cancels any running WatchInbox background stream.
func (m *Manager) StopWatchInbox() {
	m.watchMu.Lock()
	m.watchSeq++
	cancel := m.watchCancel
	m.watchCancel = nil
	m.watchDesired = false
	m.watchPaused = false
	m.watchStore = nil
	m.watchCtx = nil
	m.watchMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// PauseWatchInbox temporarily cancels the active WatchInbox stream while preserving the desired state.
func (m *Manager) PauseWatchInbox() {
	m.watchMu.Lock()
	m.watchSeq++
	m.watchPaused = true
	cancel := m.watchCancel
	m.watchCancel = nil
	m.watchMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ResumeWatchInbox restores WatchInbox if it was desired before PauseWatchInbox.
func (m *Manager) ResumeWatchInbox() {
	m.watchMu.Lock()
	shouldStart := m.watchDesired && m.watchStore != nil && m.watchCtx != nil && m.watchCancel == nil
	m.watchPaused = false
	store := m.watchStore
	parentCtx := m.watchCtx
	m.watchMu.Unlock()
	if shouldStart && parentCtx.Err() == nil && !store.IsLocked() {
		_ = m.StartWatchInbox(parentCtx, store)
	}
}

// RestartWatchInboxIfDesired forces a clean WatchInbox restart when desired and not paused.
func (m *Manager) RestartWatchInboxIfDesired() {
	m.watchMu.Lock()
	store := m.watchStore
	m.watchMu.Unlock()
	if store != nil {
		m.restartWatchInboxIfRunning(store)
	}
}

func (m *Manager) restartWatchInboxIfRunning(store *vault.Store) {
	m.watchMu.Lock()
	wasWatching := m.watchDesired && !m.watchPaused && m.watchStore == store
	parentCtx := m.watchCtx
	cancel := m.watchCancel
	m.watchCancel = nil
	m.watchSeq++
	m.watchMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if wasWatching && parentCtx != nil && parentCtx.Err() == nil && store != nil && !store.IsLocked() {
		_ = m.StartWatchInbox(parentCtx, store)
	}
}

// ApplyInboxItem downloads & verifies part_id=1 via FetchParcel, imports into vault.Store, and ACK-burns the relay item.
func (m *Manager) applyInboxItem(ctx context.Context, store *vault.Store, itemID, importMode string) (models.SyncImportSummary, error) {
	if strings.TrimSpace(itemID) == "" {
		return models.SyncImportSummary{}, errors.New("收件箱条目 ID 不能为空")
	}
	cleanMode := strings.ToLower(strings.TrimSpace(importMode))
	if cleanMode == "" {
		cleanMode = "merge"
	}
	if cleanMode != "merge" && cleanMode != "overwrite" {
		return models.SyncImportSummary{}, errors.New("无效的导入模式，请选择安全合并或覆盖导入")
	}

	h, err := m.acquireClient(store)
	if err != nil {
		return models.SyncImportSummary{}, FormatSyncError(err)
	}
	defer h.release()

	fetchCtx, cancel := m.bindOpContext(ctx, 2*time.Minute)
	defer cancel()

	var summary models.SyncImportSummary
	_, err = h.cli.FetchParcel(fetchCtx, strings.TrimSpace(itemID), func(p envelope.ReceivedParcel) error {
		bundle, decErr := DecodeReceivedParcel(p)
		if decErr != nil {
			return decErr
		}
		defer ZeroSyncBundle(&bundle)
		sum, impErr := store.ImportSyncBundle(bundle, cleanMode)
		if impErr != nil {
			return impErr
		}
		summary = sum
		return nil
	}, client.ReceiveOptions{AppID: AppID})
	if err != nil {
		return models.SyncImportSummary{}, FormatSyncError(err)
	}
	return summary, nil
}

// DismissInboxItem physically burns an unwanted spool item via Ed25519-signed /ack without downloading blobs.
func (m *Manager) dismissInboxItem(ctx context.Context, store *vault.Store, itemID string) error {
	cleanID := strings.TrimSpace(itemID)
	if cleanID == "" {
		return errors.New("收件箱条目 ID 不能为空")
	}
	h, err := m.acquireClient(store)
	if err != nil {
		return FormatSyncError(err)
	}
	defer h.release()
	prof := h.prof
	ks := store.SyncKeyStore()
	seed, err := ks.LoadOrCreateMasterSeed()
	if err != nil {
		return FormatSyncError(err)
	}
	dk, err := synccrypto.DeriveDeviceKeys(seed[:])
	clear(seed[:])
	if err != nil {
		return FormatSyncError(err)
	}
	defer dk.Zero()
	mk, err := dk.DeriveMailboxKeys(prof.RelayID)
	if err != nil {
		return FormatSyncError(err)
	}
	defer mk.Zero()

	reqCtx, cancel := m.bindOpContext(ctx, defaultControlTimeout)
	defer cancel()

	if err := ackSpoolItemDirect(reqCtx, prof, mk.MailboxID, mk.AuthPriv, cleanID, h.cli.ClockOffsetSec(), h.cli.SetClockOffsetSec); err != nil {
		return FormatSyncError(err)
	}
	if cached, _ := ks.GetCachedManifest(cleanID); cached != nil && cached.Manifest.MsgID != "" {
		_ = ks.MarkSeenMsgID(cached.Manifest.MsgID, cached.Manifest.CreatedAt, time.Now().Unix())
	}
	_ = ks.DeleteCachedManifest(cleanID)
	return nil
}

// RevokeDevice performs 2-phase single-device revocation on VaultSyncKeyStore and the active relay.
func (m *Manager) revokeDevice(ctx context.Context, store *vault.Store, deviceID string) error {
	h, err := m.acquireClient(store)
	if err != nil {
		return FormatSyncError(err)
	}
	defer h.release()
	reqCtx, cancel := m.bindOpContext(ctx, defaultControlTimeout)
	defer cancel()
	if err := h.cli.RevokeDevice(reqCtx, strings.TrimSpace(deviceID)); err != nil {
		return FormatSyncError(err)
	}
	return nil
}
