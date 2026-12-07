package syncsvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/vault"
	"github.com/yellowdking/synctool/sdk/go/client"
	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

// SendToDevice executes Flow 2 paired send ("auto" | "spool" | "pipe").
func (m *Manager) sendToDevice(ctx context.Context, store *vault.Store, deviceID, deliveryMode string) (models.SyncDirectSendResult, error) {
	mode := strings.ToLower(strings.TrimSpace(deliveryMode))
	if mode == "" {
		mode = client.DeliveryAuto
	}
	if mode != client.DeliveryAuto && mode != client.DeliverySpool && mode != client.DeliveryPipe {
		return models.SyncDirectSendResult{}, fmt.Errorf("无效的投递模式: %s", deliveryMode)
	}

	h, err := m.acquireClient(store)
	if err != nil {
		return models.SyncDirectSendResult{}, FormatSyncError(err)
	}
	cli := h.cli
	relayMode := h.mode
	label, err := m.effectiveLocalLabel(store.SyncKeyStore())
	if err != nil {
		h.release()
		return models.SyncDirectSendResult{}, FormatSyncError(err)
	}
	bundle, err := store.ExportSyncBundle(label)
	if err != nil {
		h.release()
		return models.SyncDirectSendResult{}, err
	}
	parcel, cleanupParcel, err := BuildVaultParcel(bundle)
	ZeroSyncBundle(&bundle)
	if err != nil {
		h.release()
		return models.SyncDirectSendResult{}, FormatSyncError(err)
	}

	targetID := strings.TrimSpace(deviceID)
	if mode != client.DeliveryPipe {
		defer h.release()
		defer cleanupParcel()
		sendCtx, cancel := m.bindOpContext(ctx, 90*time.Second)
		defer cancel()
		res, sendErr := cli.SendToDevice(sendCtx, targetID, parcel, client.SendOptions{
			DeliveryMode: mode,
		})
		if sendErr != nil {
			if envelope.SuggestPipeMode(sendErr) {
				return models.SyncDirectSendResult{
					Status:  "suggest_pipe",
					Message: FormatSyncError(sendErr).Error(),
				}, nil
			}
			return models.SyncDirectSendResult{}, FormatSyncError(sendErr)
		}
		return models.SyncDirectSendResult{
			Status:    "sent_spool",
			MsgID:     res.MsgID,
			ExpiresAt: formatUnixRFC3339(res.ExpiresAt),
			Message:   "已发送至对方离线收件箱",
		}, nil
	}

	// Mode A Direct pipe transfer ("pipe")
	flowCtx, cancelFlow := m.bindOpContext(ctx, time.Duration(defaultFlowTTLSec+30)*time.Second)
	sess := m.registerFlow("direct", "initiator", synccrypto.ModeDirect, cancelFlow)

	go func() {
		defer h.release()
		defer cleanupParcel()
		defer cancelFlow()
		_, sendErr := cli.SendToDevice(flowCtx, targetID, parcel, client.SendOptions{
			DeliveryMode: client.DeliveryPipe,
			TTLSec:       defaultFlowTTLSec,
			IncludeRelay: relayMode == "custom",
			OnOfferReady: m.makeOfferReadyCallback(sess),
			OnProgress:   m.makeProgressCallback(sess),
		})
		if sendErr != nil {
			m.finishFlowWithError(sess, flowCtx, sendErr)
			return
		}
		m.updateFlow(sess, func(st *models.SyncFlowStatus) bool {
			if isTerminalFlowState(st.State) {
				return false
			}
			st.State = "completed"
			st.Message = "发送完成"
			return true
		})
	}()

	offer, err := m.waitOfferReady(ctx, sess)
	if err != nil {
		return models.SyncDirectSendResult{}, err
	}
	return models.SyncDirectSendResult{
		Status:    "pipe_offer_ready",
		SessionID: sess.sessionID,
		PairURI:   offer.PairURI,
		RoomCode:  offer.DisplayCode,
		ExpiresAt: formatUnixRFC3339(offer.ExpiresAt),
		Message:   "直传已就绪，请在对端扫码或输入房间码",
	}, nil
}

// StartDeviceBind starts Flow 1 pairing as Initiator (mode=1 QR OOB or mode=2 8-char+SAS).
func (m *Manager) startDeviceBind(ctx context.Context, store *vault.Store, mode int, includeRelay bool) (models.SyncFlowSession, error) {
	if mode != synccrypto.ModeQROOB && mode != synccrypto.ModeCommitSAS {
		return models.SyncFlowSession{}, errors.New("配对模式无效（支持 1=扫码 或 2=房间码+安全码）")
	}
	h, err := m.acquireClient(store)
	if err != nil {
		return models.SyncFlowSession{}, FormatSyncError(err)
	}
	label, err := m.effectiveLocalLabel(store.SyncKeyStore())
	if err != nil {
		h.release()
		return models.SyncFlowSession{}, FormatSyncError(err)
	}

	flowCtx, cancelFlow := m.bindOpContext(ctx, time.Duration(defaultFlowTTLSec+30)*time.Second)
	sess := m.registerFlow("pair", "initiator", mode, cancelFlow)

	go func() {
		defer h.release()
		defer cancelFlow()
		card, bindErr := h.cli.StartDeviceBind(flowCtx, client.PairOptions{
			Mode:         mode,
			Label:        label,
			IncludeRelay: includeRelay,
			TTLSec:       defaultFlowTTLSec,
			OnOfferReady: m.makeOfferReadyCallback(sess),
			OnSASInput:   m.makeInitiatorSASCallback(sess, flowCtx),
		})
		if bindErr != nil {
			m.finishFlowWithError(sess, flowCtx, bindErr)
			return
		}
		pd := toSyncPairedDevice(*card)
		m.updateFlow(sess, func(st *models.SyncFlowStatus) bool {
			if isTerminalFlowState(st.State) {
				return false
			}
			st.State = "completed"
			st.PairedDevice = &pd
			st.Message = "设备双向配对成功"
			return true
		})
	}()

	offer, err := m.waitOfferReady(ctx, sess)
	if err != nil {
		return models.SyncFlowSession{}, err
	}
	return models.SyncFlowSession{
		SessionID: sess.sessionID,
		Purpose:   "pair",
		Role:      "initiator",
		Mode:      mode,
		State:     "waiting_peer",
		PairURI:   offer.PairURI,
		RoomCode:  offer.DisplayCode,
		ExpiresAt: formatUnixRFC3339(offer.ExpiresAt),
	}, nil
}

func validateCodeOrPairURI(raw string) (string, *envelope.RelayProfile, bool, error) {
	trimmed := normalizeSynctoolInput(raw)
	if trimmed == "" {
		return "", nil, false, errors.New("请输入配对链接或 8 位房间码")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "synctool://") {
		if _, err := envelope.ParsePairURI(trimmed); err != nil {
			return "", nil, false, FormatSyncError(err)
		}
		embProf, hasRelay, err := client.ParseRelayFromPairURI(trimmed)
		if err != nil {
			return "", nil, false, FormatSyncError(err)
		}
		return trimmed, embProf, hasRelay, nil
	}
	if _, err := synccrypto.NormalizeRoomID(trimmed); err != nil {
		return "", nil, false, errors.New("无效的 8 位房间码格式，请检查后重试")
	}
	return trimmed, nil, false, nil
}

// AcceptDeviceBind accepts a Flow 1 pairing offer as Responder (supporting 1-scan custom relay import).
func (m *Manager) acceptDeviceBind(ctx context.Context, store *vault.Store, codeOrURI string) (models.SyncFlowSession, error) {
	cleanInput, embeddedRelay, hasRelay, err := validateCodeOrPairURI(codeOrURI)
	if err != nil {
		return models.SyncFlowSession{}, err
	}
	ks := store.SyncKeyStore()
	label, err := m.effectiveLocalLabel(ks)
	if err != nil {
		return models.SyncFlowSession{}, FormatSyncError(err)
	}

	var (
		cli        *client.Client
		sharedH    *clientHandle
		ephemTmp   string
		closeEphem bool
	)
	if hasRelay && embeddedRelay != nil {
		cli, ephemTmp, err = m.newSDKClient(store, embeddedRelay)
		if err != nil {
			return models.SyncFlowSession{}, FormatSyncError(err)
		}
		closeEphem = true
	} else {
		sharedH, err = m.acquireClient(store)
		if err != nil {
			return models.SyncFlowSession{}, FormatSyncError(err)
		}
		cli = sharedH.cli
	}

	flowCtx, cancelFlow := m.bindOpContext(ctx, time.Duration(defaultFlowTTLSec+30)*time.Second)
	sess := m.registerFlow("pair", "responder", 0, cancelFlow)

	go func() {
		defer cancelFlow()
		if sharedH != nil {
			defer sharedH.release()
		}
		if closeEphem {
			defer func() {
				cli.Close()
				if ephemTmp != "" {
					_ = os.RemoveAll(ephemTmp)
				}
			}()
		}
		card, bindErr := cli.AcceptDeviceBind(flowCtx, cleanInput, client.PairOptions{
			Label:        label,
			OnSASConfirm: m.makeResponderSASConfirmCallback(sess, flowCtx),
		})
		if bindErr != nil {
			m.finishFlowWithError(sess, flowCtx, bindErr)
			return
		}
		// Persist embedded custom relay only AFTER cryptographic handshake & card verification succeed!
		if hasRelay && embeddedRelay != nil && !store.IsLocked() {
			_ = ks.SetCustomRelay(embeddedRelay)
			m.evictActiveClient(false)
			m.restartWatchInboxIfRunning(store)
		}
		pd := toSyncPairedDevice(*card)
		m.updateFlow(sess, func(st *models.SyncFlowStatus) bool {
			if isTerminalFlowState(st.State) {
				return false
			}
			st.State = "completed"
			st.PairedDevice = &pd
			st.Message = "设备双向配对成功"
			return true
		})
	}()

	return models.SyncFlowSession{
		SessionID: sess.sessionID,
		Purpose:   "pair",
		Role:      "responder",
		State:     "waiting_peer",
	}, nil
}

// StartOneShotSend starts a Flow 1 one-shot transfer over Mode A zero-disk streaming pipe.
func (m *Manager) startOneShotSend(ctx context.Context, store *vault.Store, mode int, includeRelay bool) (models.SyncFlowSession, error) {
	if mode != synccrypto.ModeQROOB && mode != synccrypto.ModeCommitSAS {
		return models.SyncFlowSession{}, errors.New("发送模式无效（支持 1=扫码速传 或 2=房间码+安全码）")
	}
	h, err := m.acquireClient(store)
	if err != nil {
		return models.SyncFlowSession{}, FormatSyncError(err)
	}
	label, err := m.effectiveLocalLabel(store.SyncKeyStore())
	if err != nil {
		h.release()
		return models.SyncFlowSession{}, FormatSyncError(err)
	}
	bundle, err := store.ExportSyncBundle(label)
	if err != nil {
		h.release()
		return models.SyncFlowSession{}, err
	}
	serverCount := len(bundle.Servers)
	keyCount := len(bundle.SSHKeys)
	shortcutCount := len(bundle.Shortcuts)
	templateCount := len(bundle.Templates)
	tunnelCount := len(bundle.Tunnels)

	parcel, cleanupParcel, err := BuildVaultParcel(bundle)
	ZeroSyncBundle(&bundle)
	if err != nil {
		h.release()
		return models.SyncFlowSession{}, FormatSyncError(err)
	}

	flowCtx, cancelFlow := m.bindOpContext(ctx, time.Duration(defaultFlowTTLSec+60)*time.Second)
	sess := m.registerFlow("oneshot", "initiator", mode, cancelFlow)

	go func() {
		defer h.release()
		defer cleanupParcel()
		defer cancelFlow()
		_, sendErr := h.cli.StartOneShotSend(flowCtx, parcel, client.PairOptions{
			Mode:         mode,
			Label:        label,
			IncludeRelay: includeRelay,
			TTLSec:       defaultFlowTTLSec,
			OnOfferReady: m.makeOfferReadyCallback(sess),
			OnSASInput:   m.makeInitiatorSASCallback(sess, flowCtx),
			OnProgress:   m.makeProgressCallback(sess),
		})
		if sendErr != nil {
			m.finishFlowWithError(sess, flowCtx, sendErr)
			return
		}
		m.updateFlow(sess, func(st *models.SyncFlowStatus) bool {
			if isTerminalFlowState(st.State) {
				return false
			}
			st.State = "completed"
			st.Message = "发送完成"
			return true
		})
	}()

	offer, err := m.waitOfferReady(ctx, sess)
	if err != nil {
		return models.SyncFlowSession{}, err
	}
	return models.SyncFlowSession{
		SessionID:     sess.sessionID,
		Purpose:       "oneshot",
		Role:          "initiator",
		Mode:          mode,
		State:         "waiting_peer",
		PairURI:       offer.PairURI,
		RoomCode:      offer.DisplayCode,
		ExpiresAt:     formatUnixRFC3339(offer.ExpiresAt),
		ServerCount:   serverCount,
		KeyCount:      keyCount,
		ShortcutCount: shortcutCount,
		TemplateCount: templateCount,
		TunnelCount:   tunnelCount,
	}, nil
}

// StartReceive receives from a Mode A room (Flow 1 oneshot m=1/2 or Flow 2 paired direct m=0)
// and stages the verified SyncBundle into RAM preview cache for user merge/overwrite confirmation.
func (m *Manager) startReceive(ctx context.Context, store *vault.Store, codeOrURI string) (models.SyncFlowSession, error) {
	cleanInput, embeddedRelay, hasRelay, err := validateCodeOrPairURI(codeOrURI)
	if err != nil {
		return models.SyncFlowSession{}, err
	}

	var (
		cli        *client.Client
		sharedH    *clientHandle
		ephemTmp   string
		closeEphem bool
	)
	if hasRelay && embeddedRelay != nil {
		cli, ephemTmp, err = m.newSDKClient(store, embeddedRelay)
		if err != nil {
			return models.SyncFlowSession{}, FormatSyncError(err)
		}
		closeEphem = true
	} else {
		sharedH, err = m.acquireClient(store)
		if err != nil {
			return models.SyncFlowSession{}, FormatSyncError(err)
		}
		cli = sharedH.cli
	}

	flowCtx, cancelFlow := m.bindOpContext(ctx, time.Duration(defaultFlowTTLSec+60)*time.Second)
	sess := m.registerFlow("receive", "responder", 0, cancelFlow)

	go func() {
		defer cancelFlow()
		if sharedH != nil {
			defer sharedH.release()
		}
		if closeEphem {
			defer func() {
				cli.Close()
				if ephemTmp != "" {
					_ = os.RemoveAll(ephemTmp)
				}
			}()
		}

		var stagedPreview *models.SyncReceivePreview
		_, recvErr := cli.ReceiveFromRoom(flowCtx, cleanInput, func(p envelope.ReceivedParcel) error {
			bundle, decErr := DecodeReceivedParcel(p)
			if decErr != nil {
				return decErr
			}
			if m.stageFn == nil {
				ZeroSyncBundle(&bundle)
				return errors.New("预览缓存尚未初始化")
			}
			pv := m.stageFn(bundle)
			if pv.PreviewID == "" {
				return errors.New("预览缓存已关闭")
			}
			stagedPreview = &pv
			return nil
		}, client.ReceiveOptions{
			AppID:        AppID,
			OnSASConfirm: m.makeResponderSASConfirmCallback(sess, flowCtx),
			OnProgress:   m.makeProgressCallback(sess),
		})
		if recvErr != nil {
			if stagedPreview != nil && stagedPreview.PreviewID != "" {
				m.discardPreview(stagedPreview.PreviewID)
			}
			m.finishFlowWithError(sess, flowCtx, recvErr)
			return
		}
		applied := false
		m.updateFlow(sess, func(st *models.SyncFlowStatus) bool {
			if isTerminalFlowState(st.State) {
				return false
			}
			applied = true
			st.State = "ready_preview"
			st.Preview = stagedPreview
			st.Message = "接收完成"
			return true
		})
		if !applied && stagedPreview != nil && stagedPreview.PreviewID != "" {
			m.discardPreview(stagedPreview.PreviewID)
		}
	}()

	return models.SyncFlowSession{
		SessionID: sess.sessionID,
		Purpose:   "receive",
		Role:      "responder",
		State:     "waiting_peer",
	}, nil
}
