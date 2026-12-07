package syncsvc

import (
	"context"
	"errors"
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/vault"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

const diagDomain = "sync"

// diagCodeFor maps an arbitrary sync error to a stable diag code.
func diagCodeFor(err error) diag.ErrorCode {
	if err == nil {
		return diag.OK
	}
	var ce *diag.CodedError
	if errors.As(err, &ce) && ce.Code != "" {
		return ce.Code
	}
	switch {
	case errors.Is(err, ErrRelayDisabled):
		return diag.ErrSyncDisabled
	case errors.Is(err, ErrWrongUnlockCode):
		return diag.ErrSyncGateLocked
	case errors.Is(err, errVaultLocked):
		return diag.ErrVaultLocked
	}
	if se, ok := envelope.AsSyncError(err); ok {
		switch se.Code {
		case envelope.ErrCodeTLSPinMismatch, envelope.ErrCodeTLSCertInvalid:
			return diag.ErrSyncPin
		case envelope.ErrCodeAuthFailed, envelope.ErrCodeUnauthorizedToken, envelope.ErrCodeDeviceUntrusted:
			return diag.ErrSyncAuth
		case envelope.ErrCodeCryptoHandshakeFailed, envelope.ErrCodeCryptoDecryptFailed,
			envelope.ErrCodeCryptoSignatureInvalid, envelope.ErrCodeHashMismatch,
			envelope.ErrCodeStreamTruncated, envelope.ErrCodeManifestInvalid:
			return diag.ErrSyncParcel
		case envelope.ErrCodeKeystoreError, envelope.ErrCodeStorageIO:
			return diag.ErrInternal
		}
		return diag.ErrSyncNetwork
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return diag.ErrSyncNetwork
	}
	return diag.ErrSyncNetwork
}

// FormatSyncError scrubs secrets, translates SyncError codes into UI text and tags the result with a diag code.
// The returned error string equals the translated UI text.
func FormatSyncError(err error) error {
	if err == nil {
		return nil
	}
	return diag.Wrap(diagCodeFor(err), diagDomain, "format", "", formatSyncErrorText(err))
}

func recordSyncInfo(stage string, started time.Time, detail string) {
	diag.DefaultRecorder().RecordInfo(diagDomain, stage, time.Since(started).Milliseconds(), detail)
}

// traceSync runs fn, records its outcome under stage (never secrets) and tags errors with a diag code.
func traceSync[T any](stage string, fn func() (T, error)) (T, error) {
	started := time.Now()
	v, err := fn()
	if err != nil {
		var ce *diag.CodedError
		if !errors.As(err, &ce) {
			err = diag.Wrap(diagCodeFor(err), diagDomain, stage, "", err)
		}
		diag.DefaultRecorder().RecordError(diagDomain, stage, time.Since(started).Milliseconds(), err)
		return v, err
	}
	recordSyncInfo(stage, started, "ok")
	return v, nil
}

func traceSyncErr(stage string, fn func() error) error {
	_, err := traceSync(stage, func() (struct{}, error) { return struct{}{}, fn() })
	return err
}

// TestRelay pings a custom (rawURI) or the active relay and returns latency info.
func (m *Manager) TestRelay(ctx context.Context, store *vault.Store, rawURI string) (models.SyncPingInfo, error) {
	return traceSync("relay.test", func() (models.SyncPingInfo, error) { return m.testRelay(ctx, store, rawURI) })
}

// UnlockOfficialRelay verifies the unlock gate and enables the official relay.
func (m *Manager) UnlockOfficialRelay(store *vault.Store, code string) (models.SyncRelayStatus, error) {
	return traceSync("relay.unlock", func() (models.SyncRelayStatus, error) { return m.unlockOfficialRelay(store, code) })
}

// ListInbox lists inbox manifest summaries.
func (m *Manager) ListInbox(ctx context.Context, store *vault.Store) ([]models.SyncInboxItem, error) {
	return traceSync("inbox.list", func() ([]models.SyncInboxItem, error) { return m.listInbox(ctx, store) })
}

// ApplyInboxItem downloads, imports and burns an inbox item.
func (m *Manager) ApplyInboxItem(ctx context.Context, store *vault.Store, itemID, importMode string) (models.SyncImportSummary, error) {
	return traceSync("inbox.apply", func() (models.SyncImportSummary, error) {
		return m.applyInboxItem(ctx, store, itemID, importMode)
	})
}

// DismissInboxItem ACK-burns an inbox item without importing.
func (m *Manager) DismissInboxItem(ctx context.Context, store *vault.Store, itemID string) error {
	return traceSyncErr("inbox.dismiss", func() error { return m.dismissInboxItem(ctx, store, itemID) })
}

// RevokeDevice revokes a paired device.
func (m *Manager) RevokeDevice(ctx context.Context, store *vault.Store, deviceID string) error {
	return traceSyncErr("device.revoke", func() error { return m.revokeDevice(ctx, store, deviceID) })
}

// SendToDevice sends the vault to a paired device.
func (m *Manager) SendToDevice(ctx context.Context, store *vault.Store, deviceID, deliveryMode string) (models.SyncDirectSendResult, error) {
	return traceSync("send.paired", func() (models.SyncDirectSendResult, error) {
		return m.sendToDevice(ctx, store, deviceID, deliveryMode)
	})
}

// StartDeviceBind starts the initiator side of device pairing.
func (m *Manager) StartDeviceBind(ctx context.Context, store *vault.Store, mode int, includeRelay bool) (models.SyncFlowSession, error) {
	return traceSync("pair.start", func() (models.SyncFlowSession, error) {
		return m.startDeviceBind(ctx, store, mode, includeRelay)
	})
}

// AcceptDeviceBind starts the responder side of device pairing.
func (m *Manager) AcceptDeviceBind(ctx context.Context, store *vault.Store, codeOrURI string) (models.SyncFlowSession, error) {
	return traceSync("pair.accept", func() (models.SyncFlowSession, error) {
		return m.acceptDeviceBind(ctx, store, codeOrURI)
	})
}

// StartOneShotSend starts a one-shot send flow.
func (m *Manager) StartOneShotSend(ctx context.Context, store *vault.Store, mode int, includeRelay bool) (models.SyncFlowSession, error) {
	return traceSync("send.oneshot", func() (models.SyncFlowSession, error) {
		return m.startOneShotSend(ctx, store, mode, includeRelay)
	})
}

// StartReceive starts a receive flow.
func (m *Manager) StartReceive(ctx context.Context, store *vault.Store, codeOrURI string) (models.SyncFlowSession, error) {
	return traceSync("receive.start", func() (models.SyncFlowSession, error) {
		return m.startReceive(ctx, store, codeOrURI)
	})
}
