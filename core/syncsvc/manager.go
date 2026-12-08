package syncsvc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/vault"
	"github.com/yellowdking/synctool/sdk/go/client"
	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

const (
	defaultControlTimeout = 20 * time.Second
	defaultOfferWaitMax   = 20 * time.Second
	defaultFlowTTLSec     = 300
	maxTrackedFlows       = 24
)

type relayCertHealth struct {
	expiresAt         int64
	rotateRecommended bool
}

// EventEmitter forwards real-time sync state/inbox events to Wails (when ctx != nil).
type EventEmitter func(eventName string, payload any)

// PreviewStager stages decrypted SyncBundles into the app's bounded TTL RAM preview cache.
type PreviewStager func(bundle models.SyncBundle) models.SyncReceivePreview

type clientHandle struct {
	cli     *client.Client
	prof    *envelope.RelayProfile
	mode    string
	key     string
	store   *vault.Store
	tempDir string

	mu          sync.Mutex
	refs        int
	evicted     bool
	forceClosed bool
}

func (h *clientHandle) acquire() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.evicted || h.forceClosed || h.refs <= 0 {
		return false
	}
	h.refs++
	return true
}

func (h *clientHandle) release() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.refs--
	finalRef := h.refs == 0
	closeCli := finalRef && !h.forceClosed
	h.mu.Unlock()
	if closeCli && h.cli != nil {
		h.cli.Close()
	}
	if finalRef && h.tempDir != "" {
		_ = os.RemoveAll(h.tempDir)
	}
}

func (h *clientHandle) forceClose() {
	if h == nil {
		return
	}
	h.mu.Lock()
	already := h.forceClosed
	h.forceClosed = true
	h.evicted = true
	h.mu.Unlock()
	if !already {
		if h.cli != nil {
			h.cli.Close()
		}
		if h.tempDir != "" {
			_ = os.RemoveAll(h.tempDir)
		}
	}
}

// Manager coordinates synctool-v1 Client instances, two-phase Inbox watching,
// interactive Mode A pairing/oneshot/direct flows, and instant teardown on LockVault/shutdown.
type Manager struct {
	mu        sync.Mutex
	emit      EventEmitter
	stageFn   PreviewStager
	discardFn func(previewID string)

	labelMu      sync.RWMutex
	defaultLabel string

	activeHandle *clientHandle
	opCtx        context.Context
	opCancel     context.CancelFunc

	certMu     sync.RWMutex
	certHealth map[string]relayCertHealth

	watchMu      sync.Mutex
	watchCancel  context.CancelFunc
	watchStore   *vault.Store
	watchCtx     context.Context
	watchDesired bool
	watchPaused  bool
	watchSeq     uint64

	flowMu sync.Mutex
	flows  map[string]*flowSession
}

// NewManager creates a new Sync Session Manager.
func NewManager(emit EventEmitter, stageFn PreviewStager) *Manager {
	opCtx, opCancel := context.WithCancel(context.Background())
	return &Manager{
		emit:       emit,
		stageFn:    stageFn,
		opCtx:      opCtx,
		opCancel:   opCancel,
		certHealth: make(map[string]relayCertHealth),
		flows:      make(map[string]*flowSession),
	}
}

func (m *Manager) bindOpContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	baseCtx := context.Background()
	if m != nil {
		m.mu.Lock()
		if m.opCtx != nil {
			baseCtx = m.opCtx
		}
		m.mu.Unlock()
	}
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	if parent != nil {
		if pd, ok := parent.Deadline(); ok && (deadline.IsZero() || pd.Before(deadline)) {
			deadline = pd
		}
	}
	var (
		ctx    context.Context
		cancel context.CancelFunc
	)
	if !deadline.IsZero() {
		ctx, cancel = context.WithDeadline(baseCtx, deadline)
	} else {
		ctx, cancel = context.WithCancel(baseCtx)
	}
	if parent == nil {
		return ctx, cancel
	}
	if parent.Err() != nil {
		cancel()
		return ctx, cancel
	}
	if parent.Done() == nil {
		return ctx, cancel
	}
	stopParent := context.AfterFunc(parent, cancel)
	return ctx, func() {
		stopParent()
		cancel()
	}
}

// SetPreviewDiscarder registers an optional callback invoked to wipe staged RAM previews
// if a receive flow fails or is cancelled after DecodeReceivedParcel ran.
func (m *Manager) SetPreviewDiscarder(fn func(previewID string)) {
	m.mu.Lock()
	m.discardFn = fn
	m.mu.Unlock()
}

// SetPreviewClearer is an alias of SetPreviewDiscarder.
func (m *Manager) SetPreviewClearer(fn func(previewID string)) { m.SetPreviewDiscarder(fn) }

// SetDefaultDeviceLabel overrides the fallback device name (e.g. UIDevice name on iOS).
func (m *Manager) SetDefaultDeviceLabel(name string) {
	if m == nil {
		return
	}
	trimmed := truncateRunes(name, 64)
	m.labelMu.Lock()
	m.defaultLabel = trimmed
	m.labelMu.Unlock()
}

func (m *Manager) fallbackDeviceLabel() string {
	if m != nil {
		m.labelMu.RLock()
		lbl := m.defaultLabel
		m.labelMu.RUnlock()
		if lbl != "" {
			return lbl
		}
	}
	return resolveHostLabel()
}

func (m *Manager) discardPreview(previewID string) {
	if strings.TrimSpace(previewID) == "" {
		return
	}
	m.mu.Lock()
	fn := m.discardFn
	m.mu.Unlock()
	if fn != nil {
		fn(previewID)
	}
}

func resolveHostLabel() string {
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return truncateRunes(h, 64)
	}
	return defaultDeviceLabel()
}

func (m *Manager) effectiveLocalLabel(ks *vault.VaultSyncKeyStore) (string, error) {
	lbl, err := ks.GetLocalLabel()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(lbl) != "" {
		return truncateRunes(lbl, 64), nil
	}
	return m.fallbackDeviceLabel(), nil
}

func relayCacheKey(prof *envelope.RelayProfile, label string) string {
	if prof == nil {
		return ""
	}
	pins, _ := envelope.NormalizeSPKIPins(prof.SPKIPins, prof.SPKISHA256, prof.SPKIPin)
	return prof.Endpoint + "|" + prof.TLSMode + "|" + strings.Join(pins, ",") + "|" + prof.AccessKey + "|" + label
}

func (m *Manager) recordCertHealth(relayID string, expiresAt int64, rotate bool) {
	if relayID == "" || expiresAt <= 0 {
		return
	}
	m.certMu.Lock()
	m.certHealth[relayID] = relayCertHealth{
		expiresAt:         expiresAt,
		rotateRecommended: rotate,
	}
	m.certMu.Unlock()
}

func (m *Manager) getCertHealth(relayID string) relayCertHealth {
	m.certMu.RLock()
	defer m.certMu.RUnlock()
	return m.certHealth[relayID]
}

func (m *Manager) emitEvent(name string, payload any) {
	if m != nil && m.emit != nil {
		m.emit(name, payload)
	}
}

func (m *Manager) newSDKClient(store *vault.Store, prof *envelope.RelayProfile) (*client.Client, string, error) {
	ks := store.SyncKeyStore()
	label, err := m.effectiveLocalLabel(ks)
	if err != nil {
		return nil, "", err
	}
	tmpDir := filepath.Join(os.TempDir(), "gssh-synctool-"+uuid.NewString())
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, "", envelope.WrapError(envelope.ErrCodeStorageIO, false, 0, "create synctool temp dir", err)
	}
	cli, err := client.New(client.Config{
		AppID:       AppID,
		DeviceLabel: label,
		Platform:    currentSyncPlatform(),
		Relay:       prof,
		KeyStore:    ks,
		TempDir:     tmpDir,
		OnCertExpiring: func(ev envelope.RelayCertExpiringEvent) {
			m.recordCertHealth(ev.RelayID, ev.ExpiresAt, true)
		},
	})
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, "", err
	}
	return cli, tmpDir, nil
}

func (m *Manager) acquireClient(store *vault.Store) (*clientHandle, error) {
	if store != nil && store.IsLocked() {
		return nil, errVaultLocked
	}
	if store == nil {
		return nil, envelope.NewError(envelope.ErrCodeKeystoreError, false, 0, "vault store is nil", nil)
	}
	ks := store.SyncKeyStore()
	prof, mode, err := ResolveActiveRelay(ks)
	if err != nil {
		return nil, err
	}
	if mode == "disabled" || prof == nil {
		return nil, ErrRelayDisabled
	}
	label, err := m.effectiveLocalLabel(ks)
	if err != nil {
		return nil, err
	}
	key := relayCacheKey(prof, label)

	m.mu.Lock()
	if m.activeHandle != nil && m.activeHandle.store == store && m.activeHandle.key == key && m.activeHandle.acquire() {
		h := m.activeHandle
		m.mu.Unlock()
		return h, nil
	}
	oldH := m.activeHandle
	m.activeHandle = nil
	if oldH != nil {
		oldH.mu.Lock()
		oldH.evicted = true
		oldH.mu.Unlock()
	}
	m.mu.Unlock()
	if oldH != nil {
		oldH.release()
	}

	cli, tmpDir, err := m.newSDKClient(store, prof)
	if err != nil {
		return nil, err
	}
	newH := &clientHandle{
		cli:     cli,
		prof:    prof,
		mode:    mode,
		key:     key,
		store:   store,
		tempDir: tmpDir,
		refs:    2, // 1 for m.activeHandle + 1 for caller
	}

	m.mu.Lock()
	if m.activeHandle != nil && m.activeHandle.store == store && m.activeHandle.key == key && m.activeHandle.acquire() {
		keep := m.activeHandle
		m.mu.Unlock()
		cli.Close()
		_ = os.RemoveAll(tmpDir)
		return keep, nil
	}
	displaced := m.activeHandle
	if displaced != nil {
		displaced.mu.Lock()
		displaced.evicted = true
		displaced.mu.Unlock()
	}
	m.activeHandle = newH
	m.mu.Unlock()

	if displaced != nil {
		displaced.release()
	}
	return newH, nil
}

func (m *Manager) evictActiveClient(force bool) {
	m.mu.Lock()
	oldH := m.activeHandle
	m.activeHandle = nil
	if oldH != nil {
		oldH.mu.Lock()
		oldH.evicted = true
		oldH.mu.Unlock()
	}
	m.mu.Unlock()

	if oldH != nil {
		if force {
			oldH.forceClose()
		}
		oldH.release()
	}
}

// CloseAllOnLock cancels all active interactive flows and WatchInbox SSE streams,
// closes the active synctool Client (zeroing derived keys & wiping staging files),
// and clears RAM caches on VaultSyncKeyStore.
func (m *Manager) CloseAllOnLock() {
	if m == nil {
		return
	}
	m.mu.Lock()
	oldOpCancel := m.opCancel
	m.opCtx, m.opCancel = context.WithCancel(context.Background())
	var st *vault.Store
	if m.activeHandle != nil {
		st = m.activeHandle.store
	}
	m.mu.Unlock()

	m.StopWatchInbox()
	m.cancelAllFlows("已锁定配置文件，同步已中断")
	if oldOpCancel != nil {
		oldOpCancel()
	}

	m.evictActiveClient(true)
	if st != nil {
		st.SyncKeyStore().ClearRAMCaches()
	}
}

func toSyncPairedDevice(c envelope.DeviceCard) models.SyncPairedDevice {
	return models.SyncPairedDevice{
		DeviceID: c.DeviceID,
		Label:    c.Label,
		Platform: c.Platform,
		RelayID:  c.RelayID,
		IssuedAt: c.IssuedAt,
		PairedAt: c.PairedAt,
	}
}

// GetRelayStatus returns the active relay status DTO without performing any network I/O.
func (m *Manager) GetRelayStatus(store *vault.Store) (models.SyncRelayStatus, error) {
	if store != nil && store.IsLocked() {
		return models.SyncRelayStatus{}, errVaultLocked
	}
	if store == nil {
		return models.SyncRelayStatus{}, FormatSyncError(envelope.NewError(envelope.ErrCodeKeystoreError, false, 0, "vault store is nil", nil))
	}
	ks := store.SyncKeyStore()
	prof, mode, err := ResolveActiveRelay(ks)
	if err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	officialUnlocked, err := ks.IsOfficialRelayUnlocked()
	if err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	if mode == "disabled" || prof == nil {
		return BuildRelayStatus(nil, "disabled", false, 0, false), nil
	}
	ch := m.getCertHealth(prof.RelayID)
	return BuildRelayStatus(prof, mode, officialUnlocked, ch.expiresAt, ch.rotateRecommended), nil
}

// GetOverview returns local device ID/label, active relay status (secret-redacted), and paired devices.
func (m *Manager) GetOverview(store *vault.Store) (models.SyncOverview, error) {
	relayStatus, err := m.GetRelayStatus(store)
	if err != nil {
		return models.SyncOverview{}, err
	}
	ks := store.SyncKeyStore()
	seed, err := ks.LoadOrCreateMasterSeed()
	if err != nil {
		return models.SyncOverview{}, FormatSyncError(err)
	}
	dk, err := synccrypto.DeriveDeviceKeys(seed[:])
	clear(seed[:])
	if err != nil {
		return models.SyncOverview{}, FormatSyncError(err)
	}
	deviceID := dk.DeviceID
	dk.Zero()

	label, err := m.effectiveLocalLabel(ks)
	if err != nil {
		return models.SyncOverview{}, FormatSyncError(err)
	}
	cards, err := ks.ListDevices()
	if err != nil {
		return models.SyncOverview{}, FormatSyncError(err)
	}
	devices := make([]models.SyncPairedDevice, 0, len(cards))
	for _, c := range cards {
		devices = append(devices, toSyncPairedDevice(c))
	}
	srvCnt, keyCnt, scCnt, tplCnt, tunCnt := store.ItemCounts()
	return models.SyncOverview{
		LocalDeviceID:    deviceID,
		LocalDeviceLabel: label,
		Relay:            relayStatus,
		PairedDevices:    devices,
		ServerCount:      srvCnt,
		KeyCount:         keyCnt,
		ShortcutCount:    scCnt,
		TemplateCount:    tplCnt,
		TunnelCount:      tunCnt,
	}, nil
}

// SetCustomRelay validates and persists a custom synctool://relay URI (or resets to default/disabled when rawURI == "").
func (m *Manager) SetCustomRelay(store *vault.Store, rawURI string) (models.SyncRelayStatus, error) {
	if store != nil && store.IsLocked() {
		return models.SyncRelayStatus{}, errVaultLocked
	}
	if store == nil {
		return models.SyncRelayStatus{}, FormatSyncError(envelope.NewError(envelope.ErrCodeKeystoreError, false, 0, "vault store is nil", nil))
	}
	ks := store.SyncKeyStore()
	trimmed := normalizeSynctoolInput(rawURI)
	if trimmed == "" {
		if err := ks.SetCustomRelay(nil); err != nil {
			return models.SyncRelayStatus{}, FormatSyncError(err)
		}
		officialUnlocked, err := ks.IsOfficialRelayUnlocked()
		if err != nil {
			return models.SyncRelayStatus{}, FormatSyncError(err)
		}
		m.cancelAllFlows("中继已切换，请重新发起")
		m.evictActiveClient(false)
		m.restartWatchInboxIfRunning(store)
		if !officialUnlocked {
			return BuildRelayStatus(nil, "disabled", false, 0, false), nil
		}
		def, err := BuiltInRelayProfile()
		if err != nil {
			return models.SyncRelayStatus{}, FormatSyncError(err)
		}
		ch := m.getCertHealth(def.RelayID)
		return BuildRelayStatus(def, "default", true, ch.expiresAt, ch.rotateRecommended), nil
	}

	prof, err := envelope.ParseRelayURI(trimmed)
	if err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	if err := ks.SetCustomRelay(prof); err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	officialUnlocked, err := ks.IsOfficialRelayUnlocked()
	if err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	m.cancelAllFlows("中继已切换，请重新发起")
	m.evictActiveClient(false)
	m.restartWatchInboxIfRunning(store)
	ch := m.getCertHealth(prof.RelayID)
	return BuildRelayStatus(prof, "custom", officialUnlocked, ch.expiresAt, ch.rotateRecommended), nil
}

// UnlockOfficialRelay verifies the unlock passphrase in constant time, enables OfficialRelayUnlocked in the encrypted vault,
// clears any custom relay so official relay ("default") becomes active immediately, and restarts WatchInbox if desired.
func (m *Manager) unlockOfficialRelay(store *vault.Store, code string) (models.SyncRelayStatus, error) {
	if store == nil || store.IsLocked() {
		return models.SyncRelayStatus{}, errors.New("配置文件已锁定，请先输入解锁密码")
	}
	ks := store.SyncKeyStore()
	if _, err := ks.IsOfficialRelayUnlocked(); err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	if !verifyOfficialUnlockCode(code) {
		return models.SyncRelayStatus{}, ErrWrongUnlockCode
	}
	def, err := BuiltInRelayProfile()
	if err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	if err := ks.SetOfficialRelayUnlocked(true); err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	if err := ks.SetCustomRelay(nil); err != nil {
		return models.SyncRelayStatus{}, FormatSyncError(err)
	}
	m.cancelAllFlows("中继已切换，请重新发起")
	m.evictActiveClient(false)
	m.restartWatchInboxIfRunning(store)
	ch := m.getCertHealth(def.RelayID)
	return BuildRelayStatus(def, "default", true, ch.expiresAt, ch.rotateRecommended), nil
}

// TestRelay probes connectivity, capabilities, RTT, clock skew, and TLS cert expiration on rawURI (or active relay if empty).
func (m *Manager) testRelay(ctx context.Context, store *vault.Store, rawURI string) (models.SyncPingInfo, error) {
	var (
		prof *envelope.RelayProfile
		err  error
	)
	if trimmed := normalizeSynctoolInput(rawURI); trimmed != "" {
		prof, err = envelope.ParseRelayURI(trimmed)
		if err != nil {
			return models.SyncPingInfo{}, FormatSyncError(err)
		}
	} else {
		if store == nil || store.IsLocked() {
			return models.SyncPingInfo{}, errors.New("配置文件已锁定，请先输入解锁密码")
		}
		var mode string
		prof, mode, err = ResolveActiveRelay(store.SyncKeyStore())
		if err != nil {
			return models.SyncPingInfo{}, FormatSyncError(err)
		}
		if mode == "disabled" || prof == nil {
			return models.SyncPingInfo{}, ErrRelayDisabled
		}
	}

	tmpCli, err := client.New(client.Config{
		AppID:    AppID,
		Platform: currentSyncPlatform(),
		Relay:    prof,
		KeyStore: envelope.NewMemoryKeyStore(),
	})
	if err != nil {
		return models.SyncPingInfo{}, FormatSyncError(err)
	}
	defer tmpCli.Close()

	pingCtx, cancel := m.bindOpContext(ctx, 12*time.Second)
	defer cancel()

	pingRes, err := tmpCli.Ping(pingCtx)
	if err != nil {
		return models.SyncPingInfo{}, FormatSyncError(err)
	}
	spoolMode := pingRes.SpoolBackend
	if caps, cErr := tmpCli.Capabilities(pingCtx); cErr == nil && caps != nil {
		if spoolMode == "" {
			spoolMode = caps.Spool.Backend
		}
		if !caps.Spool.Enabled && spoolMode == "" {
			spoolMode = "off"
		}
	}
	if spoolMode == "" {
		spoolMode = "off"
	}
	m.recordCertHealth(prof.RelayID, pingRes.CertExpiresAt, pingRes.CertRotateRecommended)

	return models.SyncPingInfo{
		RTTMs:                 pingRes.RTTMs,
		Profile:               pingRes.Profile,
		SpoolMode:             spoolMode,
		ClockOffsetSec:        pingRes.ClockOffsetSec,
		CertExpiresAt:         formatUnixRFC3339(pingRes.CertExpiresAt),
		CertRotateRecommended: pingRes.CertRotateRecommended,
	}, nil
}

// SetDeviceLabel updates the local device's human-readable label (1..64 UTF-8 chars, or "" to reset to hostname).
func (m *Manager) SetDeviceLabel(store *vault.Store, label string) error {
	trimmed := strings.TrimSpace(label)
	if trimmed != "" && utf8.RuneCountInString(trimmed) > 64 {
		return errors.New("设备名称长度不能超过 64 个字符")
	}
	if err := store.SyncKeyStore().SetLocalLabel(trimmed); err != nil {
		return FormatSyncError(err)
	}
	// Gracefully evict cached client so future sends advertise the new label while
	// any in-flight transfer keeps its staging temp directory until completion.
	m.evictActiveClient(false)
	m.restartWatchInboxIfRunning(store)
	return nil
}
