package webdavsync

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/vault"
)

const (
	defaultAutoSyncDebounce   = 2500 * time.Millisecond
	RemoteBackupExistsErrCode = "ERR_WEBDAV_REMOTE_EXISTS:"
)

// Manager orchestrates debounced automatic WebDAV sync, manual sync, restore,
// and status notifications while serializing network operations safely.
type Manager struct {
	storeFn    func() *vault.Store
	appVersion string
	emitStatus func(models.WebDAVSyncView)

	debounceDelay time.Duration

	stateMu   sync.Mutex
	timer     *time.Timer
	pending   bool
	syncing   bool
	lastError string
	cancelCur context.CancelFunc

	syncSem chan struct{}
}

func NewManager(storeFn func() *vault.Store, appVersion string, emitStatus func(models.WebDAVSyncView)) *Manager {
	return &Manager{
		storeFn:       storeFn,
		appVersion:    strings.TrimSpace(appVersion),
		emitStatus:    emitStatus,
		debounceDelay: defaultAutoSyncDebounce,
		syncSem:       make(chan struct{}, 1),
	}
}

func (m *Manager) lockSync(ctx context.Context) error {
	select {
	case m.syncSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) unlockSync() {
	<-m.syncSem
}

func (m *Manager) SetAppVersion(v string) {
	m.stateMu.Lock()
	if clean := strings.TrimSpace(v); clean != "" {
		m.appVersion = clean
	}
	m.stateMu.Unlock()
}

func (m *Manager) currentAppVersion() string {
	m.stateMu.Lock()
	v := m.appVersion
	m.stateMu.Unlock()
	return v
}

func (m *Manager) SetDebounceDelayForTest(d time.Duration) {
	m.stateMu.Lock()
	if d > 0 {
		m.debounceDelay = d
	}
	m.stateMu.Unlock()
}

func (m *Manager) StatusOverlay(view models.WebDAVSyncView) models.WebDAVSyncView {
	m.stateMu.Lock()
	view.Syncing = m.syncing
	view.LastError = m.lastError
	m.stateMu.Unlock()
	return view
}

func (m *Manager) emitCurrentView() {
	if m.emitStatus == nil || m.storeFn == nil {
		return
	}
	store := m.storeFn()
	if store == nil {
		return
	}
	view, err := store.GetWebDAVView()
	if err != nil {
		return
	}
	m.emitStatus(m.StatusOverlay(view))
}

func (m *Manager) setSyncState(syncing bool, lastErr string) {
	m.stateMu.Lock()
	m.syncing = syncing
	m.lastError = strings.TrimSpace(lastErr)
	m.stateMu.Unlock()
	m.emitCurrentView()
}

// ScheduleAutoSync arms/resets the debounce timer after a config mutation.
// Safe to invoke from inside vault mutation hooks (never acquires store.mu).
func (m *Manager) ScheduleAutoSync() {
	m.stateMu.Lock()
	m.pending = true
	if m.timer != nil {
		m.timer.Stop()
	}
	delay := m.debounceDelay
	if delay <= 0 {
		delay = defaultAutoSyncDebounce
	}
	var t *time.Timer
	t = time.AfterFunc(delay, func() {
		m.stateMu.Lock()
		if m.timer != t {
			m.stateMu.Unlock()
			return
		}
		m.timer = nil
		m.pending = false
		m.stateMu.Unlock()
		_ = m.runUpload(context.Background(), true, false)
	})
	m.timer = t
	m.stateMu.Unlock()
}

// TriggerCatchUpIfNeeded schedules an immediate background sync if WebDAV auto-sync
// was previously paired (LastSyncDigest != "") and local config has unsynced edits.
func (m *Manager) TriggerCatchUpIfNeeded() {
	if m.storeFn == nil {
		return
	}
	store := m.storeFn()
	if store == nil || store.IsLocked() {
		return
	}
	cfg, err := store.GetWebDAVConfig()
	if err != nil || !cfg.Enabled || strings.TrimSpace(cfg.URL) == "" || cfg.SyncPassword == "" {
		return
	}
	if cfg.LastSyncDigest == "" {
		return
	}
	digest, err := store.ContentSyncDigest()
	if err != nil || digest == "" || digest == cfg.LastSyncDigest {
		return
	}
	m.ScheduleAutoSync()
}

// CancelOnLock stops any pending debounce timer and cancels any in-flight HTTP sync.
func (m *Manager) CancelOnLock() {
	m.stateMu.Lock()
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.pending = false
	cancel := m.cancelCur
	m.cancelCur = nil
	m.syncing = false
	m.lastError = ""
	m.stateMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ShutdownFlush attempts a bounded synchronous upload if a debounced edit was pending
// right before application exit, preventing recent edits from being lost.
func (m *Manager) ShutdownFlush(timeout time.Duration) {
	m.stateMu.Lock()
	wasPending := m.pending
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.pending = false
	m.stateMu.Unlock()

	if !wasPending {
		return
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := m.runUpload(ctx, true, false); err != nil {
		m.stateMu.Lock()
		m.pending = true
		m.stateMu.Unlock()
	}
}

func (m *Manager) TestConnection(ctx context.Context, req models.WebDAVSyncSaveRequest) (models.WebDAVTestResult, error) {
	if m.storeFn == nil {
		return models.WebDAVTestResult{}, errors.New("应用尚未初始化完成")
	}
	store := m.storeFn()
	if store == nil {
		return models.WebDAVTestResult{}, errors.New("应用尚未初始化完成")
	}
	cfg, err := store.ResolveWebDAVRequest(req)
	if err != nil {
		return models.WebDAVTestResult{}, err
	}
	proxyCfg := store.GetSettings().EffectiveAppProxy()
	return Probe(ctx, cfg, proxyCfg), nil
}

func (m *Manager) SyncNow(ctx context.Context, forceOverwriteEmpty bool) (models.WebDAVSyncView, error) {
	m.stateMu.Lock()
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.pending = false
	m.stateMu.Unlock()

	if err := m.runUpload(ctx, false, forceOverwriteEmpty); err != nil {
		return models.WebDAVSyncView{}, err
	}
	store := m.storeFn()
	if store == nil {
		return models.WebDAVSyncView{}, errors.New("应用尚未初始化完成")
	}
	view, err := store.GetWebDAVView()
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	return m.StatusOverlay(view), nil
}

func (m *Manager) runUpload(parentCtx context.Context, isAuto bool, forceOverwriteEmpty bool) error {
	if err := m.lockSync(parentCtx); err != nil {
		return err
	}
	defer m.unlockSync()

	if m.storeFn == nil {
		return errors.New("应用尚未初始化完成")
	}
	store := m.storeFn()
	if store == nil || store.IsLocked() {
		return errors.New("配置文件已锁定")
	}

	targetGen := store.WebDAVTargetGen()
	payload, cfg, digest, err := store.ExportWebDAVArchive(m.currentAppVersion())
	if err != nil {
		return err
	}
	if isAuto && !cfg.Enabled {
		return nil
	}
	if strings.TrimSpace(cfg.URL) == "" {
		return errors.New("请输入 WebDAV 地址")
	}
	if cfg.SyncPassword == "" {
		return ErrEmptySyncPassword
	}
	if isAuto && digest != "" && digest == cfg.LastSyncDigest {
		return nil
	}

	ctx, cancel := context.WithCancel(parentCtx)
	m.stateMu.Lock()
	m.cancelCur = cancel
	m.syncing = true
	m.lastError = ""
	m.stateMu.Unlock()
	m.emitCurrentView()

	defer func() {
		cancel()
		m.stateMu.Lock()
		m.cancelCur = nil
		m.stateMu.Unlock()
	}()

	proxyCfg := payload.Settings.EffectiveAppProxy()

	// Safety guard: never allow an uninitialized blank local vault to silently
	// overwrite an existing remote backup on WebDAV — fail closed if lookup fails.
	isBlankInitial := len(payload.Servers) == 0 && len(payload.SSHKeys) == 0 && cfg.LastSyncDigest == ""
	if isBlankInitial && !forceOverwriteEmpty {
		exists, existErr := RemoteFileExists(ctx, cfg, proxyCfg)
		if existErr != nil {
			errMsg := "无法确认云端备份状态，已中止空库上传: " + existErr.Error()
			m.setSyncState(false, errMsg)
			return errors.New(errMsg)
		}
		if exists {
			if isAuto {
				m.setSyncState(false, "云端已有备份，请先恢复")
				return errors.New("云端已有备份，请先恢复")
			}
			m.setSyncState(false, "")
			return errors.New(RemoteBackupExistsErrCode + "云端已有备份，本地当前为空")
		}
	}

	sealed, err := SealArchive(payload, cfg.SyncPassword)
	if err != nil {
		m.setSyncState(false, err.Error())
		return err
	}

	if err := UploadAtomic(ctx, cfg, proxyCfg, sealed); err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			m.setSyncState(false, "")
			return ctx.Err()
		}
		m.setSyncState(false, err.Error())
		return err
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if _, err := store.UpdateWebDAVSyncMetaIfMatching(targetGen, cfg, nowStr, digest); err != nil {
		m.setSyncState(false, err.Error())
		return err
	}

	m.setSyncState(false, "")
	return nil
}

func (m *Manager) Restore(ctx context.Context, req models.WebDAVSyncSaveRequest) (models.WebDAVRestoreResult, error) {
	m.stateMu.Lock()
	hadPending := m.pending
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.pending = false
	m.stateMu.Unlock()

	restored := false
	defer func() {
		if restored || !hadPending {
			return
		}
		if m.storeFn == nil {
			return
		}
		st := m.storeFn()
		if st == nil || st.IsLocked() {
			return
		}
		curCfg, err := st.GetWebDAVConfig()
		if err != nil || !curCfg.Enabled || strings.TrimSpace(curCfg.URL) == "" || curCfg.SyncPassword == "" {
			return
		}
		if digest, dErr := st.ContentSyncDigest(); dErr == nil && digest != "" && digest == curCfg.LastSyncDigest {
			return
		}
		m.ScheduleAutoSync()
	}()

	if err := m.lockSync(ctx); err != nil {
		return models.WebDAVRestoreResult{}, err
	}
	defer m.unlockSync()

	if m.storeFn == nil {
		return models.WebDAVRestoreResult{}, errors.New("应用尚未初始化完成")
	}
	store := m.storeFn()
	if store == nil || store.IsLocked() {
		return models.WebDAVRestoreResult{}, errors.New("配置文件已锁定")
	}

	cfg, err := store.ResolveWebDAVRequest(req)
	if err != nil {
		return models.WebDAVRestoreResult{}, err
	}
	if _, _, err := ResolveTargetURLs(cfg.URL); err != nil {
		return models.WebDAVRestoreResult{}, err
	}
	if cfg.SyncPassword == "" {
		return models.WebDAVRestoreResult{}, ErrEmptySyncPassword
	}

	runCtx, cancel := context.WithCancel(ctx)
	m.stateMu.Lock()
	m.cancelCur = cancel
	m.syncing = true
	m.lastError = ""
	m.stateMu.Unlock()
	m.emitCurrentView()

	defer func() {
		cancel()
		m.stateMu.Lock()
		m.cancelCur = nil
		m.stateMu.Unlock()
	}()

	proxyCfg := store.GetSettings().EffectiveAppProxy()
	raw, err := Download(runCtx, cfg, proxyCfg)
	if err != nil {
		m.setSyncState(false, err.Error())
		return models.WebDAVRestoreResult{}, err
	}

	payload, err := OpenArchive(raw, cfg.SyncPassword)
	if err != nil {
		m.setSyncState(false, err.Error())
		return models.WebDAVRestoreResult{}, err
	}

	syncedAt := time.Now().UTC().Format(time.RFC3339)
	res, err := store.ApplyWebDAVRestore(payload, cfg, syncedAt)
	if err != nil {
		m.setSyncState(false, err.Error())
		return models.WebDAVRestoreResult{}, err
	}

	restored = true
	m.setSyncState(false, "")
	return res, nil
}
