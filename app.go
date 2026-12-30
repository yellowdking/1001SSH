package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	stdruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshclient"
	"github.com/yellowdking/1001SSH/core/syncsvc"
	"github.com/yellowdking/1001SSH/core/vault"
	"github.com/yellowdking/1001SSH/core/webdavsync"
	"github.com/yellowdking/1001SSH/internal/systray"
)

type wailsEventSink struct {
	app *App
}

func (w *wailsEventSink) Emit(eventName string, data ...any) {
	if w == nil || w.app == nil {
		return
	}
	if eventName == "proxy:session-status" && len(data) > 0 {
		w.app.mu.RLock()
		store := w.app.store
		w.app.mu.RUnlock()
		switch v := data[0].(type) {
		case models.RemoteProxyStatus:
			v.ViaAppProxy = isSettingsAppProxyActive(store)
			data[0] = v
		case *models.RemoteProxyStatus:
			if v != nil {
				cp := *v
				cp.ViaAppProxy = isSettingsAppProxyActive(store)
				data[0] = cp
			}
		}
	}
	if ctx := w.app.appContext(); ctx != nil {
		runtime.EventsEmit(ctx, eventName, data...)
	}
}

type App struct {
	mu              sync.RWMutex
	ctx             context.Context
	store           *vault.Store
	sshMgr          *sshclient.Manager
	eventSink       sshclient.EventSink
	cacheDir        string
	vaultPath       string
	windowTitle     string
	sandbox         bool
	initErr         error
	closing         bool
	syncCache       *syncsvc.PreviewCache
	syncMgr         *syncsvc.Manager
	webdavMgr       *webdavsync.Manager
	shortcutMu      sync.Mutex
	shortcutRunners map[string]*sessionShortcutRunner
	composeCheckMu   sync.Mutex
	composeChecked   map[string]time.Time
	lastActivityNano atomic.Int64
	quitting         atomic.Bool
	closeToTray      atomic.Bool
	windowHidden     atomic.Bool
	hasWailsWindow   atomic.Bool
	screenLocked     atomic.Bool
	autoLockStop     chan struct{}
	autoLockTick     time.Duration
	tray             *systray.Tray
}

func NewApp() *App {
	app := &App{
		syncCache:       syncsvc.NewPreviewCache(),
		shortcutRunners: make(map[string]*sessionShortcutRunner),
		composeChecked:  make(map[string]time.Time),
	}
	app.lastActivityNano.Store(time.Now().UnixNano())
	app.closeToTray.Store(stdruntime.GOOS == "windows")
	app.eventSink = &wailsEventSink{app: app}
	app.syncMgr = syncsvc.NewManager(
		func(eventName string, payload any) {
			app.emitEvent(eventName, payload)
		},
		app.buildSyncPreview,
	)
	app.syncMgr.SetPreviewDiscarder(app.ClearSyncPreview)
	app.webdavMgr = webdavsync.NewManager(
		app.currentStore,
		AppVersion,
		func(view models.WebDAVSyncView) {
			app.emitEvent("webdav:status", view)
		},
	)
	return app
}

func (a *App) currentStore() *vault.Store {
	a.mu.RLock()
	store := a.store
	a.mu.RUnlock()
	return store
}

func (a *App) bindStoreHooks(store *vault.Store) {
	if store == nil {
		return
	}
	store.SetConfigMutationHook(func() {
		if a.webdavMgr != nil {
			a.webdavMgr.ScheduleAutoSync()
		}
	})
}

func (a *App) emitEvent(eventName string, data ...any) {
	a.mu.RLock()
	sink := a.eventSink
	a.mu.RUnlock()
	if sink != nil {
		sink.Emit(eventName, data...)
		return
	}
	if ctx := a.appContext(); ctx != nil {
		runtime.EventsEmit(ctx, eventName, data...)
	}
}

func (a *App) newSSHManager(store *vault.Store, sink sshclient.EventSink) *sshclient.Manager {
	if sink == nil {
		sink = &wailsEventSink{app: a}
	}
	mgr := sshclient.NewManager(store, sink)
	mgr.SetLifecycleHooks(a.onSessionConnectedHook, a.onCWDDiscoveredHook)
	return mgr
}

func (a *App) setipCacheDir() string {
	a.mu.RLock()
	override := strings.TrimSpace(a.cacheDir)
	store := a.store
	a.mu.RUnlock()
	if override != "" {
		return override
	}
	if store != nil {
		vp := strings.TrimSpace(store.LockState().VaultPath)
		if vp != "" {
			return filepath.Join(filepath.Dir(vp), "setip-cache")
		}
	}
	if dp, err := vault.DefaultVaultPath(); err == nil && strings.TrimSpace(dp) != "" {
		return filepath.Join(filepath.Dir(dp), "setip-cache")
	}
	return ""
}

func (a *App) appWindowTitle() string {
	a.mu.RLock()
	t := strings.TrimSpace(a.windowTitle)
	a.mu.RUnlock()
	if t != "" {
		return t
	}
	return "1001SSH"
}

func (a *App) startup(ctx context.Context) {
	a.mu.RLock()
	vaultPath := a.vaultPath
	a.mu.RUnlock()
	store, err := vault.Open(vaultPath, nil)

	a.mu.Lock()
	if a.closing {
		a.mu.Unlock()
		if store != nil {
			_ = store.Close()
		}
		return
	}
	a.ctx = ctx
	a.hasWailsWindow.Store(true)
	if err != nil {
		a.initErr = err
		a.mu.Unlock()
		return
	}
	a.store = store
	if a.eventSink == nil {
		a.eventSink = &wailsEventSink{app: a}
	}
	a.sshMgr = a.newSSHManager(store, a.eventSink)
	a.mu.Unlock()
	a.TouchUserActivity()
	a.syncCachedSettings(store)
	a.bindStoreHooks(store)
	a.startSystemTray()
	a.startAutoLockLoop()
	if a.webdavMgr != nil {
		a.webdavMgr.TriggerCatchUpIfNeeded()
	}
}

func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	a.closing = true
	a.ctx = nil
	sshMgr := a.sshMgr
	store := a.store
	syncCache := a.syncCache
	syncMgr := a.syncMgr
	webdavMgr := a.webdavMgr
	a.mu.Unlock()

	a.cancelAllShortcutRuns()
	a.resetComposeThrottle()
	a.stopAutoLockLoop()
	a.stopSystemTray()
	if syncMgr != nil {
		syncMgr.CloseAllOnLock()
	}
	if sshMgr != nil {
		sshMgr.CloseAll()
	}
	if syncCache != nil {
		syncCache.Close()
	}
	if webdavMgr != nil {
		webdavMgr.ShutdownFlush(4 * time.Second)
	}
	if store != nil {
		_ = store.Close()
	}
}

func (a *App) appContext() context.Context {
	a.mu.RLock()
	ctx := a.ctx
	a.mu.RUnlock()
	return ctx
}

func (a *App) bgContext() context.Context {
	if ctx := a.appContext(); ctx != nil {
		return ctx
	}
	return context.Background()
}

func (a *App) readyDeps() (*vault.Store, *sshclient.Manager, context.Context, error) {
	a.mu.RLock()
	closing := a.closing
	initErr := a.initErr
	store := a.store
	sshMgr := a.sshMgr
	ctx := a.ctx
	a.mu.RUnlock()
	if closing {
		return nil, nil, nil, errors.New("应用正在关闭")
	}
	if initErr != nil {
		return nil, nil, nil, fmt.Errorf("配置初始化失败: %w", initErr)
	}
	if store == nil || sshMgr == nil {
		return nil, nil, nil, errors.New("应用尚未初始化完成")
	}
	return store, sshMgr, ctx, nil
}

func (a *App) isAppLocked(store *vault.Store) bool {
	return (store != nil && store.IsLocked()) || a.screenLocked.Load()
}

func (a *App) unlockedDeps() (*vault.Store, *sshclient.Manager, context.Context, error) {
	store, sshMgr, ctx, err := a.readyDeps()
	if err != nil {
		return nil, nil, nil, err
	}
	if a.isAppLocked(store) {
		return nil, nil, nil, errors.New("配置文件已锁定，请先输入解锁密码")
	}
	return store, sshMgr, ctx, nil
}

func (a *App) ensureUnlocked() error {
	_, _, _, err := a.unlockedDeps()
	return err
}
