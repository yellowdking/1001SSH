package main

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/GravitySSH/core/sshclient"
	"github.com/yellowdking/GravitySSH/core/syncsvc"
	"github.com/yellowdking/GravitySSH/core/vault"
)

type wailsEventSink struct {
	app *App
}

func (w *wailsEventSink) Emit(eventName string, data ...any) {
	if w == nil || w.app == nil {
		return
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
	initErr         error
	closing         bool
	syncCache       *syncPreviewCache
	syncMgr         *syncsvc.Manager
	shortcutMu      sync.Mutex
	shortcutRunners map[string]*sessionShortcutRunner
}

func NewApp() *App {
	app := &App{
		syncCache:       newSyncPreviewCache(),
		shortcutRunners: make(map[string]*sessionShortcutRunner),
	}
	app.syncMgr = syncsvc.NewManager(
		func(eventName string, payload any) {
			if ctx := app.appContext(); ctx != nil {
				runtime.EventsEmit(ctx, eventName, payload)
			}
		},
		app.buildSyncPreview,
	)
	app.syncMgr.SetPreviewDiscarder(app.ClearSyncPreview)
	return app
}

func (a *App) startup(ctx context.Context) {
	store, err := vault.Open("", nil)

	a.mu.Lock()
	if a.closing {
		a.mu.Unlock()
		if store != nil {
			_ = store.Close()
		}
		return
	}
	a.ctx = ctx
	if err != nil {
		a.initErr = err
		a.mu.Unlock()
		return
	}
	a.store = store
	a.sshMgr = sshclient.NewManager(store, &wailsEventSink{app: a})
	a.mu.Unlock()
}

func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	a.closing = true
	a.ctx = nil
	sshMgr := a.sshMgr
	store := a.store
	syncCache := a.syncCache
	syncMgr := a.syncMgr
	a.mu.Unlock()

	a.cancelAllShortcutRuns()
	if syncMgr != nil {
		syncMgr.CloseAllOnLock()
	}
	if sshMgr != nil {
		sshMgr.CloseAll()
	}
	if syncCache != nil {
		syncCache.close()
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

func (a *App) unlockedDeps() (*vault.Store, *sshclient.Manager, context.Context, error) {
	store, sshMgr, ctx, err := a.readyDeps()
	if err != nil {
		return nil, nil, nil, err
	}
	if store.IsLocked() {
		return nil, nil, nil, errors.New("配置文件已锁定，请先输入解锁密码")
	}
	return store, sshMgr, ctx, nil
}

func (a *App) ensureReady() error {
	_, _, _, err := a.readyDeps()
	return err
}

func (a *App) ensureUnlocked() error {
	_, _, _, err := a.unlockedDeps()
	return err
}
