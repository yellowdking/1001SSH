package main

import (
	"context"
	stdruntime "runtime"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/vault"
	"github.com/yellowdking/1001SSH/internal/systray"
)

const defaultAutoLockCheckInterval = 2 * time.Second

func (a *App) resetUserActivity() {
	a.lastActivityNano.Store(time.Now().UnixNano())
}

func (a *App) TouchUserActivity() {
	now := time.Now()
	if store := a.currentStore(); store != nil && a.isAppLocked(store) {
		return
	}
	if a.checkAutoLockOnce(now) {
		return
	}
	if stdruntime.GOOS == "windows" && (a.windowHidden.Load() || systray.IsMinimizedOrHidden(a.appWindowTitle())) {
		return
	}
	a.lastActivityNano.Store(now.UnixNano())
}

func (a *App) syncCachedSettings(store *vault.Store) {
	if store == nil || store.IsLocked() {
		return
	}
	cfg := store.GetSettings()
	a.closeToTray.Store(cfg.CloseToTray)
	if a.hasWailsWindow.Load() {
		if ctx := a.appContext(); ctx != nil {
			if models.NormalizeTheme(cfg.Theme) == models.ThemeDaylight {
				runtime.WindowSetLightTheme(ctx)
				runtime.WindowSetBackgroundColour(ctx, 248, 250, 252, 255)
			} else {
				runtime.WindowSetDarkTheme(ctx)
				runtime.WindowSetBackgroundColour(ctx, 13, 17, 23, 255)
			}
		}
	}
}

func (a *App) canLockNow() bool {
	store := a.currentStore()
	if store == nil || a.isAppLocked(store) {
		return false
	}
	return store.LockState().HasPassword
}

func (a *App) MinimizeToTray() {
	ctx := a.appContext()
	if ctx == nil {
		return
	}
	a.windowHidden.Store(true)
	runtime.WindowHide(ctx)
}

func (a *App) ShowMainWindow() {
	ctx := a.appContext()
	if ctx == nil {
		return
	}
	a.checkAutoLockOnce(time.Now())
	a.windowHidden.Store(false)
	runtime.WindowShow(ctx)
	runtime.WindowUnminimise(ctx)
	systray.BringWindowToFront(a.appWindowTitle())
	if store := a.currentStore(); store != nil {
		if st := a.currentLockState(store); st.Locked {
			a.emitEvent("vault:locked", st)
		}
	}
}

func (a *App) toggleMainWindowFromTray() {
	if a.windowHidden.Load() || !systray.IsForegroundVisible(a.appWindowTitle()) {
		a.ShowMainWindow()
		return
	}
	a.MinimizeToTray()
}

func (a *App) QuitApp() {
	a.quitting.Store(true)
	if ctx := a.appContext(); ctx != nil {
		runtime.Quit(ctx)
	}
}

func (a *App) beforeClose(ctx context.Context) bool {
	if a.quitting.Load() {
		return false
	}
	if stdruntime.GOOS == "windows" && a.closeToTray.Load() {
		a.windowHidden.Store(true)
		runtime.WindowHide(ctx)
		return true
	}
	return false
}

func (a *App) startSystemTray() {
	if stdruntime.GOOS != "windows" {
		return
	}
	title := a.appWindowTitle()
	mutexName := ""
	if a.sandbox {
		mutexName = `Local\1001SSH_DevSandbox_AppMutex_8F6B1001`
	}
	t := systray.Start(systray.Options{
		Tooltip:     title,
		WindowTitle: title,
		MutexName:   mutexName,
		CanLock:     a.canLockNow,
		OnShow:      a.ShowMainWindow,
		OnToggle:    a.toggleMainWindowFromTray,
		OnLock: func() {
			_ = a.LockApp()
		},
		OnQuit: a.QuitApp,
	})
	a.mu.Lock()
	if a.closing {
		a.mu.Unlock()
		t.Stop()
		return
	}
	a.tray = t
	a.mu.Unlock()
}

func (a *App) stopSystemTray() {
	a.mu.Lock()
	t := a.tray
	a.tray = nil
	a.mu.Unlock()
	if t != nil {
		t.Stop()
	}
}

func (a *App) startAutoLockLoop() {
	a.mu.Lock()
	if a.closing || a.autoLockStop != nil {
		a.mu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	a.autoLockStop = stopCh
	tickInterval := a.autoLockTick
	if tickInterval <= 0 {
		tickInterval = defaultAutoLockCheckInterval
	}
	a.mu.Unlock()

	go func() {
		ticker := time.NewTicker(tickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				a.checkAutoLockOnce(now)
			}
		}
	}()
}

func (a *App) stopAutoLockLoop() {
	a.mu.Lock()
	stopCh := a.autoLockStop
	a.autoLockStop = nil
	a.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
}

func (a *App) checkAutoLockOnce(now time.Time) bool {
	store := a.currentStore()
	if store == nil || a.isAppLocked(store) {
		return false
	}
	if !store.LockState().HasPassword {
		return false
	}
	mins := store.GetSettings().AutoLockMinutes
	if mins <= 0 {
		return false
	}
	lastNano := a.lastActivityNano.Load()
	nowNano := now.UnixNano()
	if lastNano <= 0 || nowNano < lastNano {
		a.lastActivityNano.Store(nowNano)
		return false
	}
	if nowNano-lastNano < int64(mins)*int64(time.Minute) {
		return false
	}
	return a.LockApp() == nil
}
