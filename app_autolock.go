package main

import (
	"context"
	stdruntime "runtime"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/1001SSH/core/vault"
	"github.com/yellowdking/1001SSH/internal/systray"
)

const defaultAutoLockCheckInterval = 5 * time.Second

func (a *App) TouchUserActivity() {
	a.lastActivityNano.Store(time.Now().UnixNano())
}

func (a *App) syncCachedSettings(store *vault.Store) {
	if store == nil || store.IsLocked() {
		return
	}
	a.closeToTray.Store(store.GetSettings().CloseToTray)
}

func (a *App) canLockNow() bool {
	store := a.currentStore()
	if store == nil || store.IsLocked() {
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
	a.windowHidden.Store(false)
	runtime.WindowShow(ctx)
	runtime.WindowUnminimise(ctx)
	systray.BringWindowToFront("1001SSH")
}

func (a *App) toggleMainWindowFromTray() {
	if a.windowHidden.Load() || !systray.IsForegroundVisible("1001SSH") {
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
	t := systray.Start(systray.Options{
		Tooltip:     "1001SSH",
		WindowTitle: "1001SSH",
		CanLock:     a.canLockNow,
		OnShow:      a.ShowMainWindow,
		OnToggle:    a.toggleMainWindowFromTray,
		OnLock: func() {
			_ = a.LockVault()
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
	if store == nil || store.IsLocked() {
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
	if lastNano <= 0 {
		a.lastActivityNano.Store(now.UnixNano())
		return false
	}
	if now.Sub(time.Unix(0, lastNano)) < time.Duration(mins)*time.Minute {
		return false
	}
	return a.LockVault() == nil
}
