package main

import (
	"context"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/internal/ime"
)

func (a *App) ConnectServer(serverID string, cols, rows int) (models.SessionInfo, error) {
	_, sshMgr, ctx, err := a.unlockedDeps()
	if err != nil {
		return models.SessionInfo{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return sshMgr.Connect(ctx, serverID, cols, rows)
}

func (a *App) DisconnectSession(sessionID string) error {
	_, sshMgr, _, err := a.readyDeps()
	if err != nil {
		return err
	}
	a.cancelShortcutRun(sessionID)
	sshMgr.Disconnect(sessionID)
	return nil
}

func (a *App) WriteTerminal(sessionID, data string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	a.TouchUserActivity()
	return sshMgr.WriteInput(sessionID, data)
}

func (a *App) ResizeTerminal(sessionID string, cols, rows int) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return sshMgr.Resize(sessionID, cols, rows)
}

func (a *App) SetSessionCWD(sessionID, remotePath string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	sshMgr.SetSessionCWD(sessionID, remotePath)
	return nil
}

func (a *App) GetSessionCWD(sessionID string) string {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return ""
	}
	return sshMgr.GetSessionCWD(sessionID)
}

func (a *App) GetSessionMetrics(sessionID string) (models.HostMetrics, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.HostMetrics{}, err
	}
	return sshMgr.GetSessionMetrics(sessionID)
}

// SwitchTerminalIME switches Windows IME to English when unlocked and enabled in settings.
func (a *App) SwitchTerminalIME() {
	a.mu.RLock()
	store := a.store
	a.mu.RUnlock()
	if store == nil || a.isAppLocked(store) || !store.GetSettings().AutoSwitchEnglishIME {
		return
	}
	ime.SwitchToEnglish()
}
