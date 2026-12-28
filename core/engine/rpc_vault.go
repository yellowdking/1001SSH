package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/schema"
	"github.com/yellowdking/1001SSH/core/sshclient"
	"github.com/yellowdking/1001SSH/core/syncsvc"
	"github.com/yellowdking/1001SSH/core/updater"
	"github.com/yellowdking/1001SSH/core/vault"
)

func (e *Engine) dispatchVaultRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "getVaultLockState":
		store, _, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		return store.LockState(), true, nil

	case "getVaultSecurityInfo":
		store, _, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		return store.SecurityInfo(), true, nil

	case "unlockVault":
		var req struct {
			Password string `json:"password"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if err := e.unlockVaultInternal(req.Password); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "lockVault":
		if err := e.lockVaultInternal(); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "setVaultPassword":
		var req struct {
			CurrentPassword string `json:"currentPassword"`
			NewPassword     string `json:"newPassword"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if err := e.setVaultPasswordInternal(req.CurrentPassword, req.NewPassword); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "resetVaultWithBackup":
		backupPath, err := e.resetVaultWithBackup()
		if err != nil {
			return nil, true, err
		}
		return backupPath, true, nil

	case "getSettings":
		store, _, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		return store.GetSettings(), true, nil

	case "saveSettings":
		var settings models.AppSettings
		if err := decodePayload(payloadJSON, &settings); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		saved, err := store.SaveSettings(schema.SanitizeSettings(settings))
		return saved, true, err

	case "checkForUpdates", "checkAppUpdate":
		store, _, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		proxyCfg := models.ProxyConfig{Type: models.ProxyNone}
		if !store.IsLocked() {
			proxyCfg = store.GetSettings().EffectiveAppProxy()
		}
		e.mu.RLock()
		repo := e.platformRepo
		e.mu.RUnlock()
		res, err := updater.CheckLatestReleaseForRepoWithProxy(e.bgContext(), repo, e.getAppVersion(), proxyCfg)
		return res, true, diag.Wrap(diag.ErrUpdateCheck, "update", "check", "检查更新失败", err)

	case "importLegacyVault":
		var req models.LegacyAndroidImportRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := store.ImportLegacyData(req); err != nil {
			return nil, true, err
		}
		return true, true, nil

	default:
		return nil, false, nil
	}
}

func (e *Engine) unlockVaultInternal(password string) error {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	store, _, err := e.readyDeps()
	if err != nil {
		return err
	}
	if err := store.Unlock(password); err != nil {
		return err
	}
	if e.webdavMgr != nil {
		e.webdavMgr.TriggerCatchUpIfNeeded()
	}
	return nil
}

func (e *Engine) setVaultPasswordInternal(currentPassword, newPassword string) error {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	store, _, err := e.unlockedDeps()
	if err != nil {
		return err
	}
	return store.SetPassword(currentPassword, newPassword)
}

func (e *Engine) lockVaultInternal() error {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	store, sshMgr, err := e.readyDeps()
	if err != nil {
		return err
	}
	// Lock store first so concurrent RPCs and buildSyncPreview immediately observe IsLocked() == true.
	if store.LockState().HasPassword {
		if err := store.Lock(); err != nil {
			return err
		}
	} else {
		if err := store.LockBiometric(); err != nil {
			return err
		}
	}
	e.cancelAllShortcutRuns()
	e.resetComposeThrottle()
	e.cancelAllSyncOnLock()
	if e.webdavMgr != nil {
		e.webdavMgr.CancelOnLock()
	}
	if sshMgr != nil {
		sshMgr.CloseAll()
	}
	e.mu.RLock()
	sc := e.syncCache
	e.mu.RUnlock()
	if sc != nil {
		sc.Clear("")
	}
	diag.DefaultRecorder().Clear()
	e.events.pushEnvelope(CoreEventEnvelope{Type: "vault:locked"})
	return nil
}

func (e *Engine) resetVaultWithBackup() (string, error) {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	if _, _, err := e.readyDeps(); err != nil {
		return "", err
	}

	e.cancelAllShortcutRuns()
	e.resetComposeThrottle()
	e.cancelAllSyncOnLock()
	if e.webdavMgr != nil {
		e.webdavMgr.CancelOnLock()
	}

	e.mu.Lock()
	oldCancel := e.bgCancel
	oldSSH := e.sshMgr
	oldStore := e.store
	oldCache := e.syncCache
	dataDir := e.dataDir
	khPath := e.knownHostsPath
	protector := e.protector
	e.bgCancel = nil
	e.bgCtx = nil
	e.sshMgr = nil
	e.store = nil
	e.syncCache = syncsvc.NewPreviewCache()
	e.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	e.inboxWg.Wait()
	if oldSSH != nil {
		oldSSH.CloseAll()
	}
	if oldCache != nil {
		oldCache.Close()
	}
	if oldStore != nil {
		_ = oldStore.Close()
	}
	e.events.clear()
	diag.DefaultRecorder().Clear()

	vaultPath := filepath.Join(dataDir, "gsshconfig", "vault.gsv")
	restoreExisting := func() {
		if reopened, rErr := vault.Open(vaultPath, protector); rErr == nil {
			e.bindStoreHooks(reopened)
			reSSH := sshclient.NewManager(reopened, e)
			reSSH.SetKnownHostsPath(khPath)
			reSSH.SetLifecycleHooks(e.onSessionConnectedHook, e.onCWDDiscoveredHook)
			reCtx, reCancel := context.WithCancel(context.Background())
			e.mu.Lock()
			e.store = reopened
			e.sshMgr = reSSH
			e.bgCtx = reCtx
			e.bgCancel = reCancel
			e.mu.Unlock()
		}
	}

	backupPath := fmt.Sprintf("%s.bak.%d", vaultPath, time.Now().Unix())
	for {
		if _, statErr := os.Stat(backupPath); os.IsNotExist(statErr) {
			break
		}
		backupPath = fmt.Sprintf("%s.bak.%d", vaultPath, time.Now().UnixNano())
	}

	if raw, readErr := os.ReadFile(vaultPath); readErr == nil {
		writeErr := os.WriteFile(backupPath, raw, 0o600)
		clear(raw)
		if writeErr != nil {
			restoreExisting()
			return "", fmt.Errorf("备份保险库失败: %w", writeErr)
		}
		_ = os.Remove(vaultPath)
	} else if !os.IsNotExist(readErr) {
		restoreExisting()
		return "", fmt.Errorf("读取旧保险库失败: %w", readErr)
	}
	_ = os.Remove(vaultPath + ".bak")

	newStore, err := vault.Open(vaultPath, protector)
	if err != nil {
		return "", fmt.Errorf("重建保险库失败: %w", err)
	}
	e.bindStoreHooks(newStore)
	newSSH := sshclient.NewManager(newStore, e)
	newSSH.SetKnownHostsPath(khPath)
	newSSH.SetLifecycleHooks(e.onSessionConnectedHook, e.onCWDDiscoveredHook)
	bgCtx, bgCancel := context.WithCancel(context.Background())

	e.mu.Lock()
	e.store = newStore
	e.sshMgr = newSSH
	e.bgCtx = bgCtx
	e.bgCancel = bgCancel
	e.mu.Unlock()

	return backupPath, nil
}
