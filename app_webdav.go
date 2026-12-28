package main

import (
	"errors"

	"github.com/yellowdking/1001SSH/core/models"
)

func (a *App) GetWebDAVConfig() (models.WebDAVSyncView, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	view, err := store.GetWebDAVView()
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	if a.webdavMgr != nil {
		view = a.webdavMgr.StatusOverlay(view)
	}
	return view, nil
}

func (a *App) SaveWebDAVConfig(req models.WebDAVSyncSaveRequest) (models.WebDAVSyncView, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	_, shouldSync, err := store.SaveWebDAVConfig(req)
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	if shouldSync && a.webdavMgr != nil {
		a.webdavMgr.ScheduleAutoSync()
	}
	view, err := store.GetWebDAVView()
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	if a.webdavMgr != nil {
		view = a.webdavMgr.StatusOverlay(view)
	}
	return view, nil
}

func (a *App) TestWebDAVConnection(req models.WebDAVSyncSaveRequest) (models.WebDAVTestResult, error) {
	if err := a.ensureUnlocked(); err != nil {
		return models.WebDAVTestResult{}, err
	}
	if a.webdavMgr == nil {
		return models.WebDAVTestResult{}, errors.New("WebDAV 同步未初始化")
	}
	return a.webdavMgr.TestConnection(a.bgContext(), req)
}

func (a *App) SyncWebDAVNow(req models.WebDAVSyncSaveRequest, forceOverwriteEmpty bool) (models.WebDAVSyncView, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	if a.webdavMgr == nil {
		return models.WebDAVSyncView{}, errors.New("WebDAV 同步未初始化")
	}
	if _, _, err := store.SaveWebDAVConfig(req); err != nil {
		return models.WebDAVSyncView{}, err
	}
	return a.webdavMgr.SyncNow(a.bgContext(), forceOverwriteEmpty)
}

func (a *App) RestoreWebDAVSync(req models.WebDAVSyncSaveRequest) (models.WebDAVRestoreResult, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.WebDAVRestoreResult{}, err
	}
	if a.webdavMgr == nil {
		return models.WebDAVRestoreResult{}, errors.New("WebDAV 同步未初始化")
	}
	res, err := a.webdavMgr.Restore(a.bgContext(), req)
	if err != nil {
		return models.WebDAVRestoreResult{}, err
	}
	reconcileAppTunnels(store, sshMgr)
	a.syncCachedSettings(store)
	return res, nil
}

func (a *App) ClearWebDAVConfig() (models.WebDAVSyncView, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.WebDAVSyncView{}, err
	}
	if a.webdavMgr != nil {
		a.webdavMgr.CancelOnLock()
	}
	return store.ClearWebDAVConfig()
}
