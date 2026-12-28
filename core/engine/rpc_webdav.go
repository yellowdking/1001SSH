package engine

import (
	"errors"

	"github.com/yellowdking/1001SSH/core/models"
)

func (e *Engine) dispatchWebDAVRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "getWebDAVConfig":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		view, err := store.GetWebDAVView()
		if err != nil {
			return nil, true, err
		}
		if e.webdavMgr != nil {
			view = e.webdavMgr.StatusOverlay(view)
		}
		return view, true, nil

	case "saveWebDAVConfig":
		var req models.WebDAVSyncSaveRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		_, shouldSync, err := store.SaveWebDAVConfig(req)
		if err != nil {
			return nil, true, err
		}
		if shouldSync && e.webdavMgr != nil {
			e.webdavMgr.ScheduleAutoSync()
		}
		view, err := store.GetWebDAVView()
		if err != nil {
			return nil, true, err
		}
		if e.webdavMgr != nil {
			view = e.webdavMgr.StatusOverlay(view)
		}
		return view, true, nil

	case "testWebDAVConnection":
		var req models.WebDAVSyncSaveRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if _, err := e.unlockedStore(); err != nil {
			return nil, true, err
		}
		if e.webdavMgr == nil {
			return nil, true, errors.New("WebDAV 同步未初始化")
		}
		res, err := e.webdavMgr.TestConnection(e.bgContext(), req)
		return res, true, err

	case "syncWebDAVNow":
		var payload struct {
			Config              *models.WebDAVSyncSaveRequest `json:"config,omitempty"`
			ForceOverwriteEmpty bool                          `json:"forceOverwriteEmpty"`
			models.WebDAVSyncSaveRequest
		}
		if err := decodePayload(payloadJSON, &payload); err != nil {
			return nil, true, err
		}
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		if e.webdavMgr == nil {
			return nil, true, errors.New("WebDAV 同步未初始化")
		}
		req := payload.WebDAVSyncSaveRequest
		if payload.Config != nil {
			req = *payload.Config
		}
		if _, _, err := store.SaveWebDAVConfig(req); err != nil {
			return nil, true, err
		}
		view, err := e.webdavMgr.SyncNow(e.bgContext(), payload.ForceOverwriteEmpty)
		return view, true, err

	case "restoreWebDAVSync":
		var req models.WebDAVSyncSaveRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if e.webdavMgr == nil {
			return nil, true, errors.New("WebDAV 同步未初始化")
		}
		res, err := e.webdavMgr.Restore(e.bgContext(), req)
		if err != nil {
			return res, true, err
		}
		reconcileEngineTunnels(store, sshMgr)
		return res, true, nil

	case "clearWebDAVConfig":
		store, err := e.unlockedStore()
		if err != nil {
			return nil, true, err
		}
		if e.webdavMgr != nil {
			e.webdavMgr.CancelOnLock()
		}
		view, err := store.ClearWebDAVConfig()
		return view, true, err

	default:
		return nil, false, nil
	}
}
