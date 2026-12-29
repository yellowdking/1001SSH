package engine

import (
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/schema"
)

func (e *Engine) dispatchHostsRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "listServers":
		store, sshMgr, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		list := store.ListServers()
		if list == nil {
			list = []models.ServerView{}
		}
		sshMgr.AttachDetectedOS(list)
		return list, true, nil

	case "saveServer":
		var req models.ServerSaveRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := schema.NormalizeAndValidateServer(&req); err != nil {
			return nil, true, err
		}
		srv, err := store.SaveServer(req)
		if err == nil {
			views := []models.ServerView{srv}
			sshMgr.AttachDetectedOS(views)
			srv = views[0]
		}
		return srv, true, err

	case "deleteServer":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		sshMgr.StopTunnelsForServer(req.ID)
		if err := store.DeleteServer(req.ID); err != nil {
			return nil, true, err
		}
		sshMgr.DeleteDetectedOS(req.ID)
		return true, true, nil

	case "testServerConnection":
		var req models.ServerSaveRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		msg, err := sshMgr.TestConnection(e.bgContext(), req)
		return msg, true, err

	case "getSSHCacheInfo":
		_, sshMgr, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		return sshMgr.GetSSHCacheInfo(), true, nil

	case "clearSSHHostCache":
		var req struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.ClearSSHHostCache(req.Host, req.Port)
		return res, true, err

	case "deleteKnownHostKey":
		var req struct {
			HostPort string `json:"hostPort"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := sshMgr.DeleteKnownHostByKey(req.HostPort); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "clearAllSSHCache":
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.ClearAllSSHCache()
		return res, true, err

	default:
		return nil, false, nil
	}
}
