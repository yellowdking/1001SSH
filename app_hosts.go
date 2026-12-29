package main

import (
	"context"

	"github.com/yellowdking/1001SSH/core/models"
)

func (a *App) ListServers() ([]models.ServerView, error) {
	store, sshMgr, _, err := a.readyDeps()
	if err != nil {
		return nil, err
	}
	if a.isAppLocked(store) {
		return []models.ServerView{}, nil
	}
	list := store.ListServers()
	sshMgr.AttachDetectedOS(list)
	return list, nil
}

func (a *App) SaveServer(req models.ServerSaveRequest) (models.ServerView, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.ServerView{}, err
	}
	srv, err := store.SaveServer(req)
	if err == nil {
		views := []models.ServerView{srv}
		sshMgr.AttachDetectedOS(views)
		srv = views[0]
	}
	return srv, err
}

func (a *App) DeleteServer(id string) error {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	sshMgr.StopTunnelsForServer(id)
	if err := store.DeleteServer(id); err != nil {
		return err
	}
	sshMgr.DeleteDetectedOS(id)
	return nil
}

func (a *App) ProbeServersLatency(serverIDs []string) ([]models.ServerLatencyResult, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	res, err := sshMgr.ProbeServersLatency(a.bgContext(), serverIDs)
	if res == nil {
		res = []models.ServerLatencyResult{}
	}
	return res, err
}

func (a *App) TestServerConnection(req models.ServerSaveRequest) (string, error) {
	_, sshMgr, ctx, err := a.unlockedDeps()
	if err != nil {
		return "", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return sshMgr.TestConnection(ctx, req)
}
