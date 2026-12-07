package main

import (
	"context"

	"github.com/yellowdking/GravitySSH/core/models"
)

func (a *App) ListServers() ([]models.ServerView, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return nil, err
	}
	return store.ListServers(), nil
}

func (a *App) SaveServer(req models.ServerSaveRequest) (models.ServerView, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.ServerView{}, err
	}
	return store.SaveServer(req)
}

func (a *App) DeleteServer(id string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return store.DeleteServer(id)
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
