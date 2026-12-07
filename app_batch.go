package main

import (
	"github.com/yellowdking/GravitySSH/core/models"
)

func (a *App) BatchExecServers(req models.BatchExecRequest) ([]models.BatchExecResult, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	res, err := sshMgr.BatchExec(a.bgContext(), req)
	if res == nil {
		res = []models.BatchExecResult{}
	}
	return res, err
}

func (a *App) BroadcastTerminalInput(sessionIDs []string, data string) (int, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return 0, err
	}
	return sshMgr.BroadcastInput(sessionIDs, []byte(data))
}
