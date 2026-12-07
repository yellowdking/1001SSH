package main

import (
	"github.com/yellowdking/GravitySSH/core/models"
)

func (a *App) OpsInspect(sessionID, section string) (models.OpsSnapshot, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.OpsSnapshot{}, err
	}
	return sshMgr.OpsInspect(a.bgContext(), sessionID, section)
}

func (a *App) OpsKillProcess(sessionID string, pid int, force bool) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return sshMgr.OpsKillProcess(a.bgContext(), sessionID, pid, force)
}

func (a *App) OpsDockerAction(sessionID, containerID, action string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return sshMgr.OpsDockerAction(a.bgContext(), sessionID, containerID, action)
}

func (a *App) OpsDockerLogs(sessionID, containerID string, tail int) (string, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return "", err
	}
	return sshMgr.OpsDockerLogs(a.bgContext(), sessionID, containerID, tail)
}
