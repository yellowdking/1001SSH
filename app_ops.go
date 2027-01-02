package main

import (
	"github.com/yellowdking/1001SSH/core/models"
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

func (a *App) OpsHealthCheck(sessionID string, deep, refreshIndex bool) (models.ServerHealthReport, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.ServerHealthReport{}, err
	}
	rep, err := sshMgr.OpsHealthCheck(a.bgContext(), sessionID, models.HealthCheckOptions{
		Deep:         deep,
		RefreshIndex: refreshIndex,
	})
	if err == nil && rep.Supported {
		a.emitEvent("ops:health-report", rep)
	}
	return rep, err
}

func (a *App) OpsHealthPreviewUpdates(sessionID string, securityOnly bool) (models.HealthUpdatePreview, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.HealthUpdatePreview{}, err
	}
	return sshMgr.OpsHealthPreviewUpdates(a.bgContext(), sessionID, securityOnly)
}

func (a *App) OpsHealthInspectIssueLogs(sessionID, itemID, detail string) (string, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return "", err
	}
	return sshMgr.OpsHealthInspectIssueLogs(a.bgContext(), sessionID, itemID, detail)
}

func (a *App) OpsHealthOptimize(sessionID string, actionIDs []string) (models.HealthOptimizeResult, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.HealthOptimizeResult{}, err
	}
	res, err := sshMgr.OpsHealthOptimize(a.bgContext(), sessionID, actionIDs, func(ev models.HealthActionProgressEvent) {
		a.emitEvent("ops:health-progress", ev)
	})
	if err == nil && res.Report.Supported {
		a.emitEvent("ops:health-report", res.Report)
	}
	return res, err
}
