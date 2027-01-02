package engine

import "github.com/yellowdking/1001SSH/core/models"

func (e *Engine) dispatchOpsRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "opsInspect":
		var req struct {
			SessionID string `json:"sessionId"`
			Section   string `json:"section"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		snap, err := sshMgr.OpsInspect(e.bgContext(), req.SessionID, req.Section)
		return snap, true, err

	case "opsHealthCheck":
		var req struct {
			SessionID    string `json:"sessionId"`
			Deep         bool   `json:"deep"`
			RefreshIndex bool   `json:"refreshIndex"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		rep, err := sshMgr.OpsHealthCheck(e.bgContext(), req.SessionID, models.HealthCheckOptions{
			Deep:         req.Deep,
			RefreshIndex: req.RefreshIndex,
		})
		if err == nil && rep.Supported {
			e.events.push("ops:health-report", rep)
		}
		return rep, true, err

	case "opsHealthPreviewUpdates":
		var req struct {
			SessionID    string `json:"sessionId"`
			SecurityOnly bool   `json:"securityOnly"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		prev, err := sshMgr.OpsHealthPreviewUpdates(e.bgContext(), req.SessionID, req.SecurityOnly)
		return prev, true, err

	case "opsHealthInspectIssueLogs":
		var req struct {
			SessionID string `json:"sessionId"`
			ItemID    string `json:"itemId"`
			Detail    string `json:"detail"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		logs, err := sshMgr.OpsHealthInspectIssueLogs(e.bgContext(), req.SessionID, req.ItemID, req.Detail)
		return logs, true, err

	case "opsHealthOptimize":
		var req struct {
			SessionID string   `json:"sessionId"`
			ActionIDs []string `json:"actionIds"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.OpsHealthOptimize(e.bgContext(), req.SessionID, req.ActionIDs, func(ev models.HealthActionProgressEvent) {
			e.events.push("ops:health-progress", ev)
		})
		if err == nil && res.Report.Supported {
			e.events.push("ops:health-report", res.Report)
		}
		return res, true, err

	case "opsKillProcess":
		var req struct {
			SessionID string `json:"sessionId"`
			PID       int    `json:"pid"`
			Force     bool   `json:"force"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := sshMgr.OpsKillProcess(e.bgContext(), req.SessionID, req.PID, req.Force); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "opsDockerAction":
		var req struct {
			SessionID   string `json:"sessionId"`
			ContainerID string `json:"containerId"`
			Action      string `json:"action"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := sshMgr.OpsDockerAction(e.bgContext(), req.SessionID, req.ContainerID, req.Action); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "opsDockerLogs":
		var req struct {
			SessionID   string `json:"sessionId"`
			ContainerID string `json:"containerId"`
			Tail        int    `json:"tail"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		logs, err := sshMgr.OpsDockerLogs(e.bgContext(), req.SessionID, req.ContainerID, req.Tail)
		return logs, true, err

	default:
		return nil, false, nil
	}
}
