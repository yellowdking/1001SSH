package engine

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
