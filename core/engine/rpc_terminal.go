package engine

func (e *Engine) dispatchTerminalRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "connectServer":
		var req struct {
			ServerID string `json:"serverId"`
			Cols     int    `json:"cols"`
			Rows     int    `json:"rows"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		info, err := sshMgr.Connect(e.bgContext(), req.ServerID, req.Cols, req.Rows)
		return info, true, err

	case "disconnectSession":
		var req struct {
			SessionID string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		e.cancelShortcutRun(req.SessionID)
		sshMgr.Disconnect(req.SessionID)
		return true, true, nil

	case "resizeTerminal":
		var req struct {
			SessionID string `json:"sessionId"`
			Cols      int    `json:"cols"`
			Rows      int    `json:"rows"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := sshMgr.Resize(req.SessionID, req.Cols, req.Rows); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "setSessionCWD":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		sshMgr.SetSessionCWD(req.SessionID, req.RemotePath)
		return true, true, nil

	case "getSessionCWD":
		var req struct {
			SessionID string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return map[string]string{"cwd": sshMgr.GetSessionCWD(req.SessionID)}, true, nil

	case "getSessionMetrics":
		var req struct {
			SessionID string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		metrics, err := sshMgr.GetSessionMetrics(req.SessionID)
		return metrics, true, err

	default:
		return e.dispatchSFTPRPC(method, payloadJSON)
	}
}
