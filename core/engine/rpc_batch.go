package engine

import "github.com/yellowdking/GravitySSH/core/models"

func (e *Engine) dispatchBatchRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "batchExecServers":
		var req models.BatchExecRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.BatchExec(e.bgContext(), req)
		if res == nil {
			res = []models.BatchExecResult{}
		}
		return res, true, err

	case "broadcastTerminalInput":
		var req struct {
			SessionIDs []string `json:"sessionIds"`
			Data       string   `json:"data"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		n, err := sshMgr.BroadcastInput(req.SessionIDs, []byte(req.Data))
		return n, true, err

	case "probeServersLatency":
		var req struct {
			ServerIDs []string `json:"serverIds"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.ProbeServersLatency(e.bgContext(), req.ServerIDs)
		if res == nil {
			res = []models.ServerLatencyResult{}
		}
		return res, true, err

	default:
		return nil, false, nil
	}
}
