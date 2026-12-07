package engine

import (
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/schema"
)

func (e *Engine) dispatchTunnelsRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "listTunnels":
		var req struct {
			ServerID string `json:"serverId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		list := sshMgr.ListTunnels(req.ServerID)
		if list == nil {
			list = []models.TunnelView{}
		}
		return list, true, nil

	case "saveTunnel":
		var rule models.TunnelRule
		if err := decodePayload(payloadJSON, &rule); err != nil {
			return nil, true, err
		}
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := schema.NormalizeAndValidateTunnel(&rule); err != nil {
			return nil, true, err
		}
		if rule.ID != "" {
			if prev, pErr := store.GetTunnel(rule.ID); pErr == nil && prev != nil {
				if prev.ServerID != rule.ServerID || prev.Mode != rule.Mode ||
					prev.BindHost != rule.BindHost || prev.ListenPort != rule.ListenPort ||
					prev.TargetHost != rule.TargetHost || prev.TargetPort != rule.TargetPort {
					_ = sshMgr.StopTunnel(rule.ID)
				}
			}
		}
		saved, err := store.SaveTunnel(rule)
		if err != nil {
			return nil, true, err
		}
		return sshMgr.TunnelViewForRule(saved), true, nil

	case "deleteTunnel":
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
		_ = sshMgr.StopTunnel(req.ID)
		if err := store.DeleteTunnel(req.ID); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "startTunnel":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		view, err := sshMgr.StartTunnel(e.bgContext(), req.ID)
		return view, true, err

	case "stopTunnel":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := sshMgr.StopTunnel(req.ID); err != nil {
			return nil, true, err
		}
		return true, true, nil

	default:
		return nil, false, nil
	}
}
