package engine

import (
	"context"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/dockerproxy"
	"github.com/yellowdking/1001SSH/core/models"
)

func (e *Engine) dispatchDockerRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "composeCheckDir":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Dir       string `json:"dir"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		dir := strings.TrimSpace(req.Dir)
		if dir == "" && sid != "" {
			dir = sshMgr.GetSessionCWD(sid)
		}
		e.clearComposeThrottle(sid, dir)

		srvID := ""
		if sid != "" {
			srvID = sshMgr.GetSessionServerID(sid)
		}
		entries := sshMgr.PeekCachedDirEntries(sid, dir)
		checkCtx, cancel := context.WithTimeout(e.bgContext(), 45*time.Second)
		defer cancel()

		prompt, err := dockerproxy.CheckComposeDirUpdates(
			checkCtx,
			sshMgr,
			sid,
			srvID,
			dir,
			entries,
			store.GetSettings().EffectiveAppProxy(),
		)
		if err != nil {
			return nil, true, err
		}
		if prompt != nil && len(prompt.Images) > 0 {
			e.events.push("compose:update-available", *prompt)
			return prompt, true, nil
		}
		return models.ComposeUpdatePrompt{
			SessionID: sid,
			ServerID:  srvID,
			Dir:       cleanComposeWatchDir(dir),
			Images:    []models.ComposeImageUpdateItem{},
		}, true, nil

	case "composeRunUpdate":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string   `json:"sessionId"`
			Dir       string   `json:"dir"`
			Mode      string   `json:"mode"`
			Images    []string `json:"images"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		dir := strings.TrimSpace(req.Dir)
		if dir == "" && sid != "" {
			dir = sshMgr.GetSessionCWD(sid)
		}
		err = dockerproxy.RunComposeUpdate(
			e.bgContext(),
			sshMgr,
			sid,
			dir,
			req.Mode,
			req.Images,
			store.GetSettings().EffectiveAppProxy(),
			func(ev models.ComposeUpdateProgressEvent) {
				e.events.push("compose:update-progress", ev)
			},
		)
		if err != nil {
			return nil, true, err
		}
		e.clearComposeThrottle(sid, dir)
		e.events.push("compose:update-cleared", map[string]string{
			"sessionId": sid,
			"dir":       cleanComposeWatchDir(dir),
		})
		return true, true, nil

	case "checkDockerUpdates":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		srvID := ""
		if sid != "" {
			srvID = sshMgr.GetSessionServerID(sid)
		}
		checkCtx, cancel := context.WithTimeout(e.bgContext(), 45*time.Second)
		defer cancel()
		summary, err := dockerproxy.CheckServerDockerUpdates(
			checkCtx,
			sshMgr,
			sid,
			srvID,
			store.GetSettings().EffectiveAppProxy(),
		)
		return summary, true, err

	case "dockerProxyPullImage":
		store, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Image     string `json:"image"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		res, err := dockerproxy.UpdateImageAndContainersViaProxy(
			e.bgContext(),
			sshMgr,
			sid,
			req.Image,
			store.GetSettings().EffectiveAppProxy(),
			func(stage string, percent int, msg string) {
				e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
					SessionID: sid,
					Dir:       "",
					Mode:      "proxy",
					Stage:     stage,
					Percent:   percent,
					Message:   msg,
					Done:      false,
				})
			},
		)
		if err != nil {
			e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
				SessionID: sid,
				Dir:       "",
				Mode:      "proxy",
				Stage:     "error",
				Percent:   0,
				Message:   "镜像传输失败",
				Done:      true,
				Error:     err.Error(),
			})
			return nil, true, err
		}
		doneMsg := res.Message
		if strings.TrimSpace(doneMsg) == "" {
			doneMsg = "镜像已导入"
		}
		e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
			SessionID: sid,
			Dir:       "",
			Mode:      "proxy",
			Stage:     "done",
			Percent:   100,
			Message:   doneMsg,
			Done:      true,
			Warning:   res.Warning,
		})
		return true, true, nil

	case "dockerDirectPullImage":
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		var req struct {
			SessionID string `json:"sessionId"`
			Image     string `json:"image"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		sid := strings.TrimSpace(req.SessionID)
		res, err := dockerproxy.UpdateImageAndContainersDirect(
			e.bgContext(),
			sshMgr,
			sid,
			req.Image,
			func(stage string, percent int, msg string) {
				e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
					SessionID: sid,
					Dir:       "",
					Mode:      "direct",
					Stage:     stage,
					Percent:   percent,
					Message:   msg,
					Done:      false,
				})
			},
		)
		if err != nil {
			e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
				SessionID: sid,
				Dir:       "",
				Mode:      "direct",
				Stage:     "error",
				Percent:   0,
				Message:   "更新失败",
				Done:      true,
				Error:     err.Error(),
			})
			return nil, true, err
		}
		doneMsg := res.Message
		if strings.TrimSpace(doneMsg) == "" {
			doneMsg = "镜像已拉取"
		}
		e.events.push("compose:update-progress", models.ComposeUpdateProgressEvent{
			SessionID: sid,
			Dir:       "",
			Mode:      "direct",
			Stage:     "done",
			Percent:   100,
			Message:   doneMsg,
			Done:      true,
			Warning:   res.Warning,
		})
		return true, true, nil

	default:
		return nil, false, nil
	}
}
