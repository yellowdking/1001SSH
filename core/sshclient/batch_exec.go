package sshclient

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"golang.org/x/crypto/ssh"
)

const (
	batchExecConcurrency    = 8
	batchExecDefaultTimeout = 30 * time.Second
	batchExecMaxTimeout     = 300 * time.Second
	maxBatchOutputBytes     = 64 * 1024
)

func headUTF8Safe(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// BatchExec runs req.Command concurrently across listed servers (or all servers in req.Group),
// reusing active session transports when available and closing short-lived clients cleanly.
func (m *Manager) BatchExec(ctx context.Context, req models.BatchExecRequest) ([]models.BatchExecResult, error) {
	start := time.Now()
	if m == nil || m.store == nil {
		return nil, diag.New(diag.ErrNotReady, diagDomainOps, "batch.ready", "核心尚未初始化")
	}
	cmd := strings.TrimSpace(req.Command)
	if cmd == "" {
		return nil, diag.New(diag.ErrRPCArgs, diagDomainOps, "batch.args", "执行命令不能为空")
	}

	targetIDs := make([]string, 0, len(req.ServerIDs))
	seen := make(map[string]bool)
	for _, rawID := range req.ServerIDs {
		id := strings.TrimSpace(rawID)
		if id != "" && !seen[id] {
			seen[id] = true
			targetIDs = append(targetIDs, id)
		}
	}
	if len(targetIDs) == 0 && strings.TrimSpace(req.Group) != "" {
		wantGroup := strings.TrimSpace(req.Group)
		for _, srv := range m.store.ListServers() {
			if strings.TrimSpace(srv.Group) == wantGroup && !seen[srv.ID] {
				seen[srv.ID] = true
				targetIDs = append(targetIDs, srv.ID)
			}
		}
	}
	if len(targetIDs) == 0 {
		return []models.BatchExecResult{}, nil
	}

	timeout := batchExecDefaultTimeout
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
		if timeout > batchExecMaxTimeout {
			timeout = batchExecMaxTimeout
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	results := make([]models.BatchExecResult, len(targetIDs))
	var okCount atomic.Int32

	runBounded(len(targetIDs), batchExecConcurrency, func() bool { return ctx.Err() != nil }, func(idx int) {
		srvID := targetIDs[idx]
		hostStart := time.Now()
		srvCfg, err := m.store.GetServerInternal(srvID)
		if err != nil {
			results[idx] = models.BatchExecResult{
				ServerID:   srvID,
				OK:         false,
				ExitCode:   -1,
				DurationMs: time.Since(hostStart).Milliseconds(),
				Error:      err.Error(),
			}
			return
		}

		res := models.BatchExecResult{
			ServerID:   srvCfg.ID,
			ServerName: srvCfg.Name,
			Host:       srvCfg.Host,
		}

		hostCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		sshCli, _ := m.findConnectedServerClient(srvID)
		var tempDial *DialResult
		if sshCli == nil {
			dRes, dErr := DialServer(hostCtx, srvCfg, m.store)
			srvCfg.Password = ""
			srvCfg.Proxy.Password = ""
			srvCfg.JumpHost.Password = ""
			if dErr != nil {
				res.OK = false
				res.ExitCode = -1
				res.DurationMs = time.Since(hostStart).Milliseconds()
				res.Error = dErr.Error()
				results[idx] = res
				return
			}
			tempDial = dRes
			sshCli = dRes.Client
		} else {
			srvCfg.Password = ""
			srvCfg.Proxy.Password = ""
			srvCfg.JumpHost.Password = ""
		}
		if tempDial != nil {
			defer tempDial.Close()
		}

		out, execErr := runBatchExecOnClient(hostCtx, sshCli, cmd, timeout)
		res.DurationMs = time.Since(hostStart).Milliseconds()
		res.Output = headUTF8Safe(string(out), maxBatchOutputBytes)

		if execErr == nil {
			res.OK = true
			res.ExitCode = 0
			okCount.Add(1)
		} else {
			res.OK = false
			var exitErr *ssh.ExitError
			if errors.As(execErr, &exitErr) {
				res.ExitCode = exitErr.ExitStatus()
			} else {
				res.ExitCode = -1
			}
			res.Error = execErr.Error()
		}
		results[idx] = res
	})

	diagInfo(diagDomainOps, "batch.exec", start, diagDetailf("hosts=%d ok=%d", len(results), okCount.Load()))
	return results, nil
}

func runBatchExecOnClient(ctx context.Context, client *ssh.Client, cmd string, timeout time.Duration) ([]byte, error) {
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	sshSess, err := newSessionWithContext(execCtx, client)
	if err != nil {
		return nil, err
	}
	buf := newBoundedBuffer(maxBatchOutputBytes, false)
	sshSess.Stdout = buf
	sshSess.Stderr = buf
	guard := newGuardedSSHSession(sshSess)

	type execRes struct {
		out []byte
		err error
	}
	ch := make(chan execRes, 1)
	go func() {
		defer func() { _ = guard.Close() }()
		if sErr := guard.Start(cmd); sErr != nil {
			ch <- execRes{out: buf.Bytes(), err: sErr}
			return
		}
		wErr := sshSess.Wait()
		ch <- execRes{out: buf.Bytes(), err: wErr}
	}()

	select {
	case r := <-ch:
		if r.err != nil && execCtx.Err() != nil {
			return r.out, execCtx.Err()
		}
		return r.out, r.err
	case <-execCtx.Done():
		guard.Abort()
		return buf.Bytes(), execCtx.Err()
	}
}

// BroadcastInput writes raw bytes to every active session in sessionIDs,
// returning how many sessions received the input without failing on closed tabs.
func (m *Manager) BroadcastInput(sessionIDs []string, data []byte) (int, error) {
	if m == nil {
		return 0, diag.New(diag.ErrNotReady, diagDomainSSH, "broadcast", "核心尚未初始化")
	}
	if len(data) == 0 || len(sessionIDs) == 0 {
		return 0, nil
	}
	seen := make(map[string]bool, len(sessionIDs))
	written := 0
	for _, rawID := range sessionIDs {
		sid := strings.TrimSpace(rawID)
		if sid == "" || seen[sid] {
			continue
		}
		seen[sid] = true
		if err := m.WriteInputBytes(sid, data); err == nil {
			written++
		}
	}
	return written, nil
}
