package sshclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"golang.org/x/crypto/ssh"
)

const (
	probeConcurrency    = 10
	probePerHostTimeout = 4 * time.Second
	maxSSHBannerBytes   = 256
)

// ProbeServersLatency checks SSH daemon reachability and banner latency across saved servers
// (through any configured Proxy and/or Jump Host) with bounded concurrency = 10 and 4s per-host timeout.
func (m *Manager) ProbeServersLatency(ctx context.Context, serverIDs []string) ([]models.ServerLatencyResult, error) {
	start := time.Now()
	if m == nil || m.store == nil {
		return nil, diag.New(diag.ErrNotReady, diagDomainSSH, "probe", "核心尚未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var targetIDs []string
	seen := make(map[string]bool)
	for _, raw := range serverIDs {
		id := strings.TrimSpace(raw)
		if id != "" && !seen[id] {
			seen[id] = true
			targetIDs = append(targetIDs, id)
		}
	}
	if len(targetIDs) == 0 {
		for _, srv := range m.store.ListServers() {
			if srv.ID != "" && !seen[srv.ID] {
				seen[srv.ID] = true
				targetIDs = append(targetIDs, srv.ID)
			}
		}
	}
	if len(targetIDs) == 0 {
		return []models.ServerLatencyResult{}, nil
	}

	results := make([]models.ServerLatencyResult, len(targetIDs))
	runBounded(len(targetIDs), probeConcurrency, func() bool { return ctx.Err() != nil }, func(idx int) {
		srvID := targetIDs[idx]
		results[idx] = m.probeSingleServer(ctx, srvID)
	})

	diagInfo(diagDomainSSH, "probe.latency", start, diagDetailf("count=%d", len(results)))
	return results, nil
}

func (m *Manager) probeSingleServer(ctx context.Context, serverID string) models.ServerLatencyResult {
	checkedAt := time.Now().UTC().Format(time.RFC3339)
	cfg, err := m.store.GetServerInternal(serverID)
	if err != nil {
		return models.ServerLatencyResult{
			ServerID:  serverID,
			Reachable: false,
			CheckedAt: checkedAt,
			Error:     err.Error(),
		}
	}
	defer func() {
		cfg.Password = ""
		cfg.Proxy.Password = ""
		cfg.JumpHost.Password = ""
	}()

	probeCtx, cancel := context.WithTimeout(ctx, probePerHostTimeout)
	defer cancel()

	targetAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(defaultPort(cfg.Port)))
	started := time.Now()

	var (
		conn        net.Conn
		jumpClients []*ssh.Client
	)
	visited := map[string]bool{}
	if cfg.ID != "" {
		visited[cfg.ID] = true
	}

	switch cfg.JumpHost.Mode {
	case models.JumpServer:
		conn, jumpClients, _, err = dialViaJumpServer(probeCtx, cfg, targetAddr, m.store, visited, 0, probePerHostTimeout)
	case models.JumpCustom:
		conn, jumpClients, _, err = dialViaCustomJump(probeCtx, cfg, targetAddr, m.store, probePerHostTimeout)
	default:
		conn, _, err = dialTargetConn(probeCtx, cfg.Proxy, targetAddr, probePerHostTimeout)
	}
	if err != nil {
		closeAll(jumpClients)
		return models.ServerLatencyResult{
			ServerID:  serverID,
			Reachable: false,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			Error:     err.Error(),
		}
	}

	deadline := started.Add(probePerHostTimeout)
	if ctxDL, ok := probeCtx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}
	_ = conn.SetReadDeadline(deadline)
	stopClose := context.AfterFunc(probeCtx, func() {
		_ = conn.Close()
	})

	bannerOK, bannerErr := readSSHBanner(conn)
	_ = stopClose()
	elapsedMs := time.Since(started).Milliseconds()
	_ = conn.Close()
	closeAll(jumpClients)

	if !bannerOK {
		errMsg := "未收到有效 SSH 协议响应"
		if bannerErr != nil {
			errMsg = fmt.Sprintf("读取 SSH 握手标识失败: %v", bannerErr)
		}
		return models.ServerLatencyResult{
			ServerID:  serverID,
			Reachable: false,
			CheckedAt: time.Now().UTC().Format(time.RFC3339),
			Error:     errMsg,
		}
	}
	if elapsedMs < 0 {
		elapsedMs = 0
	}
	return models.ServerLatencyResult{
		ServerID:  serverID,
		Reachable: true,
		LatencyMs: elapsedMs,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

func readSSHBanner(conn net.Conn) (bool, error) {
	var buf [maxSSHBannerBytes]byte
	total := 0
	for total < maxSSHBannerBytes {
		n, err := conn.Read(buf[total:])
		if n > 0 {
			total += n
			chunk := string(buf[:total])
			if strings.Contains(chunk, "SSH-") {
				return true, nil
			}
			if strings.Contains(chunk, "\n") && strings.HasPrefix(chunk, "HTTP/") {
				return false, errors.New("目标端口返回 HTTP 而非 SSH")
			}
		}
		if err != nil {
			if strings.Contains(string(buf[:total]), "SSH-") {
				return true, nil
			}
			return false, err
		}
	}
	return strings.Contains(string(buf[:total]), "SSH-"), nil
}
