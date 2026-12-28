package sshclient

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/ssh"
)

type tunnelStartFlight struct {
	gen      uint64
	serverID string
	rule     models.TunnelRule
	cancel   context.CancelFunc
}

func tunnelRuleConfigEqual(a, b models.TunnelRule) bool {
	return a.ServerID == b.ServerID &&
		a.Mode == b.Mode &&
		a.BindHost == b.BindHost &&
		a.ListenPort == b.ListenPort &&
		a.TargetHost == b.TargetHost &&
		a.TargetPort == b.TargetPort
}

func tunnelServerEndpoint(srv *models.ServerConfig) string {
	if srv == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d|%s|%s|%s|%s:%d",
		strings.TrimSpace(srv.Host), srv.Port,
		strings.TrimSpace(srv.Username),
		string(srv.JumpHost.Mode),
		strings.TrimSpace(srv.JumpHost.ServerID),
		strings.TrimSpace(srv.JumpHost.Host), srv.JumpHost.Port,
	)
}

func (m *Manager) ensureTunnelMapsLocked() {
	if m.tunnels == nil {
		m.tunnels = make(map[string]*activeTunnel)
	}
	if m.tunnelStarts == nil {
		m.tunnelStarts = make(map[string]*tunnelStartFlight)
	}
	if m.tunnelRuleGen == nil {
		m.tunnelRuleGen = make(map[string]uint64)
	}
}

func (m *Manager) findConnectedServerClient(serverID string) (*ssh.Client, <-chan struct{}) {
	_, cli, stopCh := m.findConnectedServerDial(serverID)
	return cli, stopCh
}

func (m *Manager) findConnectedServerDial(serverID string) (*DialResult, *ssh.Client, <-chan struct{}) {
	if m == nil || serverID == "" {
		return nil, nil, nil
	}
	m.mu.RLock()
	sessions := make([]*sessionState, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.RUnlock()

	for _, s := range sessions {
		s.mu.Lock()
		var dr *DialResult
		var cli *ssh.Client
		var stopCh <-chan struct{}
		if !s.closed && !s.userClosed && s.info.ServerID == serverID && s.dialRes != nil && s.dialRes.Client != nil {
			dr = s.dialRes
			cli = s.dialRes.Client
			stopCh = s.stopCh
		}
		s.mu.Unlock()
		if cli != nil {
			return dr, cli, stopCh
		}
	}
	return nil, nil, nil
}

func (m *Manager) emitTunnelStatus(view models.TunnelView) {
	m.emit("tunnel:status", view)
}

func (m *Manager) serverNameByID(serverID string) string {
	if m == nil || m.store == nil || serverID == "" {
		return ""
	}
	for _, s := range m.store.ListServers() {
		if s.ID == serverID {
			return s.Name
		}
	}
	return ""
}

// TunnelViewForRule builds a TunnelView merging vault metadata with live runtime status.
func (m *Manager) TunnelViewForRule(rule models.TunnelRule) models.TunnelView {
	srvName := m.serverNameByID(rule.ServerID)
	lAddr, tAddr := formatTunnelAddresses(rule)

	m.tunnelMu.Lock()
	act := m.tunnels[rule.ID]
	m.tunnelMu.Unlock()

	if act != nil {
		act.stateMu.Lock()
		act.rule = rule
		if srvName != "" {
			act.serverName = srvName
		}
		if act.status != models.TunnelStatusRunning {
			act.listenAddr = lAddr
			act.targetAddr = tAddr
		}
		act.stateMu.Unlock()
		return act.snapshotView()
	}

	return models.TunnelView{
		TunnelRule: rule,
		ServerName: srvName,
		Status:     models.TunnelStatusStopped,
		ListenAddr: lAddr,
		TargetAddr: tAddr,
	}
}

// ListTunnels returns all tunnel views (optionally filtered by serverID).
func (m *Manager) ListTunnels(serverID string) []models.TunnelView {
	if m == nil || m.store == nil {
		return []models.TunnelView{}
	}
	rules := m.store.ListTunnels(serverID)
	srvNames := make(map[string]string)
	for _, s := range m.store.ListServers() {
		srvNames[s.ID] = s.Name
	}

	m.tunnelMu.Lock()
	activeMap := make(map[string]*activeTunnel, len(m.tunnels))
	for k, v := range m.tunnels {
		activeMap[k] = v
	}
	m.tunnelMu.Unlock()

	out := make([]models.TunnelView, 0, len(rules))
	for _, r := range rules {
		srvName := srvNames[r.ServerID]
		if act := activeMap[r.ID]; act != nil {
			view := act.snapshotView()
			view.TunnelRule = r
			if srvName != "" {
				view.ServerName = srvName
			}
			out = append(out, view)
			continue
		}
		lAddr, tAddr := formatTunnelAddresses(r)
		out = append(out, models.TunnelView{
			TunnelRule: r,
			ServerName: srvName,
			Status:     models.TunnelStatusStopped,
			ListenAddr: lAddr,
			TargetAddr: tAddr,
		})
	}
	return out
}

func (m *Manager) recordTunnelFailure(rule models.TunnelRule, srvName, stage string, start time.Time, err error) (models.TunnelView, error) {
	wrapped := codedErr(diag.ErrSSHTunnel, diagDomainTunnel, stage, start, err)
	lAddr, tAddr := formatTunnelAddresses(rule)
	errEntry := &activeTunnel{
		m:          m,
		rule:       rule,
		serverName: srvName,
		listenAddr: lAddr,
		targetAddr: tAddr,
		stopCh:     make(chan struct{}),
		conns:      make(map[io.Closer]struct{}),
		status:     models.TunnelStatusError,
		lastErr:    wrapped.Error(),
	}
	close(errEntry.stopCh)

	m.tunnelMu.Lock()
	if existing := m.tunnels[rule.ID]; existing == nil || existing.getStatus() != models.TunnelStatusRunning {
		m.tunnels[rule.ID] = errEntry
	}
	m.tunnelMu.Unlock()

	view := errEntry.snapshotView()
	m.emitTunnelStatus(view)
	return view, wrapped
}

// StartTunnel starts local (-L), remote (-R), or dynamic SOCKS5 (-D) port forwarding for ruleID.
func (m *Manager) StartTunnel(ctx context.Context, ruleID string) (models.TunnelView, error) {
	start := time.Now()
	if m == nil || m.store == nil {
		return models.TunnelView{}, diag.New(diag.ErrNotReady, diagDomainTunnel, "start", "核心尚未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cleanID := strings.TrimSpace(ruleID)
	rule, err := m.store.GetTunnel(cleanID)
	if err != nil {
		return models.TunnelView{}, codedErr(diag.ErrSSHTunnel, diagDomainTunnel, "start.rule", start, err)
	}
	srv, err := m.store.GetServerInternal(rule.ServerID)
	if err != nil {
		return m.recordTunnelFailure(*rule, "", "start.server", start, err)
	}
	srvName := srv.Name
	srvEndpoint := tunnelServerEndpoint(srv)

	m.tunnelMu.Lock()
	m.ensureTunnelMapsLocked()
	if cur := m.tunnels[rule.ID]; cur != nil && cur.getStatus() == models.TunnelStatusRunning {
		view := cur.snapshotView()
		m.tunnelMu.Unlock()
		srv.Password = ""
		srv.Proxy.Password = ""
		srv.JumpHost.Password = ""
		return view, nil
	}
	prevFlight := m.tunnelStarts[rule.ID]
	m.tunnelRuleGen[rule.ID]++
	gen := m.tunnelRuleGen[rule.ID]
	startCtx, cancelStart := context.WithCancel(ctx)
	flight := &tunnelStartFlight{
		gen:      gen,
		serverID: rule.ServerID,
		rule:     *rule,
		cancel:   cancelStart,
	}
	m.tunnelStarts[rule.ID] = flight
	epoch := m.tunnelEpoch.Load()
	m.tunnelMu.Unlock()

	if prevFlight != nil && prevFlight.cancel != nil {
		prevFlight.cancel()
	}
	defer func() {
		cancelStart()
		m.tunnelMu.Lock()
		if m.tunnelStarts[rule.ID] == flight {
			delete(m.tunnelStarts, rule.ID)
		}
		m.tunnelMu.Unlock()
	}()

	isAborted := func() bool {
		m.tunnelMu.Lock()
		aborted := m.tunnelEpoch.Load() != epoch || m.tunnelRuleGen[rule.ID] != gen
		m.tunnelMu.Unlock()
		return aborted || startCtx.Err() != nil
	}

	borrowedDial, sshCli, sessStopCh := m.findConnectedServerDial(rule.ServerID)
	var ownDial *DialResult
	if sshCli == nil {
		dialRes, dErr := DialServer(startCtx, srv, m.store)
		srv.Password = ""
		srv.Proxy.Password = ""
		srv.JumpHost.Password = ""
		if dErr != nil {
			if isAborted() {
				return models.TunnelView{}, diag.New(diag.ErrSSHTunnel, diagDomainTunnel, "start.aborted", "隧道启动已取消")
			}
			return m.recordTunnelFailure(*rule, srvName, "start.dial", start, dErr)
		}
		ownDial = dialRes
		sshCli = dialRes.Client
	} else {
		srv.Password = ""
		srv.Proxy.Password = ""
		srv.JumpHost.Password = ""
	}

	if isAborted() {
		if ownDial != nil {
			ownDial.Close()
		}
		return models.TunnelView{}, diag.New(diag.ErrSSHTunnel, diagDomainTunnel, "start.aborted", "隧道启动已取消")
	}

	lAddr, tAddr := formatTunnelAddresses(*rule)
	var ln net.Listener
	switch rule.Mode {
	case models.TunnelModeLocal, models.TunnelModeDynamic:
		ln, err = net.Listen("tcp", lAddr)
	case models.TunnelModeRemote:
		ln, err = sshCli.Listen("tcp", lAddr)
	default:
		err = fmt.Errorf("不支持的转发模式: %s", rule.Mode)
	}
	if err != nil {
		if ownDial != nil {
			ownDial.Close()
		}
		if isAborted() {
			return models.TunnelView{}, diag.New(diag.ErrSSHTunnel, diagDomainTunnel, "start.aborted", "隧道启动已取消")
		}
		return m.recordTunnelFailure(*rule, srvName, "start.listen", start, err)
	}
	if actualAddr := ln.Addr(); actualAddr != nil && actualAddr.String() != "" {
		lAddr = actualAddr.String()
	}

	// Re-verify rule and target server still exist with unchanged parameters before committing.
	latestRule, rErr := m.store.GetTunnel(rule.ID)
	ruleStillValid := rErr == nil && latestRule != nil && tunnelRuleConfigEqual(*latestRule, *rule)
	if ruleStillValid {
		if latestSrv, sErr := m.store.GetServerInternal(rule.ServerID); sErr != nil || tunnelServerEndpoint(latestSrv) != srvEndpoint {
			ruleStillValid = false
			if latestSrv != nil {
				latestSrv.Password = ""
				latestSrv.Proxy.Password = ""
				latestSrv.JumpHost.Password = ""
			}
		} else {
			latestSrv.Password = ""
			latestSrv.Proxy.Password = ""
			latestSrv.JumpHost.Password = ""
		}
	}

	var transportDone <-chan struct{}
	if ownDial != nil {
		transportDone = ownDial.Done()
	} else if borrowedDial != nil {
		transportDone = borrowedDial.Done()
	}

	tunCtx, cancelTun := context.WithCancel(context.Background())
	tun := &activeTunnel{
		m:               m,
		rule:            *rule,
		serverName:      srvName,
		serverEndpoint:  srvEndpoint,
		listenAddr:      lAddr,
		targetAddr:      tAddr,
		ln:              ln,
		sshClient:       sshCli,
		ownDial:         ownDial,
		transportDoneCh: transportDone,
		sessionStopCh:   sessStopCh,
		ctx:             tunCtx,
		cancel:          cancelTun,
		stopCh:          make(chan struct{}),
		resumeProbeCh:   make(chan struct{}, 1),
		conns:           make(map[io.Closer]struct{}),
		status:          models.TunnelStatusRunning,
	}

	m.tunnelMu.Lock()
	if !ruleStillValid || m.tunnelEpoch.Load() != epoch || m.tunnelRuleGen[rule.ID] != gen || startCtx.Err() != nil {
		m.tunnelMu.Unlock()
		cancelTun()
		_ = ln.Close()
		if ownDial != nil {
			ownDial.Close()
		}
		return models.TunnelView{}, diag.New(diag.ErrSSHTunnel, diagDomainTunnel, "start.aborted", "隧道启动已取消")
	}
	if cur := m.tunnels[rule.ID]; cur != nil && cur.getStatus() == models.TunnelStatusRunning {
		view := cur.snapshotView()
		m.tunnelMu.Unlock()
		cancelTun()
		_ = ln.Close()
		if ownDial != nil {
			ownDial.Close()
		}
		return view, nil
	}
	workers := 2
	if ownDial != nil {
		workers = 3
	}
	tun.wg.Add(workers)
	m.tunnels[rule.ID] = tun
	if m.tunnelStarts[rule.ID] == flight {
		delete(m.tunnelStarts, rule.ID)
	}
	m.tunnelMu.Unlock()

	go tun.acceptLoop()
	go tun.watchTransport()
	if ownDial != nil {
		go tun.dedicatedKeepAliveLoop()
	}

	view := tun.snapshotView()
	diagInfo(diagDomainTunnel, "start.ok", start, diagDetailf("mode=%s listen=%s", rule.Mode, lAddr))
	m.emitTunnelStatus(view)
	return view, nil
}

// StopTunnel stops an active tunnel (or cancels an in-flight start) by ruleID cleanly and emits tunnel:status.
func (m *Manager) StopTunnel(ruleID string) error {
	start := time.Now()
	if m == nil {
		return nil
	}
	cleanID := strings.TrimSpace(ruleID)
	m.tunnelMu.Lock()
	m.ensureTunnelMapsLocked()
	m.tunnelRuleGen[cleanID]++
	flight := m.tunnelStarts[cleanID]
	delete(m.tunnelStarts, cleanID)
	tun := m.tunnels[cleanID]
	delete(m.tunnels, cleanID)
	m.tunnelMu.Unlock()

	if flight != nil && flight.cancel != nil {
		flight.cancel()
	}
	if tun == nil {
		return nil
	}
	wasRunning := tun.getStatus() == models.TunnelStatusRunning
	tun.shutdown(true, "")
	tun.wg.Wait()
	if wasRunning {
		diagInfo(diagDomainTunnel, "stop", start, "id="+cleanID)
	}
	view := tun.snapshotView()
	view.ActiveConns = 0
	m.emitTunnelStatus(view)
	return nil
}

// StopTunnelsForServer stops all active tunnels (and cancels in-flight starts) associated with serverID.
func (m *Manager) StopTunnelsForServer(serverID string) {
	if m == nil {
		return
	}
	cleanSrv := strings.TrimSpace(serverID)
	if cleanSrv == "" {
		return
	}
	m.tunnelMu.Lock()
	m.ensureTunnelMapsLocked()
	var targets []*activeTunnel
	var cancels []context.CancelFunc
	for id, flight := range m.tunnelStarts {
		if flight.serverID == cleanSrv {
			m.tunnelRuleGen[id]++
			if flight.cancel != nil {
				cancels = append(cancels, flight.cancel)
			}
			delete(m.tunnelStarts, id)
		}
	}
	for id, tun := range m.tunnels {
		if tun.rule.ServerID == cleanSrv {
			m.tunnelRuleGen[id]++
			targets = append(targets, tun)
			delete(m.tunnels, id)
		}
	}
	m.tunnelMu.Unlock()

	for _, c := range cancels {
		c()
	}
	for _, tun := range targets {
		tun.shutdown(true, "")
	}
	for _, tun := range targets {
		tun.wg.Wait()
		view := tun.snapshotView()
		view.ActiveConns = 0
		m.emitTunnelStatus(view)
	}
}

// StopAllTunnels stops every active tunnel and aborts all in-flight starts across all servers.
func (m *Manager) StopAllTunnels() {
	if m == nil {
		return
	}
	m.tunnelEpoch.Add(1)
	m.tunnelMu.Lock()
	m.ensureTunnelMapsLocked()
	cancels := make([]context.CancelFunc, 0, len(m.tunnelStarts))
	for id, flight := range m.tunnelStarts {
		m.tunnelRuleGen[id]++
		if flight.cancel != nil {
			cancels = append(cancels, flight.cancel)
		}
		delete(m.tunnelStarts, id)
	}
	targets := make([]*activeTunnel, 0, len(m.tunnels))
	for id, tun := range m.tunnels {
		m.tunnelRuleGen[id]++
		targets = append(targets, tun)
		delete(m.tunnels, id)
	}
	m.tunnelMu.Unlock()

	for _, c := range cancels {
		c()
	}
	for _, tun := range targets {
		tun.shutdown(true, "")
	}
	for _, tun := range targets {
		tun.wg.Wait()
	}
}

// ReconcileTunnels stops any active tunnel (and cancels any in-flight start) whose rule was deleted,
// whose server no longer exists or changed target endpoint, or whose forwarding configuration changed.
func (m *Manager) ReconcileTunnels(validRules []models.TunnelRule, validServerIDs map[string]bool) {
	if m == nil {
		return
	}
	ruleMap := make(map[string]models.TunnelRule, len(validRules))
	for _, r := range validRules {
		if r.ID == "" {
			continue
		}
		if validServerIDs != nil && !validServerIDs[r.ServerID] {
			continue
		}
		ruleMap[r.ID] = r
	}

	serverEndpoints := make(map[string]string)
	if m.store != nil {
		for _, r := range ruleMap {
			if _, seen := serverEndpoints[r.ServerID]; seen {
				continue
			}
			if srv, err := m.store.GetServerInternal(r.ServerID); err == nil && srv != nil {
				serverEndpoints[r.ServerID] = tunnelServerEndpoint(srv)
				srv.Password = ""
				srv.Proxy.Password = ""
				srv.JumpHost.Password = ""
			}
		}
	}

	m.tunnelMu.Lock()
	m.ensureTunnelMapsLocked()
	var cancels []context.CancelFunc
	for id, flight := range m.tunnelStarts {
		next, ok := ruleMap[id]
		if !ok || !tunnelRuleConfigEqual(flight.rule, next) {
			m.tunnelRuleGen[id]++
			if flight.cancel != nil {
				cancels = append(cancels, flight.cancel)
			}
			delete(m.tunnelStarts, id)
		}
	}
	var targets []*activeTunnel
	for id, tun := range m.tunnels {
		next, ok := ruleMap[id]
		if !ok {
			m.tunnelRuleGen[id]++
			targets = append(targets, tun)
			delete(m.tunnels, id)
			continue
		}
		tun.stateMu.RLock()
		cur := tun.rule
		curEndpoint := tun.serverEndpoint
		tun.stateMu.RUnlock()
		endpointChanged := curEndpoint != "" && serverEndpoints[next.ServerID] != "" && curEndpoint != serverEndpoints[next.ServerID]
		if !tunnelRuleConfigEqual(cur, next) || endpointChanged {
			m.tunnelRuleGen[id]++
			targets = append(targets, tun)
			delete(m.tunnels, id)
			continue
		}
		tun.stateMu.Lock()
		tun.rule = next
		tun.stateMu.Unlock()
	}
	m.tunnelMu.Unlock()

	for _, c := range cancels {
		c()
	}
	for _, tun := range targets {
		tun.shutdown(true, "")
	}
	for _, tun := range targets {
		tun.wg.Wait()
		view := tun.snapshotView()
		view.ActiveConns = 0
		m.emitTunnelStatus(view)
	}
}

func (m *Manager) autoStartTunnelsForServer(serverID string) {
	if m == nil || m.store == nil || serverID == "" {
		return
	}
	rules := m.store.ListTunnels(serverID)
	for _, r := range rules {
		if !r.AutoStart {
			continue
		}
		ruleID := r.ID
		m.tunnelMu.Lock()
		alreadyRunning := m.tunnels[ruleID] != nil && m.tunnels[ruleID].getStatus() == models.TunnelStatusRunning
		m.tunnelMu.Unlock()
		if alreadyRunning {
			continue
		}
		go func(id string) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_, _ = m.StartTunnel(ctx, id)
		}(ruleID)
	}
}
