package sshclient

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/ssh"
)

type activeTunnel struct {
	m               *Manager
	rule            models.TunnelRule
	serverName      string
	serverEndpoint  string
	listenAddr      string
	targetAddr      string
	ln              net.Listener
	sshClient       *ssh.Client
	ownDial         *DialResult
	transportDoneCh <-chan struct{}
	sessionStopCh   <-chan struct{}

	ctx           context.Context
	cancel        context.CancelFunc
	stopCh        chan struct{}
	resumeProbeCh chan struct{}
	stopOnce      sync.Once
	wg            sync.WaitGroup

	keepAliveInFlight atomic.Bool

	connsMu sync.Mutex
	conns   map[io.Closer]struct{}

	activeConns atomic.Int32
	bytesTx     atomic.Int64
	bytesRx     atomic.Int64

	stateMu     sync.RWMutex
	status      string
	lastErr     string
	userStopped bool
}

func formatTunnelAddresses(rule models.TunnelRule) (listenAddr, targetAddr string) {
	bindHost := strings.TrimSpace(rule.BindHost)
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	listenAddr = net.JoinHostPort(bindHost, strconv.Itoa(rule.ListenPort))
	switch rule.Mode {
	case models.TunnelModeDynamic:
		targetAddr = "SOCKS5"
	default:
		if rule.TargetHost != "" && rule.TargetPort > 0 {
			targetAddr = net.JoinHostPort(rule.TargetHost, strconv.Itoa(rule.TargetPort))
		}
	}
	return listenAddr, targetAddr
}

func (t *activeTunnel) snapshotView() models.TunnelView {
	t.stateMu.RLock()
	st := t.status
	lastErr := t.lastErr
	rule := t.rule
	srvName := t.serverName
	lAddr := t.listenAddr
	tAddr := t.targetAddr
	t.stateMu.RUnlock()

	conns := int(t.activeConns.Load())
	if conns < 0 {
		conns = 0
	}
	return models.TunnelView{
		TunnelRule:  rule,
		ServerName:  srvName,
		Status:      st,
		ListenAddr:  lAddr,
		TargetAddr:  tAddr,
		ActiveConns: conns,
		BytesTx:     t.bytesTx.Load(),
		BytesRx:     t.bytesRx.Load(),
		LastError:   lastErr,
	}
}

func (t *activeTunnel) getStatus() string {
	t.stateMu.RLock()
	defer t.stateMu.RUnlock()
	return t.status
}

func (t *activeTunnel) trackConn(c io.Closer) bool {
	if c == nil {
		return false
	}
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	select {
	case <-t.stopCh:
		_ = c.Close()
		return false
	default:
		t.conns[c] = struct{}{}
		return true
	}
}

func (t *activeTunnel) untrackConn(c io.Closer) {
	if c == nil {
		return
	}
	t.connsMu.Lock()
	delete(t.conns, c)
	t.connsMu.Unlock()
}

func (t *activeTunnel) closeAllConns() {
	t.connsMu.Lock()
	list := make([]io.Closer, 0, len(t.conns))
	for c := range t.conns {
		list = append(list, c)
	}
	clear(t.conns)
	t.connsMu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

func (t *activeTunnel) shutdown(userInitiated bool, errMsg string) {
	t.stopOnce.Do(func() {
		t.stateMu.Lock()
		if userInitiated {
			t.userStopped = true
			t.status = models.TunnelStatusStopped
			t.lastErr = ""
		} else if errMsg != "" {
			t.status = models.TunnelStatusError
			t.lastErr = errMsg
		} else {
			t.status = models.TunnelStatusStopped
		}
		t.stateMu.Unlock()

		close(t.stopCh)
		if t.cancel != nil {
			t.cancel()
		}
		if t.ln != nil {
			_ = t.ln.Close()
		}
		t.closeAllConns()
		if t.ownDial != nil {
			t.ownDial.Close()
		}
	})
}

type atomicCountWriter struct {
	w       io.Writer
	counter *atomic.Int64
}

func (aw *atomicCountWriter) Write(p []byte) (int, error) {
	n, err := aw.w.Write(p)
	if n > 0 {
		aw.counter.Add(int64(n))
	}
	return n, err
}

func closeWriteIfPossible(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func (t *activeTunnel) relayBidirectional(clientSide, targetSide net.Conn) {
	if !t.trackConn(clientSide) {
		_ = targetSide.Close()
		return
	}
	if !t.trackConn(targetSide) {
		t.untrackConn(clientSide)
		_ = clientSide.Close()
		return
	}
	t.activeConns.Add(1)
	defer func() {
		t.activeConns.Add(-1)
		t.untrackConn(clientSide)
		t.untrackConn(targetSide)
		_ = clientSide.Close()
		_ = targetSide.Close()
	}()

	var copyWg sync.WaitGroup
	copyWg.Add(2)
	go func() {
		defer copyWg.Done()
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(&atomicCountWriter{w: targetSide, counter: &t.bytesTx}, clientSide, buf)
		closeWriteIfPossible(targetSide)
	}()
	go func() {
		defer copyWg.Done()
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(&atomicCountWriter{w: clientSide, counter: &t.bytesRx}, targetSide, buf)
		closeWriteIfPossible(clientSide)
	}()
	copyWg.Wait()
}

func (t *activeTunnel) dedicatedKeepAliveLoop() {
	defer t.wg.Done()
	interval := getTunnelKeepAliveInterval()
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	failures := 0
	failTunnel := func() {
		if t.sshClient != nil {
			_ = t.sshClient.Close()
		}
		if t.ownDial != nil {
			t.ownDial.Close()
		}
		t.onTransportClosed("隧道连接心跳超时")
	}

	for {
		select {
		case <-t.stopCh:
			return
		case <-t.resumeProbeCh:
			if t.m != nil && t.m.suspended.Load() {
				failures = 0
				continue
			}
			wakeTimeout := getWakeProbeTimeout()
			err := sendKeepAliveProbe(t.sshClient, t.stopCh, wakeTimeout, &t.keepAliveInFlight)
			if err == nil || errors.Is(err, context.Canceled) {
				if err == nil {
					failures = 0
				}
				continue
			}
			if t.m != nil && t.m.suspended.Load() {
				failures = 0
				continue
			}
			err2 := sendKeepAliveProbe(t.sshClient, t.stopCh, wakeTimeout, &t.keepAliveInFlight)
			if err2 == nil || errors.Is(err2, context.Canceled) {
				if err2 == nil {
					failures = 0
				}
				continue
			}
			if t.m != nil && t.m.suspended.Load() {
				failures = 0
				continue
			}
			failTunnel()
			return
		case <-ticker.C:
			if t.m != nil && t.m.suspended.Load() {
				failures = 0
				continue
			}
			err := sendKeepAliveProbe(t.sshClient, t.stopCh, getKeepAliveProbeTimeout(), &t.keepAliveInFlight)
			if errors.Is(err, context.Canceled) {
				return
			}
			if t.m != nil && t.m.suspended.Load() {
				failures = 0
				continue
			}
			if err != nil {
				failures++
				if failures >= 2 {
					failTunnel()
					return
				}
			} else {
				failures = 0
			}
		}
	}
}

func (t *activeTunnel) watchTransport() {
	defer t.wg.Done()
	waitCh := t.transportDoneCh
	if waitCh == nil && t.sshClient != nil {
		ch := make(chan struct{})
		cli := t.sshClient
		go func() {
			_ = cli.Wait()
			close(ch)
		}()
		waitCh = ch
	}

	select {
	case <-waitCh:
		t.onTransportClosed("SSH 连接已断开")
	case <-t.sessionStopCh:
		t.onTransportClosed("终端会话已关闭，隧道已停止")
	case <-t.stopCh:
		return
	}
}

func (t *activeTunnel) onTransportClosed(reason string) {
	select {
	case <-t.stopCh:
		return
	default:
	}
	t.shutdown(false, reason)
	if t.m != nil {
		diagInfo(diagDomainTunnel, "transport.closed", time.Time{}, reason)
		t.m.emitTunnelStatus(t.snapshotView())
	}
}

func (t *activeTunnel) acceptLoop() {
	defer t.wg.Done()
	for {
		conn, err := t.ln.Accept()
		if err != nil {
			select {
			case <-t.stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) || strings.Contains(strings.ToLower(err.Error()), "closed") || errors.Is(err, io.EOF) {
				t.onTransportClosed("监听通道已关闭")
				return
			}
			t.onTransportClosed(err.Error())
			return
		}
		select {
		case <-t.stopCh:
			_ = conn.Close()
			return
		default:
		}
		t.wg.Add(1)
		go func(c net.Conn) {
			defer t.wg.Done()
			t.handleAcceptedConn(c)
		}(conn)
	}
}

func (t *activeTunnel) tunnelBaseContext() context.Context {
	if t.ctx != nil {
		return t.ctx
	}
	return context.Background()
}

func (t *activeTunnel) handleAcceptedConn(conn net.Conn) {
	if !t.trackConn(conn) {
		return
	}
	switch t.rule.Mode {
	case models.TunnelModeLocal:
		dialCtx, cancel := context.WithTimeout(t.tunnelBaseContext(), 10*time.Second)
		remoteConn, err := t.sshClient.DialContext(dialCtx, "tcp", t.targetAddr)
		cancel()
		if err != nil {
			t.untrackConn(conn)
			_ = conn.Close()
			return
		}
		t.relayBidirectional(conn, remoteConn)

	case models.TunnelModeRemote:
		dialer := net.Dialer{Timeout: 10 * time.Second}
		localConn, err := dialer.DialContext(t.tunnelBaseContext(), "tcp", t.targetAddr)
		if err != nil {
			t.untrackConn(conn)
			_ = conn.Close()
			return
		}
		t.relayBidirectional(conn, localConn)

	case models.TunnelModeDynamic:
		t.handleSOCKS5Conn(conn)

	default:
		t.untrackConn(conn)
		_ = conn.Close()
	}
}
