package sshclient

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/netproxy"
	"golang.org/x/crypto/ssh"
)

const (
	stdioBridgeCmdOpen  uint8 = 1
	stdioBridgeCmdData  uint8 = 2
	stdioBridgeCmdClose uint8 = 3

	maxStdioFramePayload = 256 * 1024
)

// Inline Python 3 loopback TCP multiplexer bound strictly to 127.0.0.1:0 when sshd has AllowTcpForwarding no.
// Frame format (big-endian): [conn_id:uint32][cmd:uint8][length:uint32][payload:bytes]
const pythonStdioBridgeScript = `import os, socket, struct, sys, threading
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 0))
srv.listen(64)
port = srv.getsockname()[1]
out = sys.stdout.buffer
inp = sys.stdin.buffer
out.write(('PORT=%d\n' % port).encode('ascii'))
out.flush()
wlock = threading.Lock()
conns = {}
clock = threading.Lock()
next_id = [1]
def send_frame(cid, cmd, data=b''):
    hdr = struct.pack('>IBI', cid, cmd, len(data))
    with wlock:
        try:
            out.write(hdr)
            if data:
                out.write(data)
            out.flush()
        except Exception:
            os._exit(0)
def pump_sock(cid, s):
    try:
        while True:
            chunk = s.recv(32768)
            if not chunk:
                break
            send_frame(cid, 2, chunk)
    except Exception:
        pass
    finally:
        with clock:
            conns.pop(cid, None)
        try:
            s.close()
        except Exception:
            pass
        send_frame(cid, 3, b'')
def accept_loop():
    while True:
        try:
            c, _ = srv.accept()
        except Exception:
            break
        with clock:
            cid = next_id[0]
            next_id[0] += 1
            conns[cid] = c
        send_frame(cid, 1, b'')
        t = threading.Thread(target=pump_sock, args=(cid, c), daemon=True)
        t.start()
threading.Thread(target=accept_loop, daemon=True).start()
def read_exact(n):
    buf = bytearray()
    while len(buf) < n:
        ch = inp.read(n - len(buf))
        if not ch:
            return None
        buf.extend(ch)
    return bytes(buf)
while True:
    hdr = read_exact(9)
    if hdr is None:
        break
    cid, cmd, length = struct.unpack('>IBI', hdr)
    payload = read_exact(length) if length > 0 else b''
    if payload is None:
        break
    with clock:
        s = conns.get(cid)
    if cmd == 2 and s is not None:
        try:
            s.sendall(payload)
        except Exception:
            with clock:
                conns.pop(cid, None)
            try:
                s.close()
            except Exception:
                pass
    elif cmd == 3 and s is not None:
        with clock:
            conns.pop(cid, None)
        try:
            s.shutdown(socket.SHUT_WR)
        except Exception:
            pass
        try:
            s.close()
        except Exception:
            pass
`

type lockedWriteCloser struct {
	mu     sync.Mutex
	wc     io.WriteCloser
	closed bool
}

func newLockedWriteCloser(wc io.WriteCloser) *lockedWriteCloser {
	return &lockedWriteCloser{wc: wc}
}

func (l *lockedWriteCloser) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.wc == nil {
		return 0, io.ErrClosedPipe
	}
	return l.wc.Write(p)
}

func (l *lockedWriteCloser) WriteFrame(hdr []byte, payload []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.wc == nil {
		return io.ErrClosedPipe
	}
	if _, err := l.wc.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := l.wc.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (l *lockedWriteCloser) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.wc == nil {
		return nil
	}
	l.closed = true
	return l.wc.Close()
}

type activeRemoteProxy struct {
	sessionID  string
	listenPort int
	transport  string // "ssh-reverse" | "stdio-bridge"

	cfgMu       sync.RWMutex
	getProxyCfg func() models.ProxyConfig

	ctx      context.Context
	cancel   context.CancelFunc
	stopOnce sync.Once
	alive    atomic.Bool

	ln         net.Listener
	stdioGuard *guardedSSHSession
	stdioIn    *lockedWriteCloser

	activeConns      atomic.Int32
	bytesTransferred atomic.Int64
	wg               sync.WaitGroup
}

func (rp *activeRemoteProxy) setProxyCfg(fn func() models.ProxyConfig) {
	if rp == nil {
		return
	}
	rp.cfgMu.Lock()
	rp.getProxyCfg = fn
	rp.cfgMu.Unlock()
}

func isEffectiveAppProxyConfigured(cfg models.ProxyConfig) bool {
	pt := models.ProxyType(strings.ToLower(strings.TrimSpace(string(cfg.Type))))
	return strings.TrimSpace(cfg.Host) != "" && cfg.Port > 0 && cfg.Port <= 65535 &&
		(pt == models.ProxyHTTP || pt == models.ProxySOCKS5)
}

func (rp *activeRemoteProxy) snapshotStatus() models.RemoteProxyStatus {
	if rp == nil || !rp.alive.Load() {
		sid := ""
		if rp != nil {
			sid = rp.sessionID
		}
		return models.RemoteProxyStatus{
			SessionID: sid,
			Enabled:   false,
		}
	}
	viaApp := isEffectiveAppProxyConfigured(rp.currentProxyCfg())
	conns := int(rp.activeConns.Load())
	if conns < 0 {
		conns = 0
	}
	httpURL := fmt.Sprintf("http://127.0.0.1:%d", rp.listenPort)
	socksURL := fmt.Sprintf("socks5h://127.0.0.1:%d", rp.listenPort)
	return models.RemoteProxyStatus{
		SessionID:        rp.sessionID,
		Enabled:          true,
		ListenPort:       rp.listenPort,
		HTTPProxyURL:     httpURL,
		SOCKSProxyURL:    socksURL,
		ViaAppProxy:      viaApp,
		Transport:        rp.transport,
		ActiveConns:      conns,
		BytesTransferred: rp.bytesTransferred.Load(),
	}
}

func (rp *activeRemoteProxy) stop() {
	if rp == nil {
		return
	}
	rp.stopOnce.Do(func() {
		rp.alive.Store(false)
		if rp.cancel != nil {
			rp.cancel()
		}
		if rp.ln != nil {
			_ = rp.ln.Close()
		}
		if rp.stdioIn != nil {
			_ = rp.stdioIn.Close()
		}
		if rp.stdioGuard != nil {
			rp.stdioGuard.Abort()
		}
	})
}

// SetAllowLoopbackProxyTargetForTest enables loopback destination targets inside unit/integration tests.
// Production builds always leave this false so remote processes cannot probe client localhost services.
func (m *Manager) SetAllowLoopbackProxyTargetForTest(allow bool) {
	if m == nil {
		return
	}
	m.remoteProxyMu.Lock()
	m.allowLoopbackTest = allow
	m.remoteProxyMu.Unlock()
}

func (m *Manager) isLoopbackAllowedForTest() bool {
	if m == nil {
		return false
	}
	m.remoteProxyMu.Lock()
	defer m.remoteProxyMu.Unlock()
	return m.allowLoopbackTest
}

func buildProxyExportCommand(port int) string {
	httpURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	socksURL := fmt.Sprintf("socks5h://127.0.0.1:%d", port)
	return fmt.Sprintf(
		"export http_proxy=%s https_proxy=%s HTTP_PROXY=%s HTTPS_PROXY=%s all_proxy=%s ALL_PROXY=%s no_proxy=127.0.0.1,localhost,::1 NO_PROXY=127.0.0.1,localhost,::1\r",
		httpURL, httpURL, httpURL, httpURL, socksURL, socksURL,
	)
}

const proxyUnsetCommand = "unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY\r"

// GetSessionRemoteProxyStatus returns the live reverse proxy status for sessionID.
func (m *Manager) GetSessionRemoteProxyStatus(sessionID string) models.RemoteProxyStatus {
	sid := strings.TrimSpace(sessionID)
	if m == nil || sid == "" {
		return models.RemoteProxyStatus{SessionID: sid, Enabled: false}
	}
	m.remoteProxyMu.Lock()
	rp := m.remoteProxies[sid]
	m.remoteProxyMu.Unlock()
	if rp == nil || !rp.alive.Load() {
		return models.RemoteProxyStatus{SessionID: sid, Enabled: false}
	}
	return rp.snapshotStatus()
}

// StartSessionRemoteProxy starts (or reuses) a session-scoped 127.0.0.1:<ephemeral> mixed-protocol
// reverse proxy on the remote server (trying SSH remote port forwarding first and falling back to an
// inline python3 stdio multiplexer if AllowTcpForwarding is disabled), optionally injecting proxy env vars
// into the interactive terminal PTY.
func (m *Manager) StartSessionRemoteProxy(
	ctx context.Context,
	sessionID string,
	injectEnv bool,
	getProxyCfg func() models.ProxyConfig,
) (models.RemoteProxyStatus, error) {
	sid := strings.TrimSpace(sessionID)
	if m == nil || sid == "" {
		return models.RemoteProxyStatus{}, errors.New("会话 ID 不能为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if getProxyCfg == nil {
		getProxyCfg = func() models.ProxyConfig { return models.ProxyConfig{Type: models.ProxyNone} }
	}

	m.remoteProxyMu.Lock()
	existing := m.remoteProxies[sid]
	if existing != nil && existing.alive.Load() {
		existing.setProxyCfg(getProxyCfg)
		st := existing.snapshotStatus()
		m.remoteProxyMu.Unlock()
		if injectEnv {
			_ = m.WriteInputBytes(sid, []byte(buildProxyExportCommand(st.ListenPort)))
		}
		m.emit("proxy:session-status", st)
		return st, nil
	}
	m.remoteProxyMu.Unlock()

	sess := m.getSession(sid)
	if sess == nil {
		return models.RemoteProxyStatus{}, errors.New("会话不存在或已断开")
	}
	sess.mu.Lock()
	var sshCli *ssh.Client
	var stopCh <-chan struct{}
	if !sess.closed && !sess.userClosed && sess.dialRes != nil {
		sshCli = sess.dialRes.Client
		stopCh = sess.stopCh
	}
	sess.mu.Unlock()
	if sshCli == nil {
		return models.RemoteProxyStatus{}, errors.New("SSH 连接尚未就绪")
	}

	proxyCtx, cancelProxy := context.WithCancel(context.Background())
	rp := &activeRemoteProxy{
		sessionID:   sid,
		getProxyCfg: getProxyCfg,
		ctx:         proxyCtx,
		cancel:      cancelProxy,
	}
	rp.alive.Store(true)

	allowLoopback := m.isLoopbackAllowedForTest()

	// 1. Primary transport: SSH reverse port forward on remote loopback 127.0.0.1:0
	ln, listenErr := sshCli.Listen("tcp", "127.0.0.1:0")
	if listenErr == nil && ln != nil {
		port, pErr := extractListenerPort(ln.Addr())
		if pErr != nil || port <= 0 {
			_ = ln.Close()
			cancelProxy()
			return models.RemoteProxyStatus{}, fmt.Errorf("解析远程代理监听端口失败: %v", pErr)
		}
		rp.listenPort = port
		rp.transport = "ssh-reverse"
		rp.ln = ln

		rp.wg.Add(1)
		go func() {
			defer rp.wg.Done()
			defer m.cleanupExitedRemoteProxy(sid, rp)
			_ = netproxy.ServeMixedProxy(
				proxyCtx,
				ln,
				rp.currentProxyCfg,
				allowLoopback,
				func(delta int) { rp.activeConns.Add(int32(delta)) },
				func(n int64) { rp.bytesTransferred.Add(n) },
			)
		}()
	} else {
		// 2. Fallback transport: inline python3 loopback TCP multiplexer over SSH session stdio
		if fbErr := m.startStdioBridgeRemoteProxy(ctx, proxyCtx, sshCli, rp, allowLoopback); fbErr != nil {
			cancelProxy()
			return models.RemoteProxyStatus{}, fbErr
		}
	}

	// Tie lifecycle to session stopCh so disconnecting the SSH session always tears down the reverse proxy.
	if stopCh != nil {
		go func() {
			select {
			case <-stopCh:
				m.cleanupExitedRemoteProxy(sid, rp)
			case <-proxyCtx.Done():
			}
		}()
	}

	m.remoteProxyMu.Lock()
	// Re-check session still alive & avoid duplicate race
	if cur := m.remoteProxies[sid]; cur != nil && cur.alive.Load() {
		cur.setProxyCfg(getProxyCfg)
		st := cur.snapshotStatus()
		m.remoteProxyMu.Unlock()
		rp.stop()
		rp.wg.Wait()
		if injectEnv {
			_ = m.WriteInputBytes(sid, []byte(buildProxyExportCommand(st.ListenPort)))
		}
		m.emit("proxy:session-status", st)
		return st, nil
	}
	if m.remoteProxies == nil {
		m.remoteProxies = make(map[string]*activeRemoteProxy)
	}
	m.remoteProxies[sid] = rp
	st := rp.snapshotStatus()
	m.remoteProxyMu.Unlock()

	if injectEnv {
		_ = m.WriteInputBytes(sid, []byte(buildProxyExportCommand(st.ListenPort)))
	}
	m.emit("proxy:session-status", st)
	return st, nil
}

func (rp *activeRemoteProxy) currentProxyCfg() models.ProxyConfig {
	if rp == nil {
		return models.ProxyConfig{Type: models.ProxyNone}
	}
	rp.cfgMu.RLock()
	fn := rp.getProxyCfg
	rp.cfgMu.RUnlock()
	if fn == nil {
		return models.ProxyConfig{Type: models.ProxyNone}
	}
	return fn()
}

func extractListenerPort(addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("empty listener addr")
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		return tcpAddr.Port, nil
	}
	_, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(portStr)
}

func (m *Manager) startStdioBridgeRemoteProxy(
	startCtx context.Context,
	proxyCtx context.Context,
	sshCli *ssh.Client,
	rp *activeRemoteProxy,
	allowLoopback bool,
) error {
	initCtx, cancelInit := context.WithTimeout(startCtx, 10*time.Second)
	defer cancelInit()

	ses, err := newSessionWithContext(initCtx, sshCli)
	if err != nil {
		return errors.New("服务器禁用了 TCP 转发且未安装 python3")
	}
	stdinPipe, err := ses.StdinPipe()
	if err != nil {
		_ = ses.Close()
		return errors.New("服务器禁用了 TCP 转发且未安装 python3")
	}
	stdoutPipe, err := ses.StdoutPipe()
	if err != nil {
		_ = ses.Close()
		return errors.New("服务器禁用了 TCP 转发且未安装 python3")
	}

	safeStdin := newLockedWriteCloser(stdinPipe)
	cmd := "python3 -u -c " + shellQuote(pythonStdioBridgeScript)
	guard := newGuardedSSHSession(ses)
	if err := guard.Start(cmd); err != nil {
		_ = safeStdin.Close()
		_ = guard.Close()
		return errors.New("服务器禁用了 TCP 转发且未安装 python3")
	}

	br := bufio.NewReaderSize(stdoutPipe, 64*1024)
	type portRes struct {
		port int
		err  error
	}
	portCh := make(chan portRes, 1)
	go func() {
		line, rErr := br.ReadString('\n')
		if rErr != nil {
			portCh <- portRes{err: rErr}
			return
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "PORT=") {
			portCh <- portRes{err: fmt.Errorf("unexpected bridge banner: %q", line)}
			return
		}
		p, pErr := strconv.Atoi(strings.TrimPrefix(line, "PORT="))
		if pErr != nil || p <= 0 || p > 65535 {
			portCh <- portRes{err: fmt.Errorf("invalid bridge port: %q", line)}
			return
		}
		portCh <- portRes{port: p}
	}()

	var port int
	select {
	case res := <-portCh:
		if res.err != nil {
			_ = safeStdin.Close()
			guard.Abort()
			return errors.New("服务器禁用了 TCP 转发且未安装 python3")
		}
		port = res.port
	case <-initCtx.Done():
		_ = safeStdin.Close()
		guard.Abort()
		return errors.New("服务器禁用了 TCP 转发且未安装 python3")
	}

	writeFrame := func(cid uint32, cmdByte uint8, payload []byte) error {
		var hdr [9]byte
		binary.BigEndian.PutUint32(hdr[0:4], cid)
		hdr[4] = cmdByte
		binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))
		return safeStdin.WriteFrame(hdr[:], payload)
	}

	type muxPipe struct {
		remoteSide net.Conn
		closeOnce  sync.Once
	}
	var connsMu sync.Mutex
	conns := make(map[uint32]*muxPipe)

	removeConn := func(cid uint32) *muxPipe {
		connsMu.Lock()
		mp := conns[cid]
		delete(conns, cid)
		connsMu.Unlock()
		return mp
	}

	rp.listenPort = port
	rp.transport = "stdio-bridge"
	rp.stdioGuard = guard
	rp.stdioIn = safeStdin

	rp.wg.Add(1)
	go func() {
		var connWg sync.WaitGroup
		defer rp.wg.Done()
		defer connWg.Wait()
		defer func() {
			connsMu.Lock()
			all := make([]*muxPipe, 0, len(conns))
			for k, v := range conns {
				all = append(all, v)
				delete(conns, k)
			}
			connsMu.Unlock()
			for _, mp := range all {
				mp.closeOnce.Do(func() { _ = mp.remoteSide.Close() })
			}
			_ = safeStdin.Close()
			_ = guard.Close()
			m.cleanupExitedRemoteProxy(rp.sessionID, rp)
		}()

		var hdr [9]byte
		for {
			if _, rErr := io.ReadFull(br, hdr[:]); rErr != nil {
				return
			}
			cid := binary.BigEndian.Uint32(hdr[0:4])
			cmdByte := hdr[4]
			length := binary.BigEndian.Uint32(hdr[5:9])
			if length > maxStdioFramePayload {
				return
			}
			var payload []byte
			if length > 0 {
				payload = make([]byte, length)
				if _, rErr := io.ReadFull(br, payload); rErr != nil {
					return
				}
			}

			switch cmdByte {
			case stdioBridgeCmdOpen:
				proxySide, remoteSide := net.Pipe()
				mp := &muxPipe{remoteSide: remoteSide}
				connsMu.Lock()
				conns[cid] = mp
				connsMu.Unlock()

				rp.activeConns.Add(1)
				connWg.Add(2)
				go func(connID uint32, pConn net.Conn) {
					defer connWg.Done()
					defer rp.activeConns.Add(-1)
					netproxy.ServeMixedProxyConn(
						proxyCtx,
						pConn,
						rp.currentProxyCfg,
						allowLoopback,
						func(n int64) { rp.bytesTransferred.Add(n) },
					)
				}(cid, proxySide)

				go func(connID uint32, rConn net.Conn, entry *muxPipe) {
					defer connWg.Done()
					buf := make([]byte, 32*1024)
					for {
						n, err := rConn.Read(buf)
						if n > 0 {
							if wErr := writeFrame(connID, stdioBridgeCmdData, buf[:n]); wErr != nil {
								break
							}
						}
						if err != nil {
							break
						}
					}
					removeConn(connID)
					entry.closeOnce.Do(func() { _ = rConn.Close() })
					_ = writeFrame(connID, stdioBridgeCmdClose, nil)
				}(cid, remoteSide, mp)

			case stdioBridgeCmdData:
				connsMu.Lock()
				mp := conns[cid]
				connsMu.Unlock()
				if mp != nil && len(payload) > 0 {
					_ = mp.remoteSide.SetWriteDeadline(time.Now().Add(15 * time.Second))
					_, wErr := mp.remoteSide.Write(payload)
					_ = mp.remoteSide.SetWriteDeadline(time.Time{})
					if wErr != nil {
						if popped := removeConn(cid); popped != nil {
							popped.closeOnce.Do(func() { _ = popped.remoteSide.Close() })
						}
					}
				}

			case stdioBridgeCmdClose:
				if mp := removeConn(cid); mp != nil {
					mp.closeOnce.Do(func() { _ = mp.remoteSide.Close() })
				}
			}
		}
	}()

	return nil
}

func (m *Manager) cleanupExitedRemoteProxy(sessionID string, target *activeRemoteProxy) {
	if m == nil || target == nil {
		return
	}
	target.stop()
	var removed bool
	m.remoteProxyMu.Lock()
	if cur, ok := m.remoteProxies[sessionID]; ok && cur == target {
		delete(m.remoteProxies, sessionID)
		removed = true
	}
	m.remoteProxyMu.Unlock()
	if removed {
		m.emit("proxy:session-status", models.RemoteProxyStatus{
			SessionID: sessionID,
			Enabled:   false,
		})
	}
}

// StopSessionRemoteProxy stops the session reverse proxy on sessionID and optionally unsets proxy env vars in the PTY.
func (m *Manager) StopSessionRemoteProxy(sessionID string, unsetEnv bool) (models.RemoteProxyStatus, error) {
	sid := strings.TrimSpace(sessionID)
	if m == nil || sid == "" {
		return models.RemoteProxyStatus{SessionID: sid, Enabled: false}, nil
	}
	m.stopSessionRemoteProxyInternal(sid, true)
	if unsetEnv {
		_ = m.WriteInputBytes(sid, []byte(proxyUnsetCommand))
	}
	return models.RemoteProxyStatus{SessionID: sid, Enabled: false}, nil
}

func (m *Manager) stopSessionRemoteProxyInternal(sessionID string, emitEvent bool) {
	if m == nil || sessionID == "" {
		return
	}
	m.remoteProxyMu.Lock()
	rp := m.remoteProxies[sessionID]
	delete(m.remoteProxies, sessionID)
	m.remoteProxyMu.Unlock()
	if rp != nil {
		rp.stop()
		rp.wg.Wait()
	}
	if emitEvent {
		m.emit("proxy:session-status", models.RemoteProxyStatus{
			SessionID: sessionID,
			Enabled:   false,
		})
	}
}

func (m *Manager) stopAllRemoteProxies() {
	if m == nil {
		return
	}
	m.remoteProxyMu.Lock()
	list := make([]*activeRemoteProxy, 0, len(m.remoteProxies))
	for id, rp := range m.remoteProxies {
		list = append(list, rp)
		delete(m.remoteProxies, id)
	}
	m.remoteProxyMu.Unlock()
	for _, rp := range list {
		rp.stop()
	}
	for _, rp := range list {
		rp.wg.Wait()
	}
}

// BuildProxySystemUpdateCommand generates a compact, sudo-safe POSIX shell command that updates package indexes
// ("refresh") or upgrades system packages ("upgrade") across apt-get, dnf, yum, apk, and pacman via 127.0.0.1:<port>.
// Notice sudo strips http_proxy env vars by default (env_reset), so proxy variables are passed explicitly AFTER $_SUDO
// via `$_SUDO env ...` AND via `-o Acquire::http::Proxy=...` for apt-get!
func BuildProxySystemUpdateCommand(port int, mode string) string {
	normMode := strings.ToLower(strings.TrimSpace(mode))
	if normMode != "refresh" {
		normMode = "upgrade"
	}
	httpURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	socksURL := fmt.Sprintf("socks5h://127.0.0.1:%d", port)

	const envPass = `http_proxy="$_GP" https_proxy="$_GP" HTTP_PROXY="$_GP" HTTPS_PROXY="$_GP" all_proxy="$_GS" ALL_PROXY="$_GS" no_proxy="127.0.0.1,localhost,::1" NO_PROXY="127.0.0.1,localhost,::1"`
	const aptOpts = `-o Acquire::http::Proxy="$_GP" -o Acquire::https::Proxy="$_GP"`

	var aptCmd, dnfCmd, yumCmd, apkCmd, pacmanCmd string
	if normMode == "refresh" {
		aptCmd = `$_SUDO env ` + envPass + ` apt-get ` + aptOpts + ` update`
		dnfCmd = `$_SUDO env ` + envPass + ` dnf --setopt=proxy="$_GP" makecache`
		yumCmd = `$_SUDO env ` + envPass + ` yum --setopt=proxy="$_GP" makecache`
		apkCmd = `$_SUDO env ` + envPass + ` apk update`
		pacmanCmd = `$_SUDO env ` + envPass + ` pacman -Sy`
	} else {
		aptCmd = `$_SUDO env ` + envPass + ` apt-get ` + aptOpts + ` update && $_SUDO env ` + envPass + ` DEBIAN_FRONTEND=noninteractive apt-get ` + aptOpts + ` upgrade -y`
		dnfCmd = `$_SUDO env ` + envPass + ` dnf --setopt=proxy="$_GP" upgrade -y`
		yumCmd = `$_SUDO env ` + envPass + ` yum --setopt=proxy="$_GP" update -y`
		apkCmd = `$_SUDO env ` + envPass + ` apk update && $_SUDO env ` + envPass + ` apk upgrade`
		pacmanCmd = `$_SUDO env ` + envPass + ` pacman -Syu --noconfirm`
	}

	return fmt.Sprintf(
		`_GP=%q; _GS=%q; _SUDO=""; [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && _SUDO="sudo"; `+
			`if command -v apt-get >/dev/null 2>&1; then %s; `+
			`elif command -v dnf >/dev/null 2>&1; then %s; `+
			`elif command -v yum >/dev/null 2>&1; then %s; `+
			`elif command -v apk >/dev/null 2>&1; then %s; `+
			`elif command -v pacman >/dev/null 2>&1; then %s; `+
			`else echo "未检测到受支持的包管理器" >&2; fi`,
		httpURL, socksURL, aptCmd, dnfCmd, yumCmd, apkCmd, pacmanCmd,
	)
}

// RunProxySystemUpdate ensures the session reverse proxy is active on sessionID and dispatches
// the multi-distro proxy-assisted system update command into the interactive terminal PTY.
func (m *Manager) RunProxySystemUpdate(
	ctx context.Context,
	sessionID string,
	mode string,
	getProxyCfg func() models.ProxyConfig,
) (models.RemoteProxyStatus, error) {
	st, err := m.StartSessionRemoteProxy(ctx, sessionID, false, getProxyCfg)
	if err != nil {
		return models.RemoteProxyStatus{}, err
	}
	cmd := BuildProxySystemUpdateCommand(st.ListenPort, mode)
	if err := m.WriteInputBytes(sessionID, []byte(cmd+"\r")); err != nil {
		return st, err
	}
	return st, nil
}

func sanitizeDownloadFilename(rawURL string, executeInTerminal bool) string {
	fallback := "download.bin"
	if executeInTerminal {
		fallback = "script.sh"
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fallback
	}
	base := path.Base(strings.TrimRight(u.Path, "/"))
	if base == "" || base == "." || base == "/" || base == ".." {
		return fallback
	}
	var sb strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == '-' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	clean := strings.Trim(sb.String(), "._")
	if clean == "" {
		return fallback
	}
	if len(clean) > 96 {
		clean = clean[len(clean)-96:]
	}
	if executeInTerminal && !strings.HasSuffix(strings.ToLower(clean), ".sh") {
		clean += ".sh"
	}
	return clean
}

func resolveProxyDownloadDestPath(cwd string, req models.ProxyDownloadRequest) string {
	safeName := sanitizeDownloadFilename(req.URL, req.ExecuteInTerminal)
	dest := strings.TrimSpace(req.DestPath)
	if dest == "" {
		if req.ExecuteInTerminal {
			return fmt.Sprintf("/tmp/gssh_script_%d_%s", time.Now().Unix(), safeName)
		}
		baseDir := strings.TrimSpace(cwd)
		if baseDir == "" || baseDir == "/" {
			baseDir = "/tmp"
		}
		return path.Join(baseDir, safeName)
	}
	dest = strings.ReplaceAll(dest, "\\", "/")
	if strings.HasSuffix(dest, "/") {
		return path.Join(dest, safeName)
	}
	return path.Clean(dest)
}

func sanitizeScriptArgs(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", errors.New("脚本参数不能包含换行或空字符")
	}
	return trimmed, nil
}

// ProxyDownloadToServer downloads req.URL on the client (through getProxyCfg() or direct client network)
// and streams it directly to destPath on the remote server via SFTP (with SSH stdin fallback if SFTP is unavailable).
// When req.ExecuteInTerminal is true, it marks the file 0755, ensures the session reverse proxy is running so
// nested curl/wget/git/apt-get calls inside the script also route through GravitySSH, and launches it in the terminal PTY.
func (m *Manager) ProxyDownloadToServer(
	ctx context.Context,
	sessionID string,
	req models.ProxyDownloadRequest,
	getProxyCfg func() models.ProxyConfig,
	onProgress func(models.ProxyDownloadProgressEvent),
) (models.ProxyDownloadResult, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		sid = strings.TrimSpace(req.SessionID)
	}
	if m == nil || sid == "" {
		return models.ProxyDownloadResult{}, errors.New("会话 ID 不能为空")
	}
	rawURL := strings.TrimSpace(req.URL)
	lowURL := strings.ToLower(rawURL)
	if !strings.HasPrefix(lowURL, "http://") && !strings.HasPrefix(lowURL, "https://") {
		return models.ProxyDownloadResult{}, errors.New("仅支持 http:// 或 https:// 下载地址")
	}
	cleanArgs, argErr := sanitizeScriptArgs(req.ScriptArgs)
	if argErr != nil {
		return models.ProxyDownloadResult{}, argErr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if getProxyCfg == nil {
		getProxyCfg = func() models.ProxyConfig { return models.ProxyConfig{Type: models.ProxyNone} }
	}

	req.SessionID = sid
	req.URL = rawURL
	cwd := m.GetSessionCWD(sid)
	destPath := resolveProxyDownloadDestPath(cwd, req)

	emitProg := func(ev models.ProxyDownloadProgressEvent) {
		ev.SessionID = sid
		ev.URL = rawURL
		ev.DestPath = destPath
		if onProgress != nil {
			onProgress(ev)
		}
	}

	emitError := func(err error) (models.ProxyDownloadResult, error) {
		emitProg(models.ProxyDownloadProgressEvent{
			Percent: 0,
			Message: err.Error(),
			Done:    true,
			Error:   err.Error(),
		})
		return models.ProxyDownloadResult{}, err
	}

	if m.getSession(sid) == nil {
		return emitError(errors.New("会话不存在或已断开"))
	}

	emitProg(models.ProxyDownloadProgressEvent{
		Percent: 0,
		Message: "正在连接下载源...",
	})

	dlCtx, cancelDL := m.sessionExecContext(sid, 0)
	stopParent := context.AfterFunc(ctx, cancelDL)
	defer func() {
		_ = stopParent()
		cancelDL()
	}()

	httpClient := netproxy.NewHTTPClient(getProxyCfg(), 0)
	httpReq, err := http.NewRequestWithContext(dlCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return emitError(fmt.Errorf("构造下载请求失败: %w", err))
	}
	httpReq.Header.Set("User-Agent", "GravitySSH/2.5.0")

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return emitError(fmt.Errorf("连接下载源失败: %w", err))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return emitError(fmt.Errorf("下载失败 (HTTP %d)", resp.StatusCode))
	}

	totalBytes := resp.ContentLength
	if totalBytes < 0 {
		totalBytes = 0
	}

	var (
		bytesRead int64
		lastEmit  time.Time
	)
	progressBody := &callbackProgressReader{
		r:   resp.Body,
		ctx: dlCtx,
		onRead: func(delta int64) {
			bytesRead += delta
			now := time.Now()
			if now.Sub(lastEmit) < 120*time.Millisecond && (totalBytes <= 0 || bytesRead < totalBytes) {
				return
			}
			lastEmit = now
			pct := 0
			if totalBytes > 0 {
				pct = int(bytesRead * 100 / totalBytes)
				if pct > 99 {
					pct = 99
				}
			}
			emitProg(models.ProxyDownloadProgressEvent{
				BytesRead:  bytesRead,
				TotalBytes: totalBytes,
				Percent:    pct,
				Message:    "正在传输至服务器...",
			})
		},
	}

	needExecPerm := req.ExecuteInTerminal || strings.HasSuffix(strings.ToLower(destPath), ".sh")
	written, writeErr := m.streamReaderToRemoteFile(dlCtx, sid, destPath, progressBody, needExecPerm)
	if writeErr != nil {
		return emitError(writeErr)
	}
	m.invalidateDirCache(sid, path.Dir(destPath))

	executed := false
	if req.ExecuteInTerminal {
		proxySt, pErr := m.StartSessionRemoteProxy(dlCtx, sid, false, getProxyCfg)
		if pErr != nil {
			return emitError(pErr)
		}
		argSuffix := ""
		if cleanArgs != "" {
			argSuffix = " " + cleanArgs
		}
		execLine := fmt.Sprintf(
			"http_proxy=%s https_proxy=%s HTTP_PROXY=%s HTTPS_PROXY=%s all_proxy=%s ALL_PROXY=%s no_proxy=127.0.0.1,localhost,::1 bash %s%s\r",
			proxySt.HTTPProxyURL, proxySt.HTTPProxyURL,
			proxySt.HTTPProxyURL, proxySt.HTTPProxyURL,
			proxySt.SOCKSProxyURL, proxySt.SOCKSProxyURL,
			shellQuote(destPath), argSuffix,
		)
		if wErr := m.WriteInputBytes(sid, []byte(execLine)); wErr != nil {
			return emitError(wErr)
		}
		executed = true
	}

	doneMsg := "下载完成"
	if executed {
		doneMsg = "已拉取并开始执行"
	}
	finalTotal := totalBytes
	if finalTotal < written {
		finalTotal = written
	}
	emitProg(models.ProxyDownloadProgressEvent{
		BytesRead:  written,
		TotalBytes: finalTotal,
		Percent:    100,
		Message:    doneMsg,
		Done:       true,
	})

	return models.ProxyDownloadResult{
		SessionID:    sid,
		URL:          rawURL,
		SavedPath:    destPath,
		BytesWritten: written,
		Executed:     executed,
	}, nil
}

func (m *Manager) streamReaderToRemoteFile(
	ctx context.Context,
	sessionID string,
	destPath string,
	src io.Reader,
	execPerm bool,
) (int64, error) {
	perm := os.FileMode(0o644)
	if execPerm {
		perm = 0o755
	}

	// Primary path: SFTP streaming write with 32KB chunks (+ atomic .gssh_part rename when permitted)
	sc, sftpErr := m.getSFTP(sessionID)
	if sftpErr == nil && sc != nil {
		parentDir := path.Dir(destPath)
		if parentDir != "" && parentDir != "/" && parentDir != "." {
			_ = sc.MkdirAll(parentDir)
		}
		partPath := fmt.Sprintf("%s.gssh_part_%d", destPath, time.Now().UnixNano()%1000000)
		usingPart := true
		f, openErr := sc.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
		if openErr != nil {
			usingPart = false
			f, openErr = sc.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
		}
		if openErr == nil {
			written, cpErr := copyWith32KBChunks(ctx, f, src)
			closeErr := f.Close()
			if cpErr != nil || closeErr != nil {
				if usingPart {
					_ = sc.Remove(partPath)
				}
				if cpErr != nil {
					return written, fmt.Errorf("写入远程文件失败: %w", cpErr)
				}
				return written, fmt.Errorf("关闭远程文件失败: %w", closeErr)
			}
			targetForChmod := destPath
			if usingPart {
				_ = sc.Chmod(partPath, perm)
				if rErr := renameRemote(sc, partPath, destPath, true); rErr != nil {
					_ = sc.Remove(partPath)
					return written, fmt.Errorf("落盘远程文件失败: %w", rErr)
				}
			} else {
				_ = sc.Chmod(targetForChmod, perm)
			}
			return written, nil
		}
	}

	// Fallback path when SFTP subsystem is unavailable on the server: stream over SSH exec stdin!
	countR := &countingPassthroughReader{r: src, ctx: ctx}
	parentDir := path.Dir(destPath)
	modeOctal := "0644"
	if execPerm {
		modeOctal = "0755"
	}
	partPath := fmt.Sprintf("%s.gssh_part_%d", destPath, time.Now().UnixNano()%1000000)
	writeCmd := fmt.Sprintf(
		"sh -c 'mkdir -p -- %s && cat > %s && chmod %s -- %s && mv -f -- %s %s'",
		shellQuote(parentDir),
		shellQuote(partPath),
		modeOctal,
		shellQuote(partPath),
		shellQuote(partPath),
		shellQuote(destPath),
	)
	out, execErr := m.ExecOnSession(ctx, sessionID, writeCmd, countR, 0)
	if execErr != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return countR.n, fmt.Errorf("写入服务器文件失败: %s (%w)", msg, execErr)
		}
		return countR.n, fmt.Errorf("写入服务器文件失败: %w", execErr)
	}
	return countR.n, nil
}

func copyWith32KBChunks(ctx context.Context, dst *sftp.File, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if wErr != nil {
				return total, wErr
			}
			if nw != nr {
				return total, io.ErrShortWrite
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return total, nil
			}
			return total, rErr
		}
	}
}

type callbackProgressReader struct {
	r      io.Reader
	ctx    context.Context
	onRead func(delta int64)
}

func (cr *callbackProgressReader) Read(p []byte) (int, error) {
	if cr.ctx != nil {
		if err := cr.ctx.Err(); err != nil {
			return 0, err
		}
	}
	n, err := cr.r.Read(p)
	if n > 0 && cr.onRead != nil {
		cr.onRead(int64(n))
	}
	return n, err
}

type countingPassthroughReader struct {
	r   io.Reader
	ctx context.Context
	n   int64
}

func (cr *countingPassthroughReader) Read(p []byte) (int, error) {
	if cr.ctx != nil {
		if err := cr.ctx.Err(); err != nil {
			return 0, err
		}
	}
	n, err := cr.r.Read(p)
	if n > 0 {
		cr.n += int64(n)
	}
	return n, err
}
