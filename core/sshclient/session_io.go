package sshclient

import (
	"context"
	"fmt"
	"github.com/yellowdking/GravitySSH/core/diag"
	"io"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"golang.org/x/crypto/ssh"
)

type shellHandles struct {
	sshSess *ssh.Session
	stdin   io.WriteCloser
	stdout  io.Reader
	stderr  io.Reader
}

// emitSessionStatus serializes session:status emissions per session and guarantees
// that once a terminal status ("disconnected"/"error") is emitted, no late
// non-terminal status ("connecting"/"connected") can overwrite it.
func (m *Manager) emitSessionStatus(sess *sessionState, info models.SessionInfo, terminal bool, beforeEmit func()) bool {
	sess.statusMu.Lock()
	defer sess.statusMu.Unlock()
	if sess.terminalStatusEmitted {
		return false
	}
	if !terminal {
		sess.mu.Lock()
		closed := sess.closed || sess.userClosed
		sess.mu.Unlock()
		if closed {
			return false
		}
	} else {
		sess.terminalStatusEmitted = true
	}
	if beforeEmit != nil {
		beforeEmit()
	}
	m.emit("session:status", info)
	return true
}

func (m *Manager) establishSession(ctx context.Context, sess *sessionState, srv *models.ServerConfig, cols, rows int) {
	defer func() {
		sess.mu.Lock()
		cancel := sess.cancelDial
		sess.cancelDial = nil
		sess.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}()

	sess.mu.Lock()
	sessionID := sess.info.SessionID
	ptyCols, ptyRows := sess.lastCols, sess.lastRows
	sess.mu.Unlock()
	if ptyCols <= 0 {
		ptyCols = cols
	}
	if ptyRows <= 0 {
		ptyRows = rows
	}

	m.sendTerminalText(sessionID, fmt.Sprintf("\x1b[38;5;105m● 正在连接 %s (%s@%s:%d)...\x1b[0m\r\n", srv.Name, srv.Username, srv.Host, defaultPort(srv.Port)))

	dialRes, err := DialServer(ctx, srv, m.store)
	srv.Password = ""
	srv.Proxy.Password = ""
	srv.JumpHost.Password = ""
	if err != nil {
		m.failSession(sess, err.Error())
		return
	}

	sess.mu.Lock()
	if sess.userClosed || sess.closed {
		sess.mu.Unlock()
		dialRes.Close()
		return
	}
	sess.pendingDial = dialRes
	sess.mu.Unlock()

	shellTimeout := time.Duration(srv.TimeoutSeconds) * time.Second
	if shellTimeout <= 0 {
		shellTimeout = 15 * time.Second
	}
	shellCtx, cancelShell := context.WithTimeout(ctx, shellTimeout)
	shellStart := time.Now()
	sh, err := openShellSessionWithConfig(shellCtx, dialRes, srv, ptyCols, ptyRows)
	cancelShell()
	if err != nil {
		err = codedErr(diag.ErrSSHSession, diagDomainSSH, "session.shell", shellStart, err)
		sess.mu.Lock()
		if sess.pendingDial == dialRes {
			sess.pendingDial = nil
		}
		sess.mu.Unlock()
		dialRes.Close()
		m.failSession(sess, err.Error())
		return
	}

	diagInfo(diagDomainSSH, "session.shell.ok", shellStart, "")
	homeDir := srv.DefaultRemotePath
	if homeDir == "" {
		homeDir = "/"
	}

	sess.mu.Lock()
	if sess.userClosed || sess.closed {
		if sess.pendingDial == dialRes {
			sess.pendingDial = nil
		}
		sess.mu.Unlock()
		_ = sh.sshSess.Close()
		dialRes.Close()
		return
	}
	latestCols, latestRows := sess.lastCols, sess.lastRows
	sess.mu.Unlock()

	if latestCols > 0 && latestRows > 0 && (latestCols != ptyCols || latestRows != ptyRows) {
		_ = sh.sshSess.WindowChange(latestRows, latestCols)
		ptyCols, ptyRows = latestCols, latestRows
	}

	sess.mu.Lock()
	if sess.pendingDial == dialRes {
		sess.pendingDial = nil
	}
	if sess.userClosed || sess.closed {
		sess.mu.Unlock()
		_ = sh.sshSess.Close()
		dialRes.Close()
		return
	}
	finalCols, finalRows := sess.lastCols, sess.lastRows
	sess.closed = false
	sess.dialRes = dialRes
	sess.sshSession = sh.sshSess
	sess.stdin = sh.stdin
	sess.info.Status = "connected"
	sess.info.SFTPReady = false
	sess.info.HomeDir = homeDir
	sess.info.Error = ""
	sess.info.ViaSummary = dialRes.ViaSummary
	if sess.currentDir == "" {
		sess.currentDir = homeDir
	}
	infoSnap := sess.info
	stopCh := sess.stopCh
	rec := sess.recorder
	sess.mu.Unlock()

	connectedBanner := "\x1b[38;5;78m✓ 已连接\x1b[0m\r\n"
	if !m.emitSessionStatus(sess, infoSnap, false, func() {
		m.sendTerminalText(sessionID, connectedBanner)
	}) {
		_ = sh.sshSess.Close()
		dialRes.Close()
		return
	}

	// Re-check before spawning background loops in case Disconnect raced right after status emission.
	sess.mu.Lock()
	if sess.closed || sess.userClosed {
		sess.mu.Unlock()
		_ = sh.sshSess.Close()
		dialRes.Close()
		return
	}
	needWinChange := finalCols > 0 && finalRows > 0 && (finalCols != ptyCols || finalRows != ptyRows)
	hasStore := m.store != nil
	hasStartup := srv.StartupCommand != ""
	bgCount := 5
	if needWinChange {
		bgCount++
	}
	if hasStore {
		bgCount++
	}
	if hasStartup {
		bgCount++
	}
	sess.bgWg.Add(bgCount)
	sess.mu.Unlock()

	if needWinChange {
		go func() {
			defer sess.bgWg.Done()
			_ = sh.sshSess.WindowChange(finalRows, finalCols)
		}()
	}
	if hasStore {
		go func() {
			defer sess.bgWg.Done()
			m.store.MarkServerConnected(srv.ID)
			m.autoStartTunnelsForServer(srv.ID)
		}()
	}

	go func() {
		defer sess.bgWg.Done()
		m.pumpOutput(sessionID, sh.stdout, rec)
	}()
	go func() {
		defer sess.bgWg.Done()
		m.pumpOutput(sessionID, sh.stderr, rec)
	}()
	go func() {
		defer sess.bgWg.Done()
		m.initSessionSFTP(sess, dialRes.Client, srv.DefaultRemotePath, stopCh)
	}()

	if hasStartup {
		go func() {
			defer sess.bgWg.Done()
			m.scheduleStartupCommand(sessionID, srv.StartupCommand, stopCh)
		}()
	}

	kaSec := srv.KeepAliveSeconds
	if kaSec <= 0 {
		kaSec = 30
	}
	go func() {
		defer sess.bgWg.Done()
		m.keepAliveLoop(sess, stopCh, time.Duration(kaSec)*time.Second)
	}()

	go func() {
		defer sess.bgWg.Done()
		_ = sh.sshSess.Wait()
		m.markDisconnected(sess, "远程会话已结束")
	}()

	m.ProbeSessionEnvAsync(sessionID)
	m.fireOnSessionConnected(sessionID, srv.ID)
}

func (m *Manager) initSessionSFTP(sess *sessionState, client *ssh.Client, defaultRemotePath string, stopCh <-chan struct{}) {
	select {
	case <-stopCh:
		return
	default:
	}

	sess.mu.Lock()
	sessionID := sess.info.SessionID
	sess.mu.Unlock()

	sc, scErr := m.getSFTP(sessionID)
	if scErr != nil {
		timer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-timer.C:
		}
		sc, scErr = m.getSFTP(sessionID)
	}
	if scErr != nil {
		return
	}

	homeDir := defaultRemotePath
	if homeDir == "" {
		if wd, wdErr := sc.Getwd(); wdErr == nil && wd != "" {
			homeDir = wd
		} else {
			homeDir = "/"
		}
	}

	sess.mu.Lock()
	if sess.closed || sess.userClosed || sess.dialRes == nil || sess.dialRes.Client != client {
		sess.mu.Unlock()
		return
	}
	sess.info.SFTPReady = true
	sess.info.HomeDir = homeDir
	if sess.currentDir == "" || (defaultRemotePath == "" && sess.currentDir == "/") {
		sess.currentDir = homeDir
	}
	cwd := sess.currentDir
	infoSnap := sess.info
	sess.mu.Unlock()

	if m.emitSessionStatus(sess, infoSnap, false, nil) && cwd != "" {
		m.warmDirCacheAsync(infoSnap.SessionID, homeDir)
		if cwd != homeDir {
			m.warmDirCacheAsync(infoSnap.SessionID, cwd)
		}
		m.emitSessionCWD(infoSnap.SessionID, cwd)
	}
}

func formatStartupCommandPayload(cmd string) string {
	trimmed := strings.TrimRight(cmd, "\r\n")
	if trimmed == "" {
		return ""
	}
	return strings.NewReplacer("\r\n", "\r", "\n", "\r").Replace(trimmed) + "\r"
}

func (m *Manager) scheduleStartupCommand(sessionID, cmd string, stopCh <-chan struct{}) {
	payload := formatStartupCommandPayload(cmd)
	if payload == "" {
		return
	}
	timer := time.NewTimer(450 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-stopCh:
		return
	case <-timer.C:
		_ = m.WriteInput(sessionID, payload)
	}
}

func closeStopChLocked(sess *sessionState) {
	if sess.stopCh != nil {
		select {
		case <-sess.stopCh:
		default:
			close(sess.stopCh)
		}
	}
}

func clearSessionRuntimeLocked(sess *sessionState) {
	sess.stdin = nil
	sess.recorder = nil
	sess.dirCache = nil
	sess.dirCacheGen++
	sess.prevCPU = nil
	sess.prevNet = nil
	sess.prevSampleAt = time.Time{}
	sess.cachedContainerNames = nil
	sess.autoEnv = models.SessionAutocompleteEnv{}
	sess.envProbedAt = time.Time{}
	sess.cwdProbeDir = ""
}

func (m *Manager) deleteSessionEntry(sessionID string, sess *sessionState) {
	if sessionID == "" {
		return
	}
	m.mu.Lock()
	if cur, ok := m.sessions[sessionID]; ok && cur == sess {
		delete(m.sessions, sessionID)
	}
	m.mu.Unlock()
}

func (m *Manager) failSession(sess *sessionState, errMsg string) {
	sess.mu.Lock()
	if sess.userClosed || sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.closed = true
	pendingDial := sess.pendingDial
	sess.pendingDial = nil
	closeStopChLocked(sess)
	clearSessionRuntimeLocked(sess)
	sess.info.Status = "error"
	sess.info.SFTPReady = false
	sess.info.Error = errMsg
	infoSnap := sess.info
	sess.mu.Unlock()

	if pendingDial != nil {
		pendingDial.Close()
	}
	m.stopSessionRemoteProxyInternal(infoSnap.SessionID, false)
	m.deleteSessionEntry(infoSnap.SessionID, sess)
	m.emitSessionStatus(sess, infoSnap, true, func() {
		m.sendTerminalText(infoSnap.SessionID, fmt.Sprintf("\r\n\x1b[38;5;203m✗ 连接失败: %s\x1b[0m\r\n", errMsg))
	})
}

func (m *Manager) markDisconnected(sess *sessionState, reason string) {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	diagInfo(diagDomainSSH, "session.disconnect", time.Time{}, reason)
	sess.closed = true
	cancelDial := sess.cancelDial
	sess.cancelDial = nil
	pendingDial := sess.pendingDial
	sess.pendingDial = nil
	sftpClient := sess.sftpClient
	sess.sftpClient = nil
	sshSession := sess.sshSession
	sess.sshSession = nil
	dialRes := sess.dialRes
	sess.dialRes = nil
	closeStopChLocked(sess)
	clearSessionRuntimeLocked(sess)
	if sess.info.Status != "error" {
		sess.info.Status = "disconnected"
		sess.info.SFTPReady = false
		sess.info.Error = reason
	}
	infoSnap := sess.info
	sess.mu.Unlock()

	if cancelDial != nil {
		cancelDial()
	}
	if sftpClient != nil {
		_ = sftpClient.Close()
	}
	if sshSession != nil {
		_ = sshSession.Close()
	}
	if dialRes != nil {
		dialRes.Close()
	}
	if pendingDial != nil && pendingDial != dialRes {
		pendingDial.Close()
	}
	m.stopSessionRemoteProxyInternal(infoSnap.SessionID, false)
	m.deleteSessionEntry(infoSnap.SessionID, sess)
	m.emitSessionStatus(sess, infoSnap, true, func() {
		m.sendTerminalText(infoSnap.SessionID, fmt.Sprintf("\r\n\x1b[38;5;245m● %s\x1b[0m\r\n", reason))
	})
}
