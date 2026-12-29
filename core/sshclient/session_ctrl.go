package sshclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const writeChunkSize = 4096

// isCompleteCSIBody reports whether body (following ESC [ or C1 0x9b) reaches
// an ECMA-48 CSI final byte (0x40..0x7e) after zero or more parameter/intermediate bytes.
func isCompleteCSIBody(body []byte) bool {
	for _, b := range body {
		if b >= 0x20 && b <= 0x3f {
			continue
		}
		return b >= 0x40 && b <= 0x7e
	}
	return false
}

// isCompleteANSISequence reports whether seq (starting with 0x1b ESC or 0x9b C1 CSI)
// completes its escape sequence before the end of seq.
func isCompleteANSISequence(seq []byte) bool {
	if len(seq) < 2 {
		return false
	}
	if seq[0] == 0x9b {
		return isCompleteCSIBody(seq[1:])
	}
	if seq[0] != 0x1b {
		return true
	}
	switch seq[1] {
	case '[':
		return isCompleteCSIBody(seq[2:])
	case 'O':
		return len(seq) >= 3
	case ']', 'P', '_', '^', 'X':
		for i := 2; i < len(seq); i++ {
			if seq[i] == 0x07 {
				return true
			}
			if seq[i] == 0x9c && (seq[i-1] < 0x80 || seq[i-1] == 0xc2) {
				return true
			}
			if seq[i] == 0x1b && i+1 < len(seq) && seq[i+1] == '\\' {
				return true
			}
		}
		return false
	default:
		for i := 1; i < len(seq); i++ {
			b := seq[i]
			if b >= 0x20 && b <= 0x2f {
				continue
			}
			return b >= 0x30 && b <= 0x7e
		}
		return false
	}
}

// nextWriteChunkEnd returns the exclusive end offset for the next PTY chunk starting at offset
// (at most maxChunk bytes), ensuring multi-byte UTF-8 runes and ANSI escape sequences
// (such as \x1b[200~ and \x1b[201~) are never split across delayed SSH packets.
func nextWriteChunkEnd(raw []byte, offset, maxChunk int) int {
	if offset >= len(raw) {
		return len(raw)
	}
	if maxChunk <= 0 {
		maxChunk = writeChunkSize
	}
	if len(raw)-offset <= maxChunk {
		return len(raw)
	}
	end := offset + maxChunk

	// Back up if end lands on a UTF-8 continuation byte (10xxxxxx) so multi-byte runes stay intact.
	utf8End := end
	for utf8End > offset && (raw[utf8End]&0xc0) == 0x80 {
		utf8End--
	}
	if utf8End > offset && end-utf8End <= 3 {
		end = utf8End
	}

	// Scan the trailing window for any incomplete ESC (0x1b) or C1 CSI (UTF-8 0xc2 0x9b or raw 8-bit 0x9b)
	// sequence straddling end, never mistaking UTF-8 continuation byte 0x9b in 3/4-byte runes (e.g. '牛', '国', '四', '图').
	lookback := 16
	if end-offset < lookback {
		lookback = end - offset
	}
	scanStart := end - lookback
	for i := scanStart; i < end; i++ {
		b := raw[i]
		if b == 0x1b {
			if i > offset && !isCompleteANSISequence(raw[i:end]) {
				end = i
				break
			}
			continue
		}
		if b == 0x9b {
			if i > offset && raw[i-1] == 0xc2 {
				if i-1 > offset && !isCompleteCSIBody(raw[i+1:end]) {
					end = i - 1
					break
				}
				continue
			}
			if i > offset && raw[i-1] < 0x80 && !isCompleteCSIBody(raw[i+1:end]) {
				end = i
				break
			}
		}
	}

	return end
}

// WriteInput writes a UTF-8 string to the session terminal.
func (m *Manager) WriteInput(sessionID, data string) error {
	return m.WriteInputBytes(sessionID, []byte(data))
}

// WriteInputBytes writes raw bytes to the session terminal without UTF-8 coercion.
func (m *Manager) WriteInputBytes(sessionID string, raw []byte) error {
	sess := m.getSession(sessionID)
	if sess == nil {
		return fmt.Errorf("会话不存在: %s", sessionID)
	}
	sess.mu.Lock()
	stdin := sess.stdin
	rec := sess.recorder
	stopCh := sess.stopCh
	sess.mu.Unlock()
	if stdin == nil {
		return errors.New("终端尚未就绪")
	}
	var (
		emitted   []string
		paceTimer *time.Timer
	)
	stopPaceTimer := func() {
		if paceTimer != nil {
			if !paceTimer.Stop() {
				select {
				case <-paceTimer.C:
				default:
				}
			}
		}
	}
	sess.writeMu.Lock()
	for offset := 0; offset < len(raw); {
		select {
		case <-stopCh:
			stopPaceTimer()
			sess.writeMu.Unlock()
			return errors.New("会话已断开")
		default:
		}
		end := nextWriteChunkEnd(raw, offset, writeChunkSize)
		if _, err := stdin.Write(raw[offset:end]); err != nil {
			stopPaceTimer()
			sess.writeMu.Unlock()
			return err
		}
		offset = end
		if offset < len(raw) {
			if paceTimer == nil {
				paceTimer = time.NewTimer(5 * time.Millisecond)
			} else {
				paceTimer.Reset(5 * time.Millisecond)
			}
			select {
			case <-stopCh:
				stopPaceTimer()
				sess.writeMu.Unlock()
				return errors.New("会话已断开")
			case <-paceTimer.C:
			}
		}
	}
	stopPaceTimer()
	if rec != nil {
		emitted = rec.FeedInput(raw)
	}
	sess.writeMu.Unlock()

	if rec != nil && len(emitted) > 0 {
		rec.DispatchCommands(emitted)
	}
	return nil
}

// SessionStopCh returns the session's cancellation channel, or nil if unknown.
func (m *Manager) SessionStopCh(sessionID string) <-chan struct{} {
	if sess := m.getSession(sessionID); sess != nil {
		sess.mu.Lock()
		ch := sess.stopCh
		sess.mu.Unlock()
		return ch
	}
	return nil
}

// sessionExecContext creates a context bounded by timeout (if > 0) that cancels
// immediately when the SSH session's stopCh closes, without leaking watcher goroutines.
func (m *Manager) sessionExecContext(sessionID string, timeout time.Duration) (context.Context, context.CancelFunc) {
	var (
		ctx    context.Context
		cancel context.CancelFunc
	)
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), timeout)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	stopCh := m.SessionStopCh(sessionID)
	if stopCh == nil {
		return ctx, cancel
	}
	select {
	case <-stopCh:
		cancel()
		return ctx, cancel
	default:
	}
	done := make(chan struct{})
	var once sync.Once
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-ctx.Done():
		case <-done:
		}
	}()
	return ctx, func() {
		once.Do(func() {
			close(done)
			cancel()
		})
	}
}

// Resize records the latest terminal dimensions even while connecting,
// and forwards WindowChange to the live SSH session once ready.
func (m *Manager) Resize(sessionID string, cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	sess := m.getSession(sessionID)
	if sess == nil {
		return nil
	}
	sess.mu.Lock()
	sess.lastCols = cols
	sess.lastRows = rows
	sshSess := sess.sshSession
	sess.mu.Unlock()
	if sshSess == nil {
		return nil
	}
	return sshSess.WindowChange(rows, cols)
}

func (m *Manager) Disconnect(sessionID string) {
	m.mu.Lock()
	sess, ok := m.sessions[sessionID]
	if ok {
		delete(m.sessions, sessionID)
	}
	m.mu.Unlock()
	if ok {
		sess.mu.Lock()
		sess.userClosed = true
		cancelDial := sess.cancelDial
		sess.cancelDial = nil
		sess.mu.Unlock()
		if cancelDial != nil {
			cancelDial()
		}
		m.cancelSessionTransfers(sessionID)
		m.stopSessionRemoteProxyInternal(sessionID, false)
		m.markDisconnected(sess, "已主动断开连接")
		sess.bgWg.Wait()
	}
}

func (m *Manager) CloseAll() {
	m.tunnelEpoch.Add(1)
	m.StopAllTunnels()
	m.stopAllRemoteProxies()
	m.ClearOSCacheMemory()
	m.mu.Lock()
	all := make([]*sessionState, 0, len(m.sessions))
	for id, s := range m.sessions {
		all = append(all, s)
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	m.cancelSessionTransfers("")
	for _, s := range all {
		s.mu.Lock()
		s.userClosed = true
		cancelDial := s.cancelDial
		s.cancelDial = nil
		s.mu.Unlock()
		if cancelDial != nil {
			cancelDial()
		}
		m.markDisconnected(s, "应用关闭")
	}
	for _, s := range all {
		s.bgWg.Wait()
	}
}
