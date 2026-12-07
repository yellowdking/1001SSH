package sshclient

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	maxKeepAliveFailures = 3
	pumpBatchMaxBytes    = 64 * 1024
	pumpReadBufSize      = 32 * 1024
)

var errProbeInFlight = errors.New("keepalive probe already in flight")

func (m *Manager) pumpOutput(sessionID string, r io.Reader, rec *CommandRecorder) {
	chunkCh := make(chan []byte, 8)
	go func() {
		defer close(chunkCh)
		buf := make([]byte, pumpReadBufSize)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				chunkCh <- cp
			}
			if err != nil {
				return
			}
		}
	}()

	var (
		pending   []byte
		lastFlush time.Time
		timer     *time.Timer
		timerC    <-chan time.Time
	)
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timerC = nil
		}
	}
	flush := func() {
		stopTimer()
		if len(pending) == 0 {
			return
		}
		m.emitTerminalData(sessionID, pending)
		if cap(pending) > pumpBatchMaxBytes*2 {
			pending = nil
		} else {
			pending = pending[:0]
		}
		lastFlush = time.Now()
	}
	defer stopTimer()

	for {
		select {
		case chunk, ok := <-chunkCh:
			if !ok {
				flush()
				return
			}
			if rec != nil {
				rec.FeedOutput(chunk)
			}
			batchWin := getPumpBatchWindow()
			// Leading-edge fast path: emit immediately when idle so interactive keystrokes incur zero latency.
			if len(pending) == 0 && len(chunkCh) == 0 && (lastFlush.IsZero() || time.Since(lastFlush) >= batchWin) {
				m.emitTerminalData(sessionID, chunk)
				lastFlush = time.Now()
				continue
			}
			pending = append(pending, chunk...)
			if len(pending) >= pumpBatchMaxBytes {
				flush()
				continue
			}
			if timerC == nil {
				if timer == nil {
					timer = time.NewTimer(batchWin)
				} else {
					timer.Reset(batchWin)
				}
				timerC = timer.C
			}
		case <-timerC:
			timerC = nil
			flush()
		}
	}
}

func (m *Manager) sendTerminalText(sessionID, text string) {
	m.emitTerminalData(sessionID, []byte(text))
}

func sendKeepAliveProbe(client *ssh.Client, stopCh <-chan struct{}, timeout time.Duration, inFlight *atomic.Bool) error {
	return sendKeepAliveProbeWithStart(client, stopCh, timeout, inFlight, nil)
}

// keepAliveLoop sends periodic SSH keepalive probes bounded by keepAliveProbeTimeout
// so blackholed links reliably trip maxKeepAliveFailures without prematurely killing
// high-latency links on a single transient failure.
func (m *Manager) keepAliveLoop(sess *sessionState, stopCh chan struct{}, interval time.Duration) {
	if interval <= 0 {
		return
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()

	failures := 0
	for {
		select {
		case <-stopCh:
			return
		case <-timer.C:
			if m.suspended.Load() {
				failures = 0
				timer.Reset(interval)
				continue
			}
			sess.mu.Lock()
			var client *ssh.Client
			if sess.dialRes != nil {
				client = sess.dialRes.Client
			}
			closed := sess.closed || sess.userClosed
			sess.mu.Unlock()
			if closed || client == nil {
				return
			}
			seq := m.resumeSeq.Load()
			err := sendKeepAliveProbeWithStart(client, stopCh, getKeepAliveProbeTimeout(), &sess.keepAliveInFlight, &sess.keepAliveStartedAt)
			if errors.Is(err, context.Canceled) {
				return
			}
			if m.suspended.Load() || m.resumeSeq.Load() != seq {
				failures = 0
				timer.Reset(interval)
				continue
			}
			if err != nil {
				failures++
				if failures >= maxKeepAliveFailures {
					_ = client.Close()
					m.markDisconnected(sess, "连接心跳超时，会话已断开")
					return
				}
			} else {
				failures = 0
			}
			timer.Reset(interval)
		}
	}
}
