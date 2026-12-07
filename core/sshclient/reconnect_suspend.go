package sshclient

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

func (m *Manager) SetSuspended(suspended bool) {
	if m == nil {
		return
	}
	if suspended {
		m.suspended.Store(true)
		m.resumeSeq.Add(1)
		return
	}

	m.suspended.Store(false)
	seq := m.resumeSeq.Add(1)

	m.mu.RLock()
	active := make([]*sessionState, 0, len(m.sessions))
	for _, s := range m.sessions {
		active = append(active, s)
	}
	m.mu.RUnlock()

	for _, sess := range active {
		sess.mu.Lock()
		canProbe := !sess.closed && !sess.userClosed
		if canProbe {
			sess.bgWg.Add(1)
		}
		sess.mu.Unlock()
		if canProbe {
			go func(s *sessionState) {
				defer s.bgWg.Done()
				m.probeOnResume(s, seq)
			}(sess)
		}
	}

	m.tunnelMu.Lock()
	dedicatedTunnels := make([]*activeTunnel, 0, len(m.tunnels))
	for _, tun := range m.tunnels {
		if tun != nil && tun.ownDial != nil && tun.resumeProbeCh != nil {
			dedicatedTunnels = append(dedicatedTunnels, tun)
		}
	}
	m.tunnelMu.Unlock()

	for _, tun := range dedicatedTunnels {
		if tun.getStatus() == "running" {
			select {
			case tun.resumeProbeCh <- struct{}{}:
			default:
			}
		}
	}
}

func (m *Manager) IsSuspended() bool {
	if m == nil {
		return false
	}
	return m.suspended.Load()
}

func waitInFlightKeepAliveClear(sess *sessionState, stopCh <-chan struct{}, maxWait time.Duration) bool {
	if !sess.keepAliveInFlight.Load() {
		return true
	}
	deadline := time.Now().Add(maxWait)
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !sess.keepAliveInFlight.Load() {
			return true
		}
		if !time.Now().Before(deadline) {
			return !sess.keepAliveInFlight.Load()
		}
		select {
		case <-stopCh:
			return true
		case <-ticker.C:
		}
	}
}

func (m *Manager) probeOnResume(sess *sessionState, seq uint64) {
	wakeTimeout := getWakeProbeTimeout()
	sess.mu.Lock()
	var client *ssh.Client
	if sess.dialRes != nil {
		client = sess.dialRes.Client
	}
	stopCh := sess.stopCh
	closed := sess.closed || sess.userClosed
	sess.mu.Unlock()
	if closed || client == nil || m.suspended.Load() {
		return
	}

	err := sendKeepAliveProbeWithStart(client, stopCh, wakeTimeout, &sess.keepAliveInFlight, &sess.keepAliveStartedAt)
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	if m.suspended.Load() || m.resumeSeq.Load() != seq {
		return
	}

	if errors.Is(err, errProbeInFlight) {
		startedNano := sess.keepAliveStartedAt.Load()
		if startedNano > 0 && time.Since(time.Unix(0, startedNano)) >= wakeTimeout {
			// Pre-suspend probe has already hung past wakeProbeTimeout on a dead socket; force-close & disconnect.
			_ = client.Close()
			m.markDisconnected(sess, "连接心跳超时，会话已断开")
			return
		}
		rem := wakeTimeout
		if startedNano > 0 {
			if elapsed := time.Since(time.Unix(0, startedNano)); elapsed > 0 && elapsed < wakeTimeout {
				rem = wakeTimeout - elapsed
			}
		}
		if !waitInFlightKeepAliveClear(sess, stopCh, rem) {
			if m.suspended.Load() || m.resumeSeq.Load() != seq {
				return
			}
			_ = client.Close()
			m.markDisconnected(sess, "连接心跳超时，会话已断开")
			return
		}
		if m.suspended.Load() || m.resumeSeq.Load() != seq {
			return
		}
	} else if sess.keepAliveInFlight.Load() {
		// Our first wake probe timed out and is still blocked in SendRequest; give it one confirmation window.
		if !waitInFlightKeepAliveClear(sess, stopCh, wakeTimeout) {
			if m.suspended.Load() || m.resumeSeq.Load() != seq {
				return
			}
			_ = client.Close()
			m.markDisconnected(sess, "连接心跳超时，会话已断开")
			return
		}
		if m.suspended.Load() || m.resumeSeq.Load() != seq {
			return
		}
	}

	err2 := sendKeepAliveProbeWithStart(client, stopCh, wakeTimeout, &sess.keepAliveInFlight, &sess.keepAliveStartedAt)
	if err2 == nil || errors.Is(err2, context.Canceled) {
		return
	}
	if m.suspended.Load() || m.resumeSeq.Load() != seq {
		return
	}
	_ = client.Close()
	m.markDisconnected(sess, "连接心跳超时，会话已断开")
}

func sendKeepAliveProbeWithStart(
	client *ssh.Client,
	stopCh <-chan struct{},
	timeout time.Duration,
	inFlight *atomic.Bool,
	startedAt *atomic.Int64,
) error {
	select {
	case <-stopCh:
		return context.Canceled
	default:
	}
	if inFlight != nil && !inFlight.CompareAndSwap(false, true) {
		return errProbeInFlight
	}
	if startedAt != nil {
		startedAt.Store(time.Now().UnixNano())
	}
	errCh := make(chan error, 1)
	go func() {
		defer func() {
			if startedAt != nil {
				startedAt.Store(0)
			}
			if inFlight != nil {
				inFlight.Store(false)
			}
		}()
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		errCh <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-stopCh:
		return context.Canceled
	case err := <-errCh:
		return err
	case <-timer.C:
		return errors.New("keepalive probe timed out")
	}
}
