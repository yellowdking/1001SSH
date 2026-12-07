package sshclient

import (
	"context"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// guardedSSHSession serializes ssh.Session startup (RequestSubsystem/Start) against
// asynchronous cancellation (Signal/Close) while ensuring blackholed sessions still close promptly.
type guardedSSHSession struct {
	mu        sync.Mutex
	sess      *ssh.Session
	aborted   bool
	closeOnce sync.Once
}

func newGuardedSSHSession(sess *ssh.Session) *guardedSSHSession {
	return &guardedSSHSession{sess: sess}
}

func (g *guardedSSHSession) Start(cmd string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.aborted || g.sess == nil {
		return context.Canceled
	}
	return g.sess.Start(cmd)
}

func (g *guardedSSHSession) RequestSubsystem(subsystem string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.aborted || g.sess == nil {
		return context.Canceled
	}
	return g.sess.RequestSubsystem(subsystem)
}

// Close closes the session once without taking the startup mutex, so it can
// unblock a startup stalled in channel request I/O.
func (g *guardedSSHSession) Close() error {
	if g == nil || g.sess == nil {
		return nil
	}
	var err error
	g.closeOnce.Do(func() {
		err = g.sess.Close()
	})
	return err
}

// Abort marks the guard aborted and kills/closes the session asynchronously. If the
// startup mutex is held by a stalled channel request, the session is closed after a
// short grace period to unblock it.
func (g *guardedSSHSession) Abort() {
	if g == nil || g.sess == nil {
		return
	}
	go func() {
		acquired := make(chan struct{})
		go func() {
			g.mu.Lock()
			g.aborted = true
			g.mu.Unlock()
			close(acquired)
		}()
		timer := time.NewTimer(25 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-acquired:
			_ = g.sess.Signal(ssh.SIGKILL)
			_ = g.Close()
		case <-timer.C:
			_ = g.Close()
			<-acquired
		}
	}()
}
