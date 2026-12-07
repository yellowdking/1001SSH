package sshclient

import (
	"archive/tar"
	"bytes"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"golang.org/x/crypto/ssh"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startStallingExecServerIOS(t *testing.T, initialOutput []byte, gotSigKill *atomic.Bool) *ssh.Client {
	t.Helper()
	pem, _, err := sshkey.GenerateKeyPair("ed25519", "stall-exec", "")
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(pem))
	if err != nil {
		t.Fatalf("parse host key: %v", err)
	}
	scfg := &ssh.ServerConfig{NoClientAuth: true}
	scfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
	})

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				sc, chs, reqs, err := ssh.NewServerConn(nc, scfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go func() {
					for r := range reqs {
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					}
				}()
				for chReq := range chs {
					ch, cr, err := chReq.Accept()
					if err != nil {
						return
					}
					go func(ch ssh.Channel, cr <-chan *ssh.Request) {
						defer ch.Close()
						for r := range cr {
							switch r.Type {
							case "exec":
								_ = r.Reply(true, nil)
								if len(initialOutput) > 0 {
									_, _ = ch.Write(initialOutput)
								}
							case "signal":
								if gotSigKill != nil && strings.Contains(string(r.Payload), string(ssh.SIGKILL)) {
									gotSigKill.Store(true)
								}
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
							default:
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							}
						}
						<-done
					}(ch, cr)
				}
			}(c)
		}
	}()

	cli, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "u",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestSFTPDownloadPackedUnblocksOnTimeoutAndEarlyUnpackErrorIOS(t *testing.T) {
	// 1. Timeout when remote tar never sends output or exits.
	cli1 := startStallingExecServerIOS(t, nil, nil)
	prevTimeout := setPackedDownloadTimeout(180 * time.Millisecond)
	t.Cleanup(func() { setPackedDownloadTimeout(prevTimeout) })

	sink1 := &captureSink{}
	m1 := NewManager(nil, sink1)
	m1.sessions["s1"] = &sessionState{dialRes: &DialResult{Client: cli1}, stopCh: make(chan struct{})}

	start := time.Now()
	_, err := m1.SFTPDownloadPacked("s1", "/var/log/app", t.TempDir())
	if err == nil {
		t.Fatal("expected timeout error from stalled SFTPDownloadPacked")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SFTPDownloadPacked hung for %v past timeout", elapsed)
	}

	// 2. Early unpackErr (path traversal) while remote tar stays open forever must NOT hang in Wait().
	setPackedDownloadTimeout(30 * time.Second)
	var evilTar bytes.Buffer
	tw := tar.NewWriter(&evilTar)
	_ = tw.WriteHeader(&tar.Header{Name: "../../evil.txt", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Flush()

	var gotKill atomic.Bool
	cli2 := startStallingExecServerIOS(t, evilTar.Bytes(), &gotKill)
	m2 := NewManager(nil, nil)
	m2.sessions["s2"] = &sessionState{dialRes: &DialResult{Client: cli2}, stopCh: make(chan struct{})}

	start2 := time.Now()
	_, err2 := m2.SFTPDownloadPacked("s2", "/var/log/app", t.TempDir())
	if err2 == nil || !strings.Contains(err2.Error(), "不安全") {
		t.Fatalf("expected unsafe path error, got: %v", err2)
	}
	if elapsed := time.Since(start2); elapsed > 2*time.Second {
		t.Fatalf("SFTPDownloadPacked hung in Wait() for %v after early unpackErr", elapsed)
	}
}

func TestKeepAliveLoopTimerNoDoubleCountWhenIntervalShortIOS(t *testing.T) {
	cli, _, _ := startStallingSSHServer(t, true, false, false, nil, nil)

	prevTimeout := setKeepAliveProbeTimeout(100 * time.Millisecond)
	t.Cleanup(func() { setKeepAliveProbeTimeout(prevTimeout) })

	m := NewManager(nil, nil)
	stopCh := make(chan struct{})
	sess := &sessionState{
		info:     models.SessionInfo{SessionID: "ka-1", Status: "connected"},
		dialRes:  &DialResult{Client: cli},
		stopCh:   stopCh,
		dirCache: map[string]dirCacheEntry{},
	}
	m.sessions["ka-1"] = sess

	// interval (40ms) < keepAliveProbeTimeout (100ms):
	// Previously time.Ticker buffered a tick during the 100ms probe and fired at 0ms later
	// (double-counting errProbeInFlight so disconnect happened after ~140ms).
	// With a resettable time.Timer, 3 failures require:
	//   wait 40ms + probe 100ms (fail 1) + wait 40ms + probe 0ms (inFlight fail 2) + wait 40ms + probe 0ms (inFlight fail 3) >= 220ms
	// (specifically 3 full intervals + probe timeout, never 0ms immediate double-count!).
	start := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.keepAliveLoop(sess, stopCh, 50*time.Millisecond)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		close(stopCh)
		t.Fatal("keepAliveLoop did not disconnect after maxKeepAliveFailures")
	}
	elapsed := time.Since(start)
	// With 3 intervals of 50ms + 1st probe timeout 100ms = ~250ms minimum; old ticker bug disconnected at ~150ms.
	if elapsed < 200*time.Millisecond {
		t.Fatalf("keepAliveLoop disconnected too quickly (%v), indicating buffered tick double-counted errProbeInFlight", elapsed)
	}
}
