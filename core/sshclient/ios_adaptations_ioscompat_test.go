package sshclient

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func startKeepAliveToggleSSHServer(t *testing.T, allowKeepAlive *atomic.Bool, probeCount *atomic.Int32) *ssh.Client {
	t.Helper()
	pem, _, err := sshkey.GenerateKeyPair("ed25519", "ios-ka", "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(pem))
	if err != nil {
		t.Fatal(err)
	}
	scfg := &ssh.ServerConfig{NoClientAuth: true}
	scfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
					for ch := range chs {
						_ = ch.Reject(ssh.Prohibited, "no channels")
					}
				}()
				for r := range reqs {
					if r.Type == "keepalive@openssh.com" && probeCount != nil {
						probeCount.Add(1)
					}
					if allowKeepAlive.Load() {
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					} else {
						select {
						case <-done:
							return
						case <-time.After(200 * time.Millisecond):
						}
					}
				}
			}(c)
		}
	}()

	cli, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "root",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func startTarStreamExecSSHServer(t *testing.T, tarGzPayload []byte) string {
	t.Helper()
	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "tar-host", "")
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	scfg := &ssh.ServerConfig{NoClientAuth: true}
	scfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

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
				go ssh.DiscardRequests(reqs)
				for chReq := range chs {
					ch, cr, err := chReq.Accept()
					if err != nil {
						return
					}
					go func(ch ssh.Channel, cr <-chan *ssh.Request) {
						defer ch.Close()
						for r := range cr {
							if r.Type == "exec" {
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								_, _ = ch.Write(tarGzPayload)
								var exitStatus [4]byte
								_, _ = ch.SendRequest("exit-status", false, exitStatus[:])
								return
							}
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
						}
					}(ch, cr)
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSetSuspendedPausesKeepAliveDisconnectsAndProbesOnResume(t *testing.T) {
	origKA := setKeepAliveProbeTimeout(35 * time.Millisecond)
	origWake := setWakeProbeTimeout(80 * time.Millisecond)
	t.Cleanup(func() {
		setKeepAliveProbeTimeout(origKA)
		setWakeProbeTimeout(origWake)
	})

	var allowKA atomic.Bool
	var probes atomic.Int32
	allowKA.Store(false)
	cli := startKeepAliveToggleSSHServer(t, &allowKA, &probes)

	m := NewManager(nil, nil)
	m.SetSuspended(true)

	stopCh := make(chan struct{})
	sess := &sessionState{
		info:     models.SessionInfo{SessionID: "ios-s1", Status: "connected"},
		dialRes:  &DialResult{Client: cli},
		stopCh:   stopCh,
		dirCache: map[string]dirCacheEntry{},
	}
	m.sessions["ios-s1"] = sess

	go m.keepAliveLoop(sess, stopCh, 25*time.Millisecond)
	t.Cleanup(func() { m.CloseAll() })

	time.Sleep(150 * time.Millisecond)
	sess.mu.Lock()
	closedWhileSuspended := sess.closed
	sess.mu.Unlock()
	if closedWhileSuspended {
		t.Fatal("session was disconnected during XNU suspension!")
	}

	allowKA.Store(true)
	beforeWake := probes.Load()
	m.SetSuspended(false)

	deadline := time.Now().Add(1500 * time.Millisecond)
	for probes.Load() <= beforeWake && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if probes.Load() <= beforeWake {
		t.Fatal("expected SetSuspended(false) to fire immediate keepalive@openssh.com probe")
	}

	// Simulate pre-suspend hung keepalive probe exceeding wakeProbeTimeout -> resume must force-disconnect!
	sess2 := &sessionState{
		info:     models.SessionInfo{SessionID: "ios-hung", Status: "connected"},
		dialRes:  &DialResult{Client: cli},
		stopCh:   make(chan struct{}),
		dirCache: map[string]dirCacheEntry{},
	}
	sess2.keepAliveInFlight.Store(true)
	sess2.keepAliveStartedAt.Store(time.Now().Add(-2 * getWakeProbeTimeout()).UnixNano())
	m.mu.Lock()
	m.sessions["ios-hung"] = sess2
	m.mu.Unlock()

	m.SetSuspended(true)
	m.SetSuspended(false)

	hungDeadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(hungDeadline) {
		sess2.mu.Lock()
		closed := sess2.closed
		sess2.mu.Unlock()
		if closed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	sess2.mu.Lock()
	hungClosed := sess2.closed
	sess2.mu.Unlock()
	if !hungClosed {
		t.Fatal("expected stale hung pre-suspend keepalive probe to mark session disconnected on SetSuspended(false)")
	}
	m.CloseAll()
}

func TestSetKnownHostsPathChmodAndDownloadFolderTarGz(t *testing.T) {
	sandboxDir := t.TempDir()
	khPath := filepath.Join(sandboxDir, "ssh", "known_hosts")
	origPath := DefaultKnownHostsPath()
	t.Cleanup(func() { SetKnownHostsPath(origPath) })

	m := NewManager(nil, nil)
	m.SetKnownHostsPath(khPath)
	if got := DefaultKnownHostsPath(); got != khPath {
		t.Fatalf("DefaultKnownHostsPath() = %q, want %q", got, khPath)
	}

	fs := &memRWFS{nodes: map[string]*memRWNode{
		"/":           {name: "/", mode: os.ModeDir | 0o755},
		"/app":        {name: "app", mode: os.ModeDir | 0o755},
		"/app/run.sh": {name: "run.sh", mode: 0o644, data: []byte("#!/bin/sh\necho ok\n")},
	}}
	sftpCli := newPipeConcurrentSFTPClient(t, fs)

	var progMu sync.Mutex
	var events []models.TransferProgress
	sink := &funcSink{fn: func(name string, data ...any) {
		if name == "sftp:progress" && len(data) == 1 {
			if p, ok := data[0].(models.TransferProgress); ok {
				progMu.Lock()
				events = append(events, p)
				progMu.Unlock()
			}
		}
	}}
	m.events = sink
	m.sessions["s-chmod"] = &sessionState{
		sftpClient: sftpCli,
		stopCh:     make(chan struct{}),
		dirCache:   map[string]dirCacheEntry{},
	}

	if err := m.Chmod("s-chmod", "/app/run.sh", 0o755); err != nil {
		t.Fatalf("Chmod failed: %v", err)
	}
	fs.mu.Lock()
	gotPerm := fs.nodes["/app/run.sh"].mode.Perm()
	fs.mu.Unlock()
	if gotPerm != 0o755 {
		t.Fatalf("Chmod perm = %04o, want 0755", gotPerm)
	}

	dlFile := filepath.Join(sandboxDir, "run.sh")
	if err := m.DownloadFile("s-chmod", "/app/run.sh", dlFile); err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	raw, err := os.ReadFile(dlFile)
	if err != nil || string(raw) != "#!/bin/sh\necho ok\n" {
		t.Fatalf("DownloadFile content mismatch: %q err=%v", string(raw), err)
	}

	// Build a real .tar.gz payload and stream over SSH exec!
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	tw := tar.NewWriter(gzw)
	content := []byte("hello-ios-archive\n")
	_ = tw.WriteHeader(&tar.Header{Name: "logs/", Typeflag: tar.TypeDir, Mode: 0o755})
	_ = tw.WriteHeader(&tar.Header{Name: "logs/app.log", Typeflag: tar.TypeReg, Size: int64(len(content)), Mode: 0o644})
	_, _ = tw.Write(content)
	_ = tw.Close()
	_ = gzw.Close()

	srvAddr := startTarStreamExecSSHServer(t, gzBuf.Bytes())
	sshCli, err := ssh.Dial("tcp", srvAddr, &ssh.ClientConfig{
		User:            "root",
		HostKeyCallback: tofuHostKeyCallback(khPath),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh dial with TOFU sandbox known_hosts failed: %v", err)
	}
	t.Cleanup(func() { _ = sshCli.Close() })

	info := m.GetSSHCacheInfo()
	if info.Count != 1 || len(info.Entries) != 1 || info.Path != khPath {
		t.Fatalf("expected 1 parsed SSHCacheEntry at %s, got %+v", khPath, info)
	}

	m.sessions["s-tar"] = &sessionState{
		dialRes:  &DialResult{Client: sshCli},
		stopCh:   make(chan struct{}),
		dirCache: map[string]dirCacheEntry{},
	}
	tarDest := filepath.Join(sandboxDir, "logs.tar.gz")
	if err := m.DownloadFolderTarGz("s-tar", "/var/logs", tarDest); err != nil {
		t.Fatalf("DownloadFolderTarGz failed: %v", err)
	}

	f, err := os.Open(tarDest)
	if err != nil {
		t.Fatalf("open tar.gz failed: %v", err)
	}
	defer f.Close()
	gzr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	entryCount := 0
	for {
		_, tErr := tr.Next()
		if tErr == io.EOF {
			break
		}
		if tErr != nil {
			t.Fatalf("tar read error: %v", tErr)
		}
		entryCount++
	}
	if entryCount != 2 {
		t.Fatalf("expected 2 tar entries, got %d", entryCount)
	}

	progMu.Lock()
	var sawDone bool
	for _, ev := range events {
		if ev.LocalPath == tarDest && ev.Status == "done" && ev.Percent == 100 {
			sawDone = true
		}
	}
	progMu.Unlock()
	if !sawDone {
		t.Fatal("expected sftp:progress done event for DownloadFolderTarGz")
	}
}

type funcSink struct {
	fn func(string, ...any)
}

func (f *funcSink) Emit(eventName string, data ...any) {
	if f.fn != nil {
		f.fn(eventName, data...)
	}
}
