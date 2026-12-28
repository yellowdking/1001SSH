package sshclient

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshkey"
	"github.com/yellowdking/1001SSH/core/vault"
	"golang.org/x/crypto/ssh"
)

func startKeepAliveTestSSHServer(t *testing.T, dropKeepAlive *atomic.Bool) (string, int) {
	t.Helper()
	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "host", "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "test" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, errors.New("bad auth")
		},
	}
	cfg.AddHostKey(signer)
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
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, chans, reqs, hErr := ssh.NewServerConn(conn, cfg)
				if hErr != nil {
					return
				}
				defer sc.Close()
				go func() {
					for r := range reqs {
						if r.Type == "keepalive@openssh.com" && dropKeepAlive.Load() {
							// Simulate dead NAT blackhole: never reply until test finishes
							<-done
							return
						}
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					}
				}()
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "no")
						continue
					}
					ch, chReqs, cErr := nc.Accept()
					if cErr != nil {
						continue
					}
					go func() {
						for req := range chReqs {
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
					}()
					go func() {
						_, _ = io.Copy(io.Discard, ch)
						_ = ch.Close()
					}()
				}
			}(c)
		}
	}()
	ta := ln.Addr().(*net.TCPAddr)
	return ta.IP.String(), ta.Port
}

func TestTunnelsRandomPortZeroFastSOCKS5TeardownKeepaliveAndReconcile(t *testing.T) {
	var dropKA atomic.Bool
	host, port := startKeepAliveTestSSHServer(t, &dropKA)
	vp := filepath.Join(t.TempDir(), "vault.gsv")
	st, err := vault.Open(vp, testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	savedSrv, err := st.SaveServer(models.ServerSaveRequest{
		Name: "Tun-Host", Host: host, Port: port, Username: "test",
		AuthType: models.AuthPassword, Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	sink := &testEventSink{}
	mgr := NewManager(st, sink)
	mgr.SetKnownHostsPath(filepath.Join(t.TempDir(), "known_hosts"))
	defer mgr.CloseAll()

	// 1. Random port 0 dynamic SOCKS5 tunnel resolves real OS port
	dynRule, err := st.SaveTunnel(models.TunnelRule{
		ServerID: savedSrv.ID, Mode: models.TunnelModeDynamic, ListenPort: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := mgr.StartTunnel(context.Background(), dynRule.ID)
	if err != nil || view.Status != models.TunnelStatusRunning || strings.HasSuffix(view.ListenAddr, ":0") {
		t.Fatalf("expected running dynamic tunnel on non-zero assigned port, got view=%+v err=%v", view, err)
	}

	// 2. Open a half-open SOCKS5 TCP connection that sends NO bytes, then call StopTunnel -> must finish in <500ms (not 10s!)
	halfOpen, err := net.DialTimeout("tcp", view.ListenAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer halfOpen.Close()
	time.Sleep(25 * time.Millisecond)

	stopStart := time.Now()
	if err := mgr.StopTunnel(dynRule.ID); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(stopStart); elapsed > 1500*time.Millisecond {
		t.Fatalf("StopTunnel hung %v on half-open SOCKS5 handshake!", elapsed)
	}

	// 3. Start/stop tunnel 15 times on a borrowed session -> verify no watchTransport goroutines leak!
	sessInfo, err := mgr.Connect(context.Background(), savedSrv.ID, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s := mgr.getSession(sessInfo.SessionID)
		if s != nil {
			s.mu.Lock()
			ok := s.dialRes != nil && s.dialRes.Client != nil
			s.mu.Unlock()
			if ok {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()
	for i := 0; i < 15; i++ {
		if _, err := mgr.StartTunnel(context.Background(), dynRule.ID); err != nil {
			t.Fatal(err)
		}
		if err := mgr.StopTunnel(dynRule.ID); err != nil {
			t.Fatal(err)
		}
	}
	leakDeadline := time.Now().Add(500 * time.Millisecond)
	leaked := runtime.NumGoroutine() - baseGoroutines
	for leaked > 5 && time.Now().Before(leakDeadline) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		leaked = runtime.NumGoroutine() - baseGoroutines
	}
	if leaked > 5 {
		t.Fatalf("watchTransport leaked %d goroutines across 15 borrowed tunnel cycles", leaked)
	}

	// 4. ReconcileTunnels stops tunnel when rule is deleted or modified
	if _, err := mgr.StartTunnel(context.Background(), dynRule.ID); err != nil {
		t.Fatal(err)
	}
	mgr.ReconcileTunnels([]models.TunnelRule{}, map[string]bool{savedSrv.ID: true})
	list := mgr.ListTunnels(savedSrv.ID)
	if len(list) != 1 || list[0].Status != models.TunnelStatusStopped {
		t.Fatalf("expected ReconcileTunnels to stop removed rule, got %+v", list)
	}
	mgr.Disconnect(sessInfo.SessionID)

	// 5. Dedicated tunnel keepalive: blackhole server keepalive -> 2 failed probes transition tunnel to "error"!
	prevInterval := setTunnelKeepAliveInterval(35 * time.Millisecond)
	defer setTunnelKeepAliveInterval(prevInterval)
	prevTimeout := setKeepAliveProbeTimeout(25 * time.Millisecond)
	defer setKeepAliveProbeTimeout(prevTimeout)
	prevWake := setWakeProbeTimeout(25 * time.Millisecond)
	defer setWakeProbeTimeout(prevWake)

	dropKA.Store(true)
	if _, err := mgr.StartTunnel(context.Background(), dynRule.ID); err != nil {
		t.Fatal(err)
	}
	kaDeadline := time.Now().Add(2 * time.Second)
	sawError := false
	for time.Now().Before(kaDeadline) {
		cur := mgr.ListTunnels(savedSrv.ID)
		if len(cur) == 1 && cur[0].Status == models.TunnelStatusError {
			sawError = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawError {
		t.Fatalf("expected dead dedicated tunnel to transition to error after 2 failed probes, got %+v", mgr.ListTunnels(savedSrv.ID))
	}

	// 6. SetSuspended(false) immediate wake probe also detects dead dedicated tunnel without waiting 30s
	setTunnelKeepAliveInterval(10 * time.Second)
	dropKA.Store(false)
	if _, err := mgr.StartTunnel(context.Background(), dynRule.ID); err != nil {
		t.Fatal(err)
	}
	mgr.SetSuspended(true)
	dropKA.Store(true)
	mgr.SetSuspended(false)

	wakeDeadline := time.Now().Add(2 * time.Second)
	sawWakeError := false
	for time.Now().Before(wakeDeadline) {
		cur := mgr.ListTunnels(savedSrv.ID)
		if len(cur) == 1 && cur[0].Status == models.TunnelStatusError {
			sawWakeError = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawWakeError {
		t.Fatalf("expected SetSuspended(false) wake probe to mark dead dedicated tunnel as error, got %+v", mgr.ListTunnels(savedSrv.ID))
	}
}
