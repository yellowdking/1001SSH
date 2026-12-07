// Package testkit provides in-process mock SSH/SFTP and sync relay servers
// for end-to-end tests of the core engine.
package testkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// TB is the subset of testing.TB used by the harness.
type TB interface {
	Helper()
	Cleanup(func())
	TempDir() string
	Fatalf(format string, args ...any)
}

// MockSSHOptions configures a MockSSHServer.
type MockSSHOptions struct {
	User           string
	Password       string
	AuthorizedKeys []ssh.PublicKey
	Root           string // SFTP/home root (temp dir by default)
}

// MockSSHServer is a real x/crypto/ssh server with PTY shell, exec, SFTP and
// direct-tcpip forwarding support.
type MockSSHServer struct {
	Host     string
	Port     int
	Addr     string
	User     string
	Password string
	Root     string
	HostKey  ssh.PublicKey

	ln        net.Listener
	cfg       *ssh.ServerConfig
	mu        sync.Mutex
	static    []ssh.PublicKey
	conns     map[net.Conn]struct{}
	rforwards map[string]net.Listener
	wg        sync.WaitGroup
	closed    bool
	shellLog  []string
	execLog   []string
	killedPID []string
	dockerAct []string
	forwards  atomic.Int32
}

// Forwards reports how many direct-tcpip channels were accepted (jump hops).
func (s *MockSSHServer) Forwards() int { return int(s.forwards.Load()) }

// NewMockSSHServer starts a server on 127.0.0.1:0 and stops it on cleanup.
func NewMockSSHServer(t TB, opt MockSSHOptions) *MockSSHServer {
	t.Helper()
	if opt.User == "" {
		opt.User = "root"
	}
	if opt.Root == "" {
		opt.Root = t.TempDir()
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("hostkey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	s := &MockSSHServer{
		User: opt.User, Password: opt.Password, Root: opt.Root,
		HostKey: signer.PublicKey(), static: opt.AuthorizedKeys,
		conns: map[net.Conn]struct{}{}, rforwards: map[string]net.Listener{},
	}
	s.cfg = &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if s.Password != "" && c.User() == s.User && string(pw) == s.Password {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == s.User && s.keyAuthorized(key) {
				return nil, nil
			}
			return nil, fmt.Errorf("key rejected")
		},
	}
	s.cfg.AddHostKey(signer)
	if err := os.MkdirAll(filepath.Join(s.Root, ".ssh"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s.ln = ln
	s.Addr = ln.Addr().String()
	host, port, _ := net.SplitHostPort(s.Addr)
	s.Host = host
	fmt.Sscanf(port, "%d", &s.Port)
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.Close)
	return s
}

// AuthorizedKeysPath is where key deploy writes keys.
func (s *MockSSHServer) AuthorizedKeysPath() string {
	return filepath.Join(s.Root, ".ssh", "authorized_keys")
}

// AuthorizedKeysText returns the current authorized_keys content.
func (s *MockSSHServer) AuthorizedKeysText() string {
	b, _ := os.ReadFile(s.AuthorizedKeysPath())
	return string(b)
}

func (s *MockSSHServer) keyAuthorized(key ssh.PublicKey) bool {
	want := string(key.Marshal())
	s.mu.Lock()
	for _, k := range s.static {
		if string(k.Marshal()) == want {
			s.mu.Unlock()
			return true
		}
	}
	s.mu.Unlock()
	raw, err := os.ReadFile(s.AuthorizedKeysPath())
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(line))
		if perr == nil && string(k.Marshal()) == want {
			return true
		}
	}
	return false
}

// ShellLog returns commands received by interactive shells.
func (s *MockSSHServer) ShellLog() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.shellLog...)
}

// ExecLog returns commands executed over SSH exec requests.
func (s *MockSSHServer) ExecLog() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.execLog...)
}

func (s *MockSSHServer) logExec(c string) {
	s.mu.Lock()
	s.execLog = append(s.execLog, c)
	s.mu.Unlock()
}

func (s *MockSSHServer) logCmd(c string) {
	s.mu.Lock()
	s.shellLog = append(s.shellLog, c)
	s.mu.Unlock()
}

// Close stops the server and drops all connections.
func (s *MockSSHServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	for k, rln := range s.rforwards {
		_ = rln.Close()
		delete(s.rforwards, k)
	}
	s.mu.Unlock()
	_ = s.ln.Close()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

func (s *MockSSHServer) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				_ = c.Close()
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
			}()
			s.serveConn(c)
		}()
	}
}

func (s *MockSSHServer) serveConn(c net.Conn) {
	sc, chans, reqs, err := ssh.NewServerConn(c, s.cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	connForwards := make(map[string]net.Listener)
	var cfMu sync.Mutex
	defer func() {
		cfMu.Lock()
		for k, rln := range connForwards {
			_ = rln.Close()
			s.mu.Lock()
			delete(s.rforwards, k)
			s.mu.Unlock()
		}
		cfMu.Unlock()
	}()
	go s.handleGlobalRequests(sc, reqs, &cfMu, connForwards)
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go s.handleSession(ch, creqs)
		case "direct-tcpip":
			go s.handleDirectTCPIP(nc)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}

func (s *MockSSHServer) handleDirectTCPIP(nc ssh.NewChannel) {
	var p struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(p.Host, fmt.Sprint(p.Port)), 5*time.Second)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = target.Close()
		return
	}
	s.forwards.Add(1)
	go ssh.DiscardRequests(reqs)
	go func() {
		_, _ = io.Copy(target, ch)
		_ = target.Close()
	}()
	go func() {
		_, _ = io.Copy(ch, target)
		_ = ch.Close()
	}()
}
