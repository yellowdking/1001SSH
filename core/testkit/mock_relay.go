package testkit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	relayBinOnce sync.Once
	relayBinPath string
	relayBinErr  error
)

func goExecutable() string {
	exe := "go"
	if runtime.GOOS == "windows" {
		exe = "go.exe"
	}
	if goroot := runtime.GOROOT(); goroot != "" {
		p := filepath.Join(goroot, "bin", exe)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "go"
}

func buildRelayBinary() (string, error) {
	relayBinOnce.Do(func() {
		dir := filepath.Join(os.TempDir(), fmt.Sprintf("gssh-testkit-relay-%d", os.Getpid()))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			relayBinErr = err
			return
		}
		name := "synctool-relay"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		bin := filepath.Join(dir, name)
		out, err := exec.Command(goExecutable(), "build", "-o", bin, "github.com/yellowdking/synctool/cmd/synctool-relay").CombinedOutput()
		if err != nil {
			relayBinErr = fmt.Errorf("build synctool-relay: %v\n%s", err, out)
			return
		}
		relayBinPath = bin
	})
	return relayBinPath, relayBinErr
}

// MockRelayServer runs a real synctool TLS relay on 127.0.0.1 with a
// self-signed certificate. The relay implementation lives in an internal
// synctool package, so it is launched from the pinned synctool module.
type MockRelayServer struct {
	Addr string // host:port
	URI  string // synctool://relay?... profile (includes the SPKI pin)
	Pin  string // SHA-256 of the served certificate SPKI (hex)
}

// NewMockRelayServer starts the relay and waits until TLS is reachable.
func NewMockRelayServer(t TB) *MockRelayServer {
	t.Helper()
	bin, err := buildRelayBinary()
	if err != nil {
		t.Fatalf("%v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	dataDir := t.TempDir()
	initOut, err := exec.Command(bin, "init", "--public-host", "127.0.0.1", "--listen", addr, "--data-dir", dataDir).CombinedOutput()
	if err != nil {
		t.Fatalf("relay init: %v\n%s", err, initOut)
	}
	var uri string
	sc := bufio.NewScanner(bytes.NewReader(initOut))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); strings.HasPrefix(l, "synctool://relay?") {
			uri = l
			break
		}
	}
	if uri == "" {
		t.Fatalf("relay uri not found in init output")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "serve", "--listen", addr, "--public-host", "127.0.0.1", "--profile", "standard", "--spool", "memory", "--data-dir", dataDir)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("relay serve: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	r := &MockRelayServer{Addr: addr, URI: uri}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if pin, err := fetchSPKIPin(addr); err == nil {
			r.Pin = pin
			return r
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("relay did not become ready at %s", addr)
	return nil
}

func fetchSPKIPin(addr string) (string, error) {
	d := &net.Dialer{Timeout: time.Second}
	c, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // pin is computed, not trusted
	if err != nil {
		return "", err
	}
	defer c.Close()
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", fmt.Errorf("no peer certificate")
	}
	sum := sha256.Sum256(certs[0].RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:]), nil
}
