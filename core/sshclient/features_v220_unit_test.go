package sshclient

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
)

func TestOpsParsersSSNetstatLsofPsAndDocker(t *testing.T) {
	ssSample := `tcp   LISTEN 0   4096   0.0.0.0:22      0.0.0.0:*   users:(("sshd",pid=901,fd=3))
tcp   LISTEN 0   511       [::]:443        [::]:*   users:(("nginx",pid=1024,fd=8))
udp   UNCONN 0   0      127.0.0.53%lo:53 0.0.0.0:*  users:(("systemd-resolve",pid=410,fd=12))`
	portsSS := parseListeningPorts(ssSample)
	if len(portsSS) != 3 || portsSS[0].Port != 22 || portsSS[0].PID != 901 || portsSS[1].Port != 443 || portsSS[2].LocalAddr != "127.0.0.53" {
		t.Fatalf("unexpected ss parsed ports: %+v", portsSS)
	}

	netstatSample := `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:8080            0.0.0.0:*               LISTEN      3310/node
udp        0      0 127.0.0.1:8125          0.0.0.0:*                           4412/statsd`
	portsNS := parseListeningPorts(netstatSample)
	if len(portsNS) != 2 || portsNS[0].Port != 8080 || portsNS[0].Process != "node" || portsNS[1].Proto != "udp" || portsNS[1].PID != 4412 {
		t.Fatalf("unexpected netstat parsed ports: %+v", portsNS)
	}

	lsofSample := `COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
ControlCe 589   me    8u  IPv4 0x1122334455667788      0t0  TCP *:7000 (LISTEN)
postgres  992   pg    5u  IPv6 0x9988776655443322      0t0  TCP [::1]:5432 (LISTEN)`
	portsLsof := parseListeningPorts(lsofSample)
	if len(portsLsof) != 2 || portsLsof[0].Port != 7000 || portsLsof[0].LocalAddr != "0.0.0.0" || portsLsof[1].Port != 5432 || portsLsof[1].LocalAddr != "::1" {
		t.Fatalf("unexpected lsof parsed ports: %+v", portsLsof)
	}

	psSample := `  1024 www-data  32.5  8.1 nginx -g daemon off;
   901 root       0.1  0.4 sshd`
	procs := parseProcessLines(psSample)
	if len(procs) != 2 || procs[0].PID != 1024 || procs[0].CPUPercent != 32.5 || procs[0].Command != "nginx -g daemon off;" {
		t.Fatalf("unexpected parsed processes: %+v", procs)
	}

	containers, avail := parseDockerLines("__DOCKER_AVAILABLE=0__\n")
	if avail || len(containers) != 0 {
		t.Fatalf("expected dockerAvailable=false, got avail=%v containers=%+v", avail, containers)
	}

	containers2, avail2 := parseDockerLines("__DOCKER_AVAILABLE=1__\n0123456789abcdef0123456789abcdef\tapi\tgolang:1.26\trunning\tUp 2d\t8080/tcp\n")
	if !avail2 || len(containers2) != 1 || containers2[0].ID != "0123456789ab" {
		t.Fatalf("expected 12-char trimmed container ID, got avail=%v %+v", avail2, containers2)
	}
}

func tcpLoopbackPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvCh := make(chan net.Conn, 1)
	go func() {
		sc, aErr := ln.Accept()
		if aErr == nil {
			srvCh <- sc
		}
		close(srvCh)
	}()
	cc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sc := <-srvCh
	if sc == nil {
		_ = cc.Close()
		t.Fatal("accept loopback failed")
	}
	t.Cleanup(func() {
		_ = cc.Close()
		_ = sc.Close()
	})
	return cc, sc
}

func TestSOCKS5NegotiationIPv6AndRejections(t *testing.T) {
	// IPv6 ATYP=0x04 handshake
	c1, s1 := tcpLoopbackPair(t)

	errCh := make(chan error, 1)
	var target string
	go func() {
		var err error
		target, err = negotiateSOCKS5Target(s1)
		errCh <- err
	}()

	if _, err := c1.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var greet [2]byte
	if _, err := io.ReadFull(c1, greet[:]); err != nil || greet != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected socks5 greeting: %v (err=%v)", greet, err)
	}
	ip6 := net.ParseIP("2001:db8::1").To16()
	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00, 0x04})
	req.Write(ip6)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], 8443)
	req.Write(portBuf[:])
	if _, err := c1.Write(req.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("negotiateSOCKS5Target IPv6 failed: %v", err)
	}
	if target != "[2001:db8::1]:8443" {
		t.Fatalf("expected [2001:db8::1]:8443, got %q", target)
	}

	// Unsupported CMD=0x02 (BIND) returns REP=0x07
	c2, s2 := tcpLoopbackPair(t)
	go func() {
		_, _ = negotiateSOCKS5Target(s2)
		_ = s2.Close()
	}()
	_, _ = c2.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(c2, greet[:])
	_, _ = c2.Write([]byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})
	var rep [10]byte
	if _, err := io.ReadFull(c2, rep[:]); err != nil || rep[1] != socks5RepCmdNotSupported {
		t.Fatalf("expected REP=0x07 for unsupported BIND command, got %v (err=%v)", rep, err)
	}
}

func TestBuildTmuxAutoAttachCommandSanitization(t *testing.T) {
	if cmd := buildTmuxAutoAttachCommand(&models.ServerConfig{TmuxAutoAttach: false}); cmd != "" {
		t.Fatalf("expected empty command when disabled, got %q", cmd)
	}
	cmd := buildTmuxAutoAttachCommand(&models.ServerConfig{TmuxAutoAttach: true, TmuxSessionName: "  "})
	want := "if command -v tmux >/dev/null 2>&1; then exec tmux new-session -A -s 'gssh'; else exec \"${SHELL:-/bin/sh}\" -l; fi"
	if cmd != want {
		t.Fatalf("expected default gssh tmux command %q, got %q", want, cmd)
	}
}
