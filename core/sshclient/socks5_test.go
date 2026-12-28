package sshclient

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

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
