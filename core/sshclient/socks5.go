package sshclient

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	socks5Version = 0x05
	socks5NoAuth  = 0x00
	socks5NoMatch = 0xFF

	socks5CmdConnect = 0x01

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSuccess          = 0x00
	socks5RepGeneralFailure   = 0x01
	socks5RepConnRefused      = 0x05
	socks5RepCmdNotSupported  = 0x07
	socks5RepAtypNotSupported = 0x08
)

func writeSOCKS5Reply(w io.Writer, rep byte) error {
	if c, ok := w.(net.Conn); ok {
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		defer func() { _ = c.SetWriteDeadline(time.Time{}) }()
	}
	// VER=0x05, REP=rep, RSV=0x00, ATYP=0x01 (IPv4 0.0.0.0:0)
	reply := [10]byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := w.Write(reply[:])
	return err
}

// negotiateSOCKS5Target performs an RFC 1928 SOCKS5 no-auth handshake and CONNECT
// request parse on conn, returning the un-resolved "host:port" string so DNS
// resolution happens on the remote SSH endpoint via direct-tcpip.
func negotiateSOCKS5Target(conn net.Conn) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	var greetHdr [2]byte
	if _, err := io.ReadFull(conn, greetHdr[:]); err != nil {
		return "", err
	}
	if greetHdr[0] != socks5Version {
		return "", errors.New("unsupported SOCKS version")
	}
	nMethods := int(greetHdr[1])
	if nMethods <= 0 {
		_, _ = conn.Write([]byte{socks5Version, socks5NoMatch})
		return "", errors.New("empty SOCKS5 auth methods")
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", err
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == socks5NoAuth {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = conn.Write([]byte{socks5Version, socks5NoMatch})
		return "", errors.New("SOCKS5 client does not accept no-auth (0x00)")
	}
	if _, err := conn.Write([]byte{socks5Version, socks5NoAuth}); err != nil {
		return "", err
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
		return "", err
	}
	if reqHdr[0] != socks5Version {
		_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure)
		return "", errors.New("invalid SOCKS5 request version")
	}
	if reqHdr[1] != socks5CmdConnect {
		_ = writeSOCKS5Reply(conn, socks5RepCmdNotSupported)
		return "", errors.New("unsupported SOCKS5 command")
	}

	var host string
	switch reqHdr[3] {
	case socks5AtypIPv4:
		var ipBuf [4]byte
		if _, err := io.ReadFull(conn, ipBuf[:]); err != nil {
			return "", err
		}
		host = net.IP(ipBuf[:]).String()

	case socks5AtypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return "", err
		}
		dLen := int(lenBuf[0])
		if dLen <= 0 {
			_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure)
			return "", errors.New("empty SOCKS5 domain")
		}
		domBuf := make([]byte, dLen)
		if _, err := io.ReadFull(conn, domBuf); err != nil {
			return "", err
		}
		host = strings.TrimSpace(string(domBuf))
		if host == "" || strings.ContainsAny(host, " \t\r\n\x00") {
			_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure)
			return "", errors.New("invalid SOCKS5 domain")
		}

	case socks5AtypIPv6:
		var ip6Buf [16]byte
		if _, err := io.ReadFull(conn, ip6Buf[:]); err != nil {
			return "", err
		}
		host = net.IP(ip6Buf[:]).String()

	default:
		_ = writeSOCKS5Reply(conn, socks5RepAtypNotSupported)
		return "", errors.New("unsupported SOCKS5 address type")
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return "", err
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	if port <= 0 {
		_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure)
		return "", errors.New("invalid SOCKS5 port 0")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func (t *activeTunnel) handleSOCKS5Conn(localConn net.Conn) {
	if !t.trackConn(localConn) {
		return
	}
	targetAddr, err := negotiateSOCKS5Target(localConn)
	if err != nil {
		t.untrackConn(localConn)
		_ = localConn.Close()
		return
	}

	dialCtx, cancel := context.WithTimeout(t.tunnelBaseContext(), 15*time.Second)
	remoteConn, err := t.sshClient.DialContext(dialCtx, "tcp", targetAddr)
	cancel()
	if err != nil {
		_ = writeSOCKS5Reply(localConn, socks5RepConnRefused)
		t.untrackConn(localConn)
		_ = localConn.Close()
		return
	}

	if err := writeSOCKS5Reply(localConn, socks5RepSuccess); err != nil {
		_ = remoteConn.Close()
		t.untrackConn(localConn)
		_ = localConn.Close()
		return
	}
	t.relayBidirectional(localConn, remoteConn)
}
