package netproxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
)

const (
	socks5Ver = 0x05

	socks5AuthNone      = 0x00
	socks5AuthNoMethods = 0xFF

	socks5CmdConnect = 0x01

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepOK               = 0x00
	socks5RepGeneralFail      = 0x01
	socks5RepNotAllowed       = 0x02
	socks5RepHostUnreachable  = 0x04
	socks5RepConnRefused      = 0x05
	socks5RepCmdNotSupported  = 0x07
	socks5RepAtypNotSupported = 0x08

	mixedProxyDialTimeout = 15 * time.Second
)

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// ErrBlockedProxyTarget is returned when a remote server process attempts to reach
// client loopback or link-local / cloud metadata endpoints through the reverse proxy.
var ErrBlockedProxyTarget = errors.New("禁止通过反向代理访问本地回环或链路本地地址")

// ValidateRemoteProxyTarget rejects loopback (127.0.0.0/8, ::1, localhost), unspecified (0.0.0.0, ::),
// and link-local / metadata endpoints (169.254.0.0/16, fe80::/10, metadata.google.internal) unless
// allowLoopbackForTest is true.
func ValidateRemoteProxyTarget(host string, allowLoopbackForTest bool) error {
	clean := strings.TrimSpace(host)
	clean = strings.TrimPrefix(strings.TrimSuffix(clean, "]"), "[")
	if pct := strings.IndexByte(clean, '%'); pct >= 0 {
		clean = clean[:pct]
	}
	clean = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(clean)), ".")
	if clean == "" || strings.ContainsAny(clean, " \t\r\n\x00") {
		return errors.New("目标主机无效")
	}
	if allowLoopbackForTest {
		return nil
	}
	if clean == "localhost" || strings.HasSuffix(clean, ".localhost") ||
		clean == "metadata.google.internal" || clean == "metadata" {
		return ErrBlockedProxyTarget
	}
	if ip, err := netip.ParseAddr(clean); err == nil {
		if isBlockedTargetAddr(ip) {
			return ErrBlockedProxyTarget
		}
	}
	return nil
}

func isBlockedTargetAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip.Is4() {
		b := ip.As4()
		// 127.0.0.0/8, 0.0.0.0/8, 169.254.0.0/16
		if b[0] == 127 || b[0] == 0 || (b[0] == 169 && b[1] == 254) {
			return true
		}
	}
	return false
}

func dialSafeRemoteProxyTarget(
	ctx context.Context,
	cfg models.ProxyConfig,
	targetAddr string,
	allowLoopbackForTest bool,
	timeout time.Duration,
) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	if err := ValidateRemoteProxyTarget(host, allowLoopbackForTest); err != nil {
		return nil, err
	}
	norm := normalizeProxyConfig(cfg)
	// When dialing directly from the client device (no upstream App Proxy), resolve & check all candidate IPs
	// before connecting so DNS rebinding (e.g. evil.example.com -> 127.0.0.1) is also strictly blocked!
	if !allowLoopbackForTest && norm.Type == models.ProxyNone {
		return dialDirectWithDNSRebindGuard(ctx, host, portStr, timeout)
	}
	return DialContext(ctx, norm, "tcp", targetAddr, timeout)
}

func dialDirectWithDNSRebindGuard(ctx context.Context, host, portStr string, timeout time.Duration) (net.Conn, error) {
	dialer := newBaseDialer(timeout)
	cleanHost := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		if isBlockedTargetAddr(ip) {
			return nil, ErrBlockedProxyTarget
		}
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), portStr))
	}

	resolveCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		resolveCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	addrs, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", cleanHost)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("无法解析主机: %s", cleanHost)
	}
	for _, a := range addrs {
		if isBlockedTargetAddr(a) {
			return nil, ErrBlockedProxyTarget
		}
	}
	var lastErr error
	for _, a := range addrs {
		conn, dErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(a.Unmap().String(), portStr))
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, lastErr
}

// ServeMixedProxy accepts connections on listener and serves SOCKS5/SOCKS5h, HTTP CONNECT,
// and plain HTTP forward proxy requests until listener closes or ctx is cancelled.
func ServeMixedProxy(
	ctx context.Context,
	listener net.Listener,
	getProxyCfg func() models.ProxyConfig,
	allowLoopbackTargetForTest bool,
	onConnDelta func(delta int),
	onBytes func(n int64),
) error {
	if listener == nil {
		return errors.New("listener is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var wg sync.WaitGroup
	defer wg.Wait()

	stopClose := context.AfterFunc(ctx, func() {
		_ = listener.Close()
	})
	defer stopClose()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Add(1)
		if onConnDelta != nil {
			onConnDelta(1)
		}
		go func(c net.Conn) {
			defer wg.Done()
			if onConnDelta != nil {
				defer onConnDelta(-1)
			}
			ServeMixedProxyConn(ctx, c, getProxyCfg, allowLoopbackTargetForTest, onBytes)
		}(conn)
	}
}

// ServeMixedProxyConn auto-detects SOCKS5/SOCKS5h (0x05), HTTP CONNECT, or plain HTTP forward
// proxy requests on clientConn and forwards traffic through getProxyCfg().
func ServeMixedProxyConn(
	ctx context.Context,
	clientConn net.Conn,
	getProxyCfg func() models.ProxyConfig,
	allowLoopbackTargetForTest bool,
	onBytes func(n int64),
) {
	if clientConn == nil {
		return
	}
	defer func() { _ = clientConn.Close() }()

	if ctx == nil {
		ctx = context.Background()
	}
	stopConn := context.AfterFunc(ctx, func() {
		_ = clientConn.Close()
	})
	defer stopConn()

	cfgFn := getProxyCfg
	if cfgFn == nil {
		cfgFn = func() models.ProxyConfig { return models.ProxyConfig{Type: models.ProxyNone} }
	}

	br := bufio.NewReaderSize(clientConn, 32*1024)
	_ = clientConn.SetReadDeadline(time.Now().Add(20 * time.Second))
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	if first[0] == socks5Ver {
		serveMixedSOCKS5(ctx, clientConn, br, cfgFn, allowLoopbackTargetForTest, onBytes)
		return
	}
	serveMixedHTTP(ctx, clientConn, br, cfgFn, allowLoopbackTargetForTest, onBytes)
}

func writeSOCKS5Reply(w net.Conn, rep byte) error {
	_ = w.SetWriteDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = w.SetWriteDeadline(time.Time{}) }()
	pkt := [10]byte{socks5Ver, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	_, err := w.Write(pkt[:])
	return err
}

func serveMixedSOCKS5(
	ctx context.Context,
	clientConn net.Conn,
	br *bufio.Reader,
	getProxyCfg func() models.ProxyConfig,
	allowLoopbackForTest bool,
	onBytes func(n int64),
) {
	_ = clientConn.SetDeadline(time.Now().Add(15 * time.Second))

	var greet [2]byte
	if _, err := io.ReadFull(br, greet[:]); err != nil || greet[0] != socks5Ver {
		return
	}
	nMethods := int(greet[1])
	if nMethods <= 0 {
		_, _ = clientConn.Write([]byte{socks5Ver, socks5AuthNoMethods})
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	acceptNoAuth := false
	for _, m := range methods {
		if m == socks5AuthNone {
			acceptNoAuth = true
			break
		}
	}
	if !acceptNoAuth {
		_, _ = clientConn.Write([]byte{socks5Ver, socks5AuthNoMethods})
		return
	}
	if _, err := clientConn.Write([]byte{socks5Ver, socks5AuthNone}); err != nil {
		return
	}

	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socks5Ver {
		_ = writeSOCKS5Reply(clientConn, socks5RepGeneralFail)
		return
	}
	if hdr[1] != socks5CmdConnect {
		_ = writeSOCKS5Reply(clientConn, socks5RepCmdNotSupported)
		return
	}

	var host string
	switch hdr[3] {
	case socks5AtypIPv4:
		var ip4 [4]byte
		if _, err := io.ReadFull(br, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case socks5AtypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(br, dlen[:]); err != nil {
			return
		}
		if dlen[0] == 0 {
			_ = writeSOCKS5Reply(clientConn, socks5RepGeneralFail)
			return
		}
		dom := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = strings.TrimSpace(string(dom))
	case socks5AtypIPv6:
		var ip6 [16]byte
		if _, err := io.ReadFull(br, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		_ = writeSOCKS5Reply(clientConn, socks5RepAtypNotSupported)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	if port <= 0 {
		_ = writeSOCKS5Reply(clientConn, socks5RepGeneralFail)
		return
	}
	_ = clientConn.SetDeadline(time.Time{})

	if err := ValidateRemoteProxyTarget(host, allowLoopbackForTest); err != nil {
		_ = writeSOCKS5Reply(clientConn, socks5RepNotAllowed)
		return
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	upConn, err := dialSafeRemoteProxyTarget(ctx, getProxyCfg(), targetAddr, allowLoopbackForTest, mixedProxyDialTimeout)
	if err != nil {
		if errors.Is(err, ErrBlockedProxyTarget) {
			_ = writeSOCKS5Reply(clientConn, socks5RepNotAllowed)
		} else {
			_ = writeSOCKS5Reply(clientConn, socks5RepHostUnreachable)
		}
		return
	}
	defer func() { _ = upConn.Close() }()

	if err := writeSOCKS5Reply(clientConn, socks5RepOK); err != nil {
		return
	}
	relayStreamWithBufferedReader(clientConn, br, upConn, onBytes)
}

func serveMixedHTTP(
	ctx context.Context,
	clientConn net.Conn,
	br *bufio.Reader,
	getProxyCfg func() models.ProxyConfig,
	allowLoopbackForTest bool,
	onBytes func(n int64),
) {
	_ = clientConn.SetReadDeadline(time.Now().Add(20 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	if strings.EqualFold(req.Method, http.MethodConnect) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		targetHostPort := strings.TrimSpace(req.Host)
		if targetHostPort == "" {
			targetHostPort = strings.TrimSpace(req.URL.Host)
		}
		host, portStr, splitErr := net.SplitHostPort(targetHostPort)
		if splitErr != nil {
			host = strings.Trim(targetHostPort, "[]")
			portStr = "443"
		}
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port <= 0 || port > 65535 {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		if err := ValidateRemoteProxyTarget(host, allowLoopbackForTest); err != nil {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
			return
		}
		targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
		upConn, err := dialSafeRemoteProxyTarget(ctx, getProxyCfg(), targetAddr, allowLoopbackForTest, mixedProxyDialTimeout)
		if err != nil {
			if errors.Is(err, ErrBlockedProxyTarget) {
				_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
			} else {
				_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
			}
			return
		}
		defer func() { _ = upConn.Close() }()

		if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		relayStreamWithBufferedReader(clientConn, br, upConn, onBytes)
		return
	}

	// Plain HTTP Forward Proxy (essential for apt / apt-get http:// mirrors, curl, wget)
	tr := buildForwardHTTPTransport(getProxyCfg(), allowLoopbackForTest)
	defer tr.CloseIdleConnections()

	for {
		keepAlive := handleSingleForwardHTTPRequest(ctx, clientConn, req, tr, allowLoopbackForTest, onBytes)
		if !keepAlive || ctx.Err() != nil {
			return
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(15 * time.Second))
		nextReq, rErr := http.ReadRequest(br)
		_ = clientConn.SetReadDeadline(time.Time{})
		if rErr != nil {
			return
		}
		req = nextReq
	}
}

func buildForwardHTTPTransport(cfg models.ProxyConfig, allowLoopbackForTest bool) *http.Transport {
	norm := normalizeProxyConfig(cfg)
	tr := NewTransport(norm, mixedProxyDialTimeout)
	if !allowLoopbackForTest && norm.Type == models.ProxyNone {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dialDirectWithDNSRebindGuard(ctx, h, p, mixedProxyDialTimeout)
		}
	}
	return tr
}

func stripHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func handleSingleForwardHTTPRequest(
	ctx context.Context,
	clientConn net.Conn,
	req *http.Request,
	tr *http.Transport,
	allowLoopbackForTest bool,
	onBytes func(n int64),
) bool {
	if req.Body != nil {
		defer func() { _ = req.Body.Close() }()
	}

	scheme := strings.ToLower(strings.TrimSpace(req.URL.Scheme))
	if scheme == "" {
		scheme = "http"
		req.URL.Scheme = "http"
	}
	if scheme != "http" && scheme != "https" {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return false
	}
	if req.URL.Host == "" && req.Host != "" {
		req.URL.Host = req.Host
	}
	targetHost := req.URL.Hostname()
	if err := ValidateRemoteProxyTarget(targetHost, allowLoopbackForTest); err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return false
	}

	clientWantsClose := req.Close ||
		strings.EqualFold(strings.TrimSpace(req.Header.Get("Proxy-Connection")), "close") ||
		(req.ProtoMajor == 1 && req.ProtoMinor == 0 && !strings.EqualFold(strings.TrimSpace(req.Header.Get("Connection")), "keep-alive") && !strings.EqualFold(strings.TrimSpace(req.Header.Get("Proxy-Connection")), "keep-alive"))

	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	outReq.Close = false
	stripHopHeaders(outReq.Header)
	if outReq.Body != nil && onBytes != nil {
		outReq.Body = &byteAccountReadCloser{rc: outReq.Body, onBytes: onBytes}
	}

	// Execute directly via Transport.RoundTrip (does NOT follow 301/302 redirects, preserving RFC HTTP proxy semantics for apt/curl!)
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		if errors.Is(err, ErrBlockedProxyTarget) {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		} else {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
		return false
	}
	defer func() { _ = resp.Body.Close() }()

	stripHopHeaders(resp.Header)
	if clientWantsClose {
		resp.Close = true
		resp.Header.Set("Connection", "close")
	}

	var cw io.Writer = clientConn
	if onBytes != nil {
		cw = &byteAccountWriter{w: clientConn, onBytes: onBytes}
	}
	if err := resp.Write(cw); err != nil {
		return false
	}
	return !clientWantsClose && !resp.Close
}

type byteAccountWriter struct {
	w       io.Writer
	onBytes func(n int64)
}

func (bw *byteAccountWriter) Write(p []byte) (int, error) {
	n, err := bw.w.Write(p)
	if n > 0 && bw.onBytes != nil {
		bw.onBytes(int64(n))
	}
	return n, err
}

type byteAccountReadCloser struct {
	rc      io.ReadCloser
	onBytes func(n int64)
}

func (br *byteAccountReadCloser) Read(p []byte) (int, error) {
	n, err := br.rc.Read(p)
	if n > 0 && br.onBytes != nil {
		br.onBytes(int64(n))
	}
	return n, err
}

func (br *byteAccountReadCloser) Close() error {
	return br.rc.Close()
}

func closeWriteConn(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func relayStreamWithBufferedReader(clientConn net.Conn, clientReader *bufio.Reader, upConn net.Conn, onBytes func(n int64)) {
	// Flush any bytes already buffered in bufio.Reader before switching to concurrent bidirectional io.Copy!
	if clientReader != nil && clientReader.Buffered() > 0 {
		buffered := make([]byte, clientReader.Buffered())
		n, _ := io.ReadFull(clientReader, buffered)
		if n > 0 {
			wn, wErr := upConn.Write(buffered[:n])
			if wn > 0 && onBytes != nil {
				onBytes(int64(wn))
			}
			if wErr != nil {
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var dst io.Writer = upConn
		if onBytes != nil {
			dst = &byteAccountWriter{w: upConn, onBytes: onBytes}
		}
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(dst, clientConn, buf)
		closeWriteConn(upConn)
	}()
	go func() {
		defer wg.Done()
		var dst io.Writer = clientConn
		if onBytes != nil {
			dst = &byteAccountWriter{w: clientConn, onBytes: onBytes}
		}
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(dst, upConn, buf)
		closeWriteConn(clientConn)
	}()
	wg.Wait()
}
