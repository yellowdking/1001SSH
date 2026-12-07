package netproxy

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
)

func startHTTPConnectProxy(t *testing.T, wantUser, wantPass string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	wantAuth := ""
	if wantUser != "" || wantPass != "" {
		wantAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
	}

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantAuth != "" && r.Header.Get("Proxy-Authorization") != wantAuth {
			w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		hits.Add(1)
		if r.Method == http.MethodConnect {
			upConn, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upConn.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, buf, err := hj.Hijack()
			if err != nil {
				_ = upConn.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() {
				if buf != nil && buf.Reader.Buffered() > 0 {
					_, _ = io.CopyN(upConn, buf, int64(buf.Reader.Buffered()))
				}
				_, _ = io.Copy(upConn, clientConn)
				_ = upConn.Close()
			}()
			go func() {
				_, _ = io.Copy(clientConn, upConn)
				_ = clientConn.Close()
			}()
			return
		}

		// Plain HTTP forward proxy request
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for k, vv := range r.Header {
			if strings.EqualFold(k, "Proxy-Authorization") || strings.EqualFold(k, "Proxy-Connection") {
				continue
			}
			for _, v := range vv {
				outReq.Header.Add(k, v)
			}
		}
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	return proxySrv, &hits
}

func startSOCKS5TestServer(t *testing.T, wantUser, wantPass string, domainAlias map[string]string) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var hits atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5Conn(conn, wantUser, wantPass, domainAlias, &hits)
		}
	}()
	return ln.Addr().String(), &hits
}

func handleSOCKS5Conn(conn net.Conn, wantUser, wantPass string, domainAlias map[string]string, hits *atomic.Int64) {
	defer conn.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	requireAuth := wantUser != "" || wantPass != ""
	if requireAuth {
		_, _ = conn.Write([]byte{0x05, 0x02})
		ah := make([]byte, 2)
		if _, err := io.ReadFull(conn, ah); err != nil || ah[0] != 0x01 {
			return
		}
		uBuf := make([]byte, int(ah[1]))
		if _, err := io.ReadFull(conn, uBuf); err != nil {
			return
		}
		plen := make([]byte, 1)
		if _, err := io.ReadFull(conn, plen); err != nil {
			return
		}
		pBuf := make([]byte, int(plen[0]))
		if _, err := io.ReadFull(conn, pBuf); err != nil {
			return
		}
		if string(uBuf) != wantUser || string(pBuf) != wantPass {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = conn.Write([]byte{0x01, 0x00})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x00})
	}

	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03:
		dlen := make([]byte, 1)
		if _, err := io.ReadFull(conn, dlen); err != nil {
			return
		}
		dom := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(conn, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if mapped, ok := domainAlias[host]; ok {
		target = mapped
	}

	hits.Add(1)
	up, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, up)
		done <- struct{}{}
	}()
	<-done
}

func parseHostPort(t *testing.T, raw string) (string, int) {
	t.Helper()
	raw = strings.TrimPrefix(raw, "http://")
	h, pStr, err := net.SplitHostPort(raw)
	if err != nil {
		t.Fatalf("split host port %q: %v", raw, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("atoi port %q: %v", pStr, err)
	}
	return h, p
}

func TestHTTPConnectProxyWithAuthAndTLS(t *testing.T) {
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-over-connect"))
	}))
	defer tlsTarget.Close()

	proxySrv, hits := startHTTPConnectProxy(t, "alice", "secret123")
	defer proxySrv.Close()

	host, port := parseHostPort(t, proxySrv.URL)
	cfg := models.ProxyConfig{
		Type:     models.ProxyHTTP,
		Host:     host,
		Port:     port,
		Username: "alice",
		Password: "secret123",
	}

	client := NewHTTPClient(cfg, 10*time.Second)
	tr := client.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	resp, err := client.Get(tlsTarget.URL)
	if err != nil {
		t.Fatalf("HTTPS GET via HTTP CONNECT proxy failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello-over-connect" {
		t.Fatalf("unexpected body %q", string(body))
	}
	if hits.Load() == 0 {
		t.Fatal("expected HTTP CONNECT proxy to be hit")
	}

	// Also verify DialContext with HTTP CONNECT
	tHost, tPort := parseHostPort(t, strings.TrimPrefix(tlsTarget.URL, "https://"))
	rawConn, err := DialContext(context.Background(), cfg, "tcp", net.JoinHostPort(tHost, strconv.Itoa(tPort)), 5*time.Second)
	if err != nil {
		t.Fatalf("DialContext via HTTP CONNECT failed: %v", err)
	}
	_ = rawConn.Close()

	// Verify wrong password returns minimalist auth error in TestConnectivity
	badCfg := cfg
	badCfg.Password = "wrong"
	plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer plainTarget.Close()

	badRes := TestConnectivity(context.Background(), badCfg, plainTarget.URL)
	if badRes.OK || badRes.Message != "代理认证失败" {
		t.Fatalf("expected auth failure message, got %+v", badRes)
	}

	okRes := TestConnectivity(context.Background(), cfg, plainTarget.URL)
	if !okRes.OK || !strings.HasPrefix(okRes.Message, "已连通 ") || !strings.HasSuffix(okRes.Message, "ms") {
		t.Fatalf("expected minimalist Chinese connected message, got %+v", okRes)
	}
}

func TestSOCKS5ProxyRemoteDNSAndTestConnectivity(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("socks5-remote-dns-ok"))
	}))
	defer targetSrv.Close()

	targetAddr := strings.TrimPrefix(targetSrv.URL, "http://")
	// Use a synthetic unresolvable hostname so the test proves remote DNS resolution happens inside SOCKS5!
	alias := map[string]string{
		"remote-only.invalid": targetAddr,
	}
	socksAddr, hits := startSOCKS5TestServer(t, "bob", "pass456", alias)
	host, port := parseHostPort(t, socksAddr)

	cfg := models.ProxyConfig{
		Type:     models.ProxySOCKS5,
		Host:     host,
		Port:     port,
		Username: "bob",
		Password: "pass456",
	}

	client := NewHTTPClient(cfg, 10*time.Second)
	resp, err := client.Get("http://remote-only.invalid/test")
	if err != nil {
		t.Fatalf("GET via SOCKS5 remote DNS failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "socks5-remote-dns-ok" {
		t.Fatalf("unexpected body %q", string(body))
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 SOCKS5 hit, got %d", hits.Load())
	}

	res := TestConnectivity(context.Background(), cfg, "http://remote-only.invalid/probe")
	if !res.OK || res.LatencyMs < 1 || !strings.HasPrefix(res.Message, "已连通 ") {
		t.Fatalf("unexpected TestConnectivity result: %+v", res)
	}

	unconfigured := TestConnectivity(context.Background(), models.ProxyConfig{Type: models.ProxyNone}, targetSrv.URL)
	if unconfigured.OK || unconfigured.Message != "代理未配置" {
		t.Fatalf("expected 代理未配置, got %+v", unconfigured)
	}
}
