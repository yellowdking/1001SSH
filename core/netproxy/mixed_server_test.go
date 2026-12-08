package netproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
)

func startMixedProxyListener(
	t *testing.T,
	getCfg func() models.ProxyConfig,
	allowLoopback bool,
) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mixed proxy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var transferred atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = ServeMixedProxy(ctx, ln, getCfg, allowLoopback, nil, func(n int64) {
			transferred.Add(n)
		})
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		<-done
	})
	return ln.Addr().String(), &transferred
}

func TestMixedProxyPlainHTTPForwardConnectAndSOCKS5h(t *testing.T) {
	// 1. Plain HTTP target server (including 302 redirect test to verify proxy does NOT swallow redirects!)
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "http://"+r.Host+"/pkg.deb")
			w.WriteHeader(http.StatusFound)
		case "/pkg.deb":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("debian-binary-payload-v250"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer httpTarget.Close()

	// 2. HTTPS target server for HTTP CONNECT tunnel
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("https-connect-ok"))
	}))
	defer tlsTarget.Close()

	// Upstream SOCKS5 App Proxy with domain alias mapping "github-mirror.invalid" -> httpTarget
	httpTargetAddr := strings.TrimPrefix(httpTarget.URL, "http://")
	upstreamSOCKSAddr, upstreamHits := startSOCKS5TestServer(t, "proxyuser", "proxypass", map[string]string{
		"github-mirror.invalid": httpTargetAddr,
	})
	upHost, upPort := parseHostPort(t, upstreamSOCKSAddr)
	upstreamCfg := models.ProxyConfig{
		Type:     models.ProxySOCKS5,
		Host:     upHost,
		Port:     upPort,
		Username: "proxyuser",
		Password: "proxypass",
	}

	mixedAddr, bytesCount := startMixedProxyListener(t, func() models.ProxyConfig {
		return upstreamCfg
	}, true)
	mixedProxyURL, err := url.Parse("http://" + mixedAddr)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Plain HTTP Forward Proxy (GET http://... including non-followed 302 redirect)
	plainTr := &http.Transport{
		Proxy: http.ProxyURL(mixedProxyURL),
	}
	defer plainTr.CloseIdleConnections()

	noRedirectClient := &http.Client{
		Transport: plainTr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 10 * time.Second,
	}
	redirResp, err := noRedirectClient.Get(httpTarget.URL + "/redirect")
	if err != nil {
		t.Fatalf("plain HTTP redirect via mixed proxy failed: %v", err)
	}
	_ = redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 returned directly to client without internal redirect follow, got %d", redirResp.StatusCode)
	}

	followClient := &http.Client{
		Transport: plainTr,
		Timeout:   10 * time.Second,
	}
	debResp, err := followClient.Get(httpTarget.URL + "/redirect")
	if err != nil {
		t.Fatalf("plain HTTP follow GET via mixed proxy failed: %v", err)
	}
	debBody, _ := io.ReadAll(debResp.Body)
	_ = debResp.Body.Close()
	if string(debBody) != "debian-binary-payload-v250" {
		t.Fatalf("unexpected plain HTTP body %q", string(debBody))
	}

	// Case 2: HTTPS CONNECT tunnel over the exact same mixed proxy port!
	tlsTr := &http.Transport{
		Proxy:           http.ProxyURL(mixedProxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer tlsTr.CloseIdleConnections()
	httpsClient := &http.Client{Transport: tlsTr, Timeout: 10 * time.Second}
	tlsResp, err := httpsClient.Get(tlsTarget.URL + "/secure")
	if err != nil {
		t.Fatalf("HTTPS CONNECT via mixed proxy failed: %v", err)
	}
	tlsBody, _ := io.ReadAll(tlsResp.Body)
	_ = tlsResp.Body.Close()
	if string(tlsBody) != "https-connect-ok" {
		t.Fatalf("unexpected HTTPS CONNECT body %q", string(tlsBody))
	}

	// Case 3: SOCKS5h domain CONNECT (0x05, ATYP=0x03) over the exact same mixed proxy port!
	mHost, mPort := parseHostPort(t, mixedAddr)
	socksClient := NewHTTPClient(models.ProxyConfig{
		Type: models.ProxySOCKS5,
		Host: mHost,
		Port: mPort,
	}, 10*time.Second)
	socksResp, err := socksClient.Get("http://github-mirror.invalid/pkg.deb")
	if err != nil {
		t.Fatalf("SOCKS5h domain GET via mixed proxy failed: %v", err)
	}
	socksBody, _ := io.ReadAll(socksResp.Body)
	_ = socksResp.Body.Close()
	if string(socksBody) != "debian-binary-payload-v250" {
		t.Fatalf("unexpected SOCKS5h body %q", string(socksBody))
	}

	if upstreamHits.Load() < 3 {
		t.Fatalf("expected all 3 protocols routed through upstream App Proxy, got %d hits", upstreamHits.Load())
	}
	if bytesCount.Load() <= 0 {
		t.Fatalf("expected positive bytesTransferred accounting, got %d", bytesCount.Load())
	}
}

func TestMixedProxySecurityBlocksLoopbackAndLinkLocalWhenNotTest(t *testing.T) {
	secretLocalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("TOP-SECRET-LOCALHOST"))
	}))
	defer secretLocalSrv.Close()

	// allowLoopbackTargetForTest == false (production security posture!)
	mixedAddr, _ := startMixedProxyListener(t, func() models.ProxyConfig {
		return models.ProxyConfig{Type: models.ProxyNone}
	}, false)
	mixedProxyURL, _ := url.Parse("http://" + mixedAddr)

	// 1. ValidateRemoteProxyTarget unit checks
	blockedHosts := []string{
		"127.0.0.1",
		"127.0.1.99",
		"::1",
		"[::1]",
		"localhost",
		"sub.localhost",
		"0.0.0.0",
		"169.254.169.254",
		"fe80::1",
		"metadata.google.internal",
	}
	for _, bh := range blockedHosts {
		if err := ValidateRemoteProxyTarget(bh, false); !errors.Is(err, ErrBlockedProxyTarget) {
			t.Fatalf("expected %q to be blocked with ErrBlockedProxyTarget, got %v", bh, err)
		}
	}

	// 2. Plain HTTP forward proxy to 127.0.0.1, localhost, and 169.254.169.254 -> 403 Forbidden!
	tr := &http.Transport{Proxy: http.ProxyURL(mixedProxyURL)}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	for _, u := range []string{
		secretLocalSrv.URL + "/secret",
		strings.Replace(secretLocalSrv.URL, "127.0.0.1", "localhost", 1) + "/secret",
		"http://169.254.169.254/latest/meta-data/",
	} {
		resp, err := cli.Get(u)
		if err != nil {
			t.Fatalf("expected clean 403 HTTP response for %s, got err=%v", u, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || strings.Contains(string(body), "TOP-SECRET") {
			t.Fatalf("expected 403 Forbidden for %s, got status=%d body=%q", u, resp.StatusCode, string(body))
		}
	}

	// 3. HTTP CONNECT to 127.0.0.1 -> 403 Forbidden!
	cConn, err := net.DialTimeout("tcp", mixedAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	targetHP := strings.TrimPrefix(secretLocalSrv.URL, "http://")
	_, _ = io.WriteString(cConn, "CONNECT "+targetHP+" HTTP/1.1\r\nHost: "+targetHP+"\r\n\r\n")
	cResp, err := http.ReadResponse(bufio.NewReader(cConn), nil)
	_ = cConn.Close()
	if err != nil || cResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on HTTP CONNECT to 127.0.0.1, got resp=%+v err=%v", cResp, err)
	}

	// 4. SOCKS5h CONNECT to localhost / 169.254.169.254 -> REP=0x02 (Not Allowed)!
	for _, dom := range []string{"localhost", "127.0.0.1", "169.254.169.254"} {
		sConn, sErr := net.DialTimeout("tcp", mixedAddr, 5*time.Second)
		if sErr != nil {
			t.Fatal(sErr)
		}
		_, _ = sConn.Write([]byte{0x05, 0x01, 0x00})
		var greetAck [2]byte
		if _, rErr := io.ReadFull(sConn, greetAck[:]); rErr != nil || greetAck[1] != 0x00 {
			_ = sConn.Close()
			t.Fatalf("SOCKS5 greeting failed: %v", rErr)
		}
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))}
		req = append(req, []byte(dom)...)
		var portBytes [2]byte
		binary.BigEndian.PutUint16(portBytes[:], 80)
		req = append(req, portBytes[:]...)
		_, _ = sConn.Write(req)

		var rep [10]byte
		_, rErr := io.ReadFull(sConn, rep[:])
		_ = sConn.Close()
		if rErr != nil || rep[1] != socks5RepNotAllowed {
			t.Fatalf("expected SOCKS5 REP=0x02 (NotAllowed) for %s, got rep=%v err=%v", dom, rep, rErr)
		}
	}
}
