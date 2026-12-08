package netproxy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"golang.org/x/net/proxy"
)

const (
	DefaultProbeURL  = "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh.sha256"
	FallbackProbeURL = "https://raw.githubusercontent.com/yellowdking/setip/ip-data/special/china.txt"

	defaultDialTimeout         = 12 * time.Second
	defaultTLSHandshakeTimeout = 12 * time.Second
)

func normalizeProxyConfig(cfg models.ProxyConfig) models.ProxyConfig {
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.Username = strings.TrimSpace(cfg.Username)
	pt := models.ProxyType(strings.ToLower(strings.TrimSpace(string(cfg.Type))))
	if cfg.Host == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return models.ProxyConfig{Type: models.ProxyNone}
	}
	switch pt {
	case models.ProxyHTTP, models.ProxySOCKS5:
		cfg.Type = pt
	default:
		return models.ProxyConfig{Type: models.ProxyNone}
	}
	return cfg
}

func newBaseDialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
}

func buildHTTPProxyURL(cfg models.ProxyConfig) *url.URL {
	u := &url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
	}
	if cfg.Username != "" || cfg.Password != "" {
		u.User = url.UserPassword(cfg.Username, cfg.Password)
	}
	return u
}

func basicProxyAuthHeader(username, password string) string {
	raw := username + ":" + password
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
}

// DialContext establishes a TCP network connection either directly or via the configured HTTP CONNECT / SOCKS5 proxy.
func DialContext(ctx context.Context, cfg models.ProxyConfig, network, addr string, timeout time.Duration) (net.Conn, error) {
	if network == "" {
		network = "tcp"
	}
	norm := normalizeProxyConfig(cfg)
	baseDialer := newBaseDialer(timeout)

	switch norm.Type {
	case models.ProxySOCKS5:
		var auth *proxy.Auth
		if norm.Username != "" || norm.Password != "" {
			auth = &proxy.Auth{
				User:     norm.Username,
				Password: norm.Password,
			}
		}
		proxyAddr := net.JoinHostPort(norm.Host, strconv.Itoa(norm.Port))
		dialer, err := proxy.SOCKS5("tcp", proxyAddr, auth, baseDialer)
		if err != nil {
			return nil, err
		}
		if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
			return ctxDialer.DialContext(ctx, network, addr)
		}
		type res struct {
			conn net.Conn
			err  error
		}
		ch := make(chan res, 1)
		go func() {
			c, dErr := dialer.Dial(network, addr)
			ch <- res{conn: c, err: dErr}
		}()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-ch:
			return r.conn, r.err
		}

	case models.ProxyHTTP:
		return dialHTTPConnect(ctx, baseDialer, norm, addr, timeout)

	default:
		return baseDialer.DialContext(ctx, network, addr)
	}
}

func dialHTTPConnect(ctx context.Context, baseDialer *net.Dialer, cfg models.ProxyConfig, targetAddr string, timeout time.Duration) (net.Conn, error) {
	proxyAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := baseDialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(defaultDialTimeout)
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(targetAddr)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(targetAddr)
	sb.WriteString("\r\n")
	if cfg.Username != "" || cfg.Password != "" {
		sb.WriteString("Proxy-Authorization: ")
		sb.WriteString(basicProxyAuthHeader(cfg.Username, cfg.Password))
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// Read HTTP response headers line by line without buffering extra bytes beyond \r\n\r\n.
	var hdrBuf []byte
	one := make([]byte, 1)
	for len(hdrBuf) < 16384 {
		n, rErr := conn.Read(one)
		if n > 0 {
			hdrBuf = append(hdrBuf, one[0])
			if len(hdrBuf) >= 4 &&
				hdrBuf[len(hdrBuf)-4] == '\r' &&
				hdrBuf[len(hdrBuf)-3] == '\n' &&
				hdrBuf[len(hdrBuf)-2] == '\r' &&
				hdrBuf[len(hdrBuf)-1] == '\n' {
				break
			}
		}
		if rErr != nil {
			_ = conn.Close()
			return nil, rErr
		}
	}
	_ = conn.SetDeadline(time.Time{})

	statusLine, _, _ := strings.Cut(string(hdrBuf), "\r\n")
	fields := strings.Fields(statusLine)
	if len(fields) < 2 {
		_ = conn.Close()
		return nil, errors.New("代理响应无效")
	}
	code, convErr := strconv.Atoi(fields[1])
	if convErr != nil || code < 200 || code >= 300 {
		_ = conn.Close()
		if code == http.StatusProxyAuthRequired {
			return nil, errors.New("代理认证失败")
		}
		return nil, fmt.Errorf("代理返回状态 %d", code)
	}
	return conn, nil
}

// NewTransport constructs an *http.Transport honoring cfg (direct, HTTP/CONNECT proxy, or SOCKS5 with remote DNS).
func NewTransport(cfg models.ProxyConfig, dialTimeout time.Duration) *http.Transport {
	norm := normalizeProxyConfig(cfg)
	baseDialer := newBaseDialer(dialTimeout)

	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	switch norm.Type {
	case models.ProxyHTTP:
		proxyURL := buildHTTPProxyURL(norm)
		tr.Proxy = http.ProxyURL(proxyURL)
		tr.DialContext = baseDialer.DialContext
		if norm.Username != "" || norm.Password != "" {
			hdr := make(http.Header, 1)
			hdr.Set("Proxy-Authorization", basicProxyAuthHeader(norm.Username, norm.Password))
			tr.ProxyConnectHeader = hdr
		}

	case models.ProxySOCKS5:
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return DialContext(ctx, norm, network, addr, dialTimeout)
		}

	default:
		tr.Proxy = nil
		tr.DialContext = baseDialer.DialContext
	}

	return tr
}

// NewHTTPClient returns an *http.Client configured with cfg and the given request timeout (0 = no client-level timeout, suitable for large streaming downloads).
func NewHTTPClient(cfg models.ProxyConfig, timeout time.Duration) *http.Client {
	dialTimeout := defaultDialTimeout
	if timeout > 0 && timeout < dialTimeout {
		dialTimeout = timeout
	}
	tr := NewTransport(cfg, dialTimeout)
	if timeout > 0 {
		tr.ResponseHeaderTimeout = timeout
	} else {
		tr.ResponseHeaderTimeout = 30 * time.Second
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

// TestConnectivity probes connectivity through the configured proxy (with minimalist Chinese status output).
func TestConnectivity(ctx context.Context, cfg models.ProxyConfig, probeURL string) models.ProxyTestResult {
	host := strings.TrimSpace(cfg.Host)
	pt := models.ProxyType(strings.ToLower(strings.TrimSpace(string(cfg.Type))))
	if pt == "" || pt == models.ProxyNone || host == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return models.ProxyTestResult{
			OK:      false,
			Message: "代理未配置",
		}
	}
	if pt != models.ProxyHTTP && pt != models.ProxySOCKS5 {
		return models.ProxyTestResult{
			OK:      false,
			Message: "代理类型无效",
		}
	}

	var urls []string
	trimmedProbe := strings.TrimSpace(probeURL)
	if trimmedProbe != "" {
		urls = []string{trimmedProbe}
	} else {
		urls = []string{DefaultProbeURL, FallbackProbeURL}
	}

	client := NewHTTPClient(cfg, 10*time.Second)
	var lastMsg string
	for _, targetURL := range urls {
		latency, status, err := probeOnce(ctx, client, targetURL)
		if err == nil && status >= 200 && status < 300 {
			if latency < 1 {
				latency = 1
			}
			return models.ProxyTestResult{
				OK:        true,
				LatencyMs: latency,
				Message:   fmt.Sprintf("已连通 %dms", latency),
			}
		}
		if status == http.StatusProxyAuthRequired {
			return models.ProxyTestResult{
				OK:      false,
				Message: "代理认证失败",
			}
		}
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || os.IsTimeoutLike(err) {
				lastMsg = "连接超时"
			} else if strings.Contains(strings.ToLower(err.Error()), "proxyauthenticationrequired") ||
				strings.Contains(strings.ToLower(err.Error()), "authentication") ||
				strings.Contains(err.Error(), "407") ||
				strings.Contains(err.Error(), "认证") {
				return models.ProxyTestResult{
					OK:      false,
					Message: "代理认证失败",
				}
			} else {
				lastMsg = "连接失败"
			}
		} else {
			lastMsg = fmt.Sprintf("响应异常 %d", status)
		}
	}
	if lastMsg == "" {
		lastMsg = "连接失败"
	}
	return models.ProxyTestResult{
		OK:      false,
		Message: lastMsg,
	}
}

func probeOnce(ctx context.Context, client *http.Client, targetURL string) (int64, int, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "GravitySSH/2.3.0")
	req.Header.Set("Range", "bytes=0-127")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	elapsed := time.Since(start).Milliseconds()

	code := resp.StatusCode
	if code == http.StatusPartialContent {
		code = http.StatusOK
	}
	return elapsed, code, nil
}

type timeoutErr interface {
	Timeout() bool
}

var os osTimeoutHelper

type osTimeoutHelper struct{}

func (osTimeoutHelper) IsTimeoutLike(err error) bool {
	var te timeoutErr
	return errors.As(err, &te) && te.Timeout()
}
