package webdavsync

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/netproxy"
)

const (
	defaultArchiveFileName = "1001ssh-vault.gsvw"
	defaultRequestTimeout  = 20 * time.Second
	maxDownloadBytes       = 64 << 20 // 64 MiB
)

// ResolveTargetURLs normalizes a user-provided WebDAV directory or .gsvw file URL
// into a directory URL (trailing slash) and an archive file URL.
func ResolveTargetURLs(rawURL string) (dirURL, fileURL string, err error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", "", errors.New("请输入 WebDAV 地址")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", "", errors.New("WebDAV 地址格式无效")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", "", errors.New("WebDAV 地址格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", errors.New("WebDAV 地址需使用 http 或 https")
	}
	u.Scheme = scheme
	u.RawQuery = ""
	u.Fragment = ""

	p := u.Path
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}

	if strings.HasSuffix(strings.ToLower(p), ".gsvw") {
		fileU := *u
		fileU.Path = p
		dirP := path.Dir(p)
		if !strings.HasSuffix(dirP, "/") {
			dirP += "/"
		}
		dirU := *u
		dirU.Path = dirP
		return dirU.String(), fileU.String(), nil
	}

	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	dirU := *u
	dirU.Path = p
	fileU := *u
	fileU.Path = p + defaultArchiveFileName
	return dirU.String(), fileU.String(), nil
}

func isDirectLANHost(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(strings.ToLower(h), "[]")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
	}
	return false
}

func newHTTPClient(targetHost string, proxyCfg models.ProxyConfig, insecureTLS bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	effectiveProxy := proxyCfg
	if isDirectLANHost(targetHost) {
		effectiveProxy = models.ProxyConfig{Type: models.ProxyNone}
	}
	tr := netproxy.NewTransport(effectiveProxy, 10*time.Second)
	tr.ResponseHeaderTimeout = timeout
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureTLS, //nolint:gosec // user-controlled toggle for LAN self-signed NAS certificates
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("重定向次数过多")
			}
			// Preserve Authorization header only on same-host redirects (e.g. /dir -> /dir/ or http -> https).
			if len(via) > 0 && strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				if auth := via[0].Header.Get("Authorization"); auth != "" && req.Header.Get("Authorization") == "" {
					req.Header.Set("Authorization", auth)
				}
			}
			return nil
		},
	}
}

func applyBasicAuth(req *http.Request, cfg models.WebDAVSyncConfig) {
	if cfg.Username != "" || cfg.Password != "" {
		req.SetBasicAuth(cfg.Username, cfg.Password)
	}
	req.Header.Set("User-Agent", "1001SSH-WebDAV/1.0")
}

func classifyNetworkError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "连接超时"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "连接超时"
	}
	var certErr x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &hostErr) || errors.As(err, &invalidErr) {
		return "证书校验失败"
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "x509:") || strings.Contains(low, "certificate") || strings.Contains(low, "tls:") {
		return "证书校验失败"
	}
	if strings.Contains(low, "timeout") || strings.Contains(low, "deadline") {
		return "连接超时"
	}
	return "连接失败"
}

func classifyHTTPStatus(code int) string {
	switch code {
	case http.StatusUnauthorized:
		return "认证失败"
	case http.StatusForbidden:
		return "无访问权限"
	case http.StatusNotFound:
		return "路径不存在"
	case http.StatusInsufficientStorage:
		return "存储空间不足"
	default:
		return fmt.Sprintf("响应异常 %d", code)
	}
}

func doPropfind(ctx context.Context, client *http.Client, targetURL string, cfg models.WebDAVSyncConfig) (int, int64, error) {
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", targetURL, nil)
	if err != nil {
		return 0, 0, err
	}
	applyBasicAuth(req, cfg)
	req.Header.Set("Depth", "0")

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return 0, elapsed, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, elapsed, nil
}

// RemoteFileExists reports whether the target archive file already exists on the WebDAV server.
func RemoteFileExists(ctx context.Context, cfg models.WebDAVSyncConfig, proxyCfg models.ProxyConfig) (bool, error) {
	_, fileURL, err := ResolveTargetURLs(cfg.URL)
	if err != nil {
		return false, err
	}
	u, _ := url.Parse(fileURL)
	client := newHTTPClient(u.Host, proxyCfg, cfg.InsecureSkipVerify, 12*time.Second)
	return remoteFileExistsWithClient(ctx, client, fileURL, cfg)
}

func remoteFileExistsWithClient(ctx context.Context, client *http.Client, fileURL string, cfg models.WebDAVSyncConfig) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, fileURL, nil)
	if err != nil {
		return false, err
	}
	applyBasicAuth(req, cfg)

	resp, err := client.Do(req)
	if err != nil {
		return false, errors.New(classifyNetworkError(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	case http.StatusMethodNotAllowed, http.StatusNotImplemented:
		code, _, pErr := doPropfind(ctx, client, fileURL, cfg)
		if pErr != nil {
			return false, errors.New(classifyNetworkError(pErr))
		}
		if code == http.StatusOK || code == http.StatusMultiStatus {
			return true, nil
		}
		if code == http.StatusNotFound {
			return false, nil
		}
		return false, errors.New(classifyHTTPStatus(code))
	default:
		return false, errors.New(classifyHTTPStatus(resp.StatusCode))
	}
}

// Probe verifies connectivity and credentials against the configured WebDAV endpoint
// and checks whether a remote archive already exists.
func Probe(ctx context.Context, cfg models.WebDAVSyncConfig, proxyCfg models.ProxyConfig) models.WebDAVTestResult {
	dirURL, fileURL, err := ResolveTargetURLs(cfg.URL)
	if err != nil {
		return models.WebDAVTestResult{OK: false, Message: err.Error()}
	}
	u, _ := url.Parse(dirURL)
	client := newHTTPClient(u.Host, proxyCfg, cfg.InsecureSkipVerify, 12*time.Second)

	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	code, latency, err := doPropfind(reqCtx, client, dirURL, cfg)
	if err != nil {
		return models.WebDAVTestResult{OK: false, Message: classifyNetworkError(err)}
	}
	if code == http.StatusMethodNotAllowed || code == http.StatusNotImplemented {
		// Some simple WebDAV endpoints respond 200 to OPTIONS/GET on directory instead of PROPFIND.
		req, rErr := http.NewRequestWithContext(reqCtx, http.MethodOptions, dirURL, nil)
		if rErr == nil {
			applyBasicAuth(req, cfg)
			start := time.Now()
			resp, oErr := client.Do(req)
			if oErr == nil {
				latency = time.Since(start).Milliseconds()
				code = resp.StatusCode
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
				_ = resp.Body.Close()
			}
		}
	}

	// If the target subfolder does not exist yet (404), check parent folder so testing
	// succeeds before the first upload creates the subfolder via MKCOL.
	if code == http.StatusNotFound {
		parentU := *u
		trimmed := strings.TrimSuffix(parentU.Path, "/")
		parentPath := path.Dir(trimmed)
		if parentPath != "" && parentPath != "." && parentPath != trimmed {
			if !strings.HasSuffix(parentPath, "/") {
				parentPath += "/"
			}
			parentU.Path = parentPath
			pCode, pLatency, pErr := doPropfind(reqCtx, client, parentU.String(), cfg)
			if pErr == nil && (pCode == http.StatusOK || pCode == http.StatusMultiStatus) {
				if pLatency < 1 {
					pLatency = 1
				}
				return models.WebDAVTestResult{
					OK:           true,
					LatencyMs:    pLatency,
					RemoteExists: false,
					Message:      fmt.Sprintf("已连通 %dms", pLatency),
				}
			}
		}
	}

	if code == http.StatusOK || code == http.StatusMultiStatus || code == http.StatusNoContent {
		if latency < 1 {
			latency = 1
		}
		exists, _ := remoteFileExistsWithClient(reqCtx, client, fileURL, cfg)
		return models.WebDAVTestResult{
			OK:           true,
			LatencyMs:    latency,
			RemoteExists: exists,
			Message:      fmt.Sprintf("已连通 %dms", latency),
		}
	}
	return models.WebDAVTestResult{OK: false, Message: classifyHTTPStatus(code)}
}

func ensureRemoteDir(ctx context.Context, client *http.Client, dirURL string, cfg models.WebDAVSyncConfig) error {
	code, _, err := doPropfind(ctx, client, dirURL, cfg)
	if err != nil {
		return errors.New(classifyNetworkError(err))
	}
	if code == http.StatusOK || code == http.StatusMultiStatus {
		return nil
	}
	if code != http.StatusNotFound {
		if code == http.StatusUnauthorized || code == http.StatusForbidden {
			return errors.New(classifyHTTPStatus(code))
		}
		return nil
	}

	u, err := url.Parse(dirURL)
	if err != nil {
		return errors.New("WebDAV 地址格式无效")
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	curPath := ""
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		curPath += "/" + seg
		segU := *u
		segU.Path = curPath + "/"

		sc, _, pErr := doPropfind(ctx, client, segU.String(), cfg)
		if pErr == nil && (sc == http.StatusOK || sc == http.StatusMultiStatus) {
			continue
		}

		req, rErr := http.NewRequestWithContext(ctx, "MKCOL", segU.String(), nil)
		if rErr != nil {
			return rErr
		}
		applyBasicAuth(req, cfg)
		resp, mErr := client.Do(req)
		if mErr != nil {
			return errors.New(classifyNetworkError(mErr))
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		status := resp.StatusCode
		_ = resp.Body.Close()

		// 201 Created / 200 / 204 / 405 (already exists) are all acceptable.
		if status == http.StatusCreated || status == http.StatusOK || status == http.StatusNoContent || status == http.StatusMethodNotAllowed {
			continue
		}
		return errors.New(classifyHTTPStatus(status))
	}
	return nil
}

func putBytes(ctx context.Context, client *http.Client, targetURL string, cfg models.WebDAVSyncConfig, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	applyBasicAuth(req, cfg)

	resp, err := client.Do(req)
	if err != nil {
		return errors.New(classifyNetworkError(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return errors.New(classifyHTTPStatus(resp.StatusCode))
}

// UploadAtomic writes data to a unique per-upload temp object and atomically commits it via WebDAV MOVE
// (falling back cleanly to direct PUT if a reverse proxy disallows MOVE).
func UploadAtomic(ctx context.Context, cfg models.WebDAVSyncConfig, proxyCfg models.ProxyConfig, data []byte) error {
	dirURL, fileURL, err := ResolveTargetURLs(cfg.URL)
	if err != nil {
		return err
	}
	u, _ := url.Parse(fileURL)
	client := newHTTPClient(u.Host, proxyCfg, cfg.InsecureSkipVerify, defaultRequestTimeout)

	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	if err := ensureRemoteDir(reqCtx, client, dirURL, cfg); err != nil {
		return err
	}

	var randBytes [8]byte
	_, _ = rand.Read(randBytes[:])
	tmpURL := fmt.Sprintf("%s.tmp.%x", fileURL, randBytes)
	cleanupTmp := func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		if delReq, dErr := http.NewRequestWithContext(cleanCtx, http.MethodDelete, tmpURL, nil); dErr == nil {
			applyBasicAuth(delReq, cfg)
			if delResp, dDoErr := client.Do(delReq); dDoErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(delResp.Body, 512))
				_ = delResp.Body.Close()
			}
		}
	}

	if err := putBytes(reqCtx, client, tmpURL, cfg, data); err != nil {
		return err
	}

	moveReq, err := http.NewRequestWithContext(reqCtx, "MOVE", tmpURL, nil)
	if err != nil {
		cleanupTmp()
		return err
	}
	applyBasicAuth(moveReq, cfg)
	moveReq.Header.Set("Destination", fileURL)
	moveReq.Header.Set("Overwrite", "T")

	resp, err := client.Do(moveReq)
	if err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
		code := resp.StatusCode
		_ = resp.Body.Close()
		if code == http.StatusOK || code == http.StatusCreated || code == http.StatusNoContent {
			return nil
		}
		if code != http.StatusMethodNotAllowed && code != http.StatusNotImplemented && code != http.StatusBadGateway && code != http.StatusBadRequest {
			cleanupTmp()
			return errors.New(classifyHTTPStatus(code))
		}
	}

	// Fallback when a reverse proxy in front of WebDAV rejects MOVE or rewrites Destination scheme.
	if err := putBytes(reqCtx, client, fileURL, cfg, data); err != nil {
		cleanupTmp()
		return err
	}
	cleanupTmp()
	return nil
}

// Download fetches the encrypted archive bytes from the WebDAV server.
func Download(ctx context.Context, cfg models.WebDAVSyncConfig, proxyCfg models.ProxyConfig) ([]byte, error) {
	_, fileURL, err := ResolveTargetURLs(cfg.URL)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(fileURL)
	client := newHTTPClient(u.Host, proxyCfg, cfg.InsecureSkipVerify, defaultRequestTimeout)

	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fileURL, nil)
	if err != nil {
		return nil, err
	}
	applyBasicAuth(req, cfg)

	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New(classifyNetworkError(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("云端暂无备份")
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
		return nil, errors.New(classifyHTTPStatus(resp.StatusCode))
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes+1))
	if err != nil {
		return nil, errors.New(classifyNetworkError(err))
	}
	if len(raw) > maxDownloadBytes {
		return nil, errors.New("云端备份文件过大")
	}
	return raw, nil
}
