package sshclient

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

func buildSSHClientConfig(
	username string,
	authType models.AuthType,
	password string,
	sshKeyID string,
	resolver CredentialResolver,
	timeout time.Duration,
	targetAddr string,
) (*ssh.ClientConfig, error) {
	if strings.TrimSpace(username) == "" {
		username = "root"
	}

	var methods []ssh.AuthMethod
	wantKey := authType == models.AuthKey || authType == models.AuthBoth
	wantPass := authType == models.AuthPassword || authType == models.AuthBoth

	if wantKey && sshKeyID != "" {
		if resolver == nil {
			return nil, errors.New("无法加载 SSH 密钥：vault resolver 为空")
		}
		keyRec, err := resolver.GetSSHKeyInternal(sshKeyID)
		if err != nil {
			return nil, err
		}
		parsed, err := sshkey.ParsePrivateKey(keyRec.PrivateKeyPEM, keyRec.Passphrase)
		if err != nil {
			return nil, fmt.Errorf("解析已保存的 SSH 密钥 [%s] 失败: %w", keyRec.Name, err)
		}
		methods = append(methods, ssh.PublicKeys(parsed.Signer))
	}

	if wantPass && password != "" {
		pw := password
		methods = append(methods,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = pw
				}
				return answers, nil
			}),
		)
	}

	if len(methods) == 0 {
		return nil, errors.New("请配置密码或选择已保存的 SSH 密钥")
	}

	return &ssh.ClientConfig{
		User:              username,
		Auth:              methods,
		HostKeyCallback:   defaultTOFUHostKeyCallback(),
		HostKeyAlgorithms: defaultPreferredHostKeyAlgorithms(targetAddr),
		Timeout:           timeout,
	}, nil
}

const dialerFallbackDelay = 100 * time.Millisecond

func newNetDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:       timeout,
		KeepAlive:     30 * time.Second,
		FallbackDelay: dialerFallbackDelay,
	}
}

func dialDirect(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	return newNetDialer(timeout).DialContext(ctx, "tcp", addr)
}

func dialContextOverSSH(ctx context.Context, client *ssh.Client, addr string, timeout time.Duration) (net.Conn, error) {
	dialCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	return client.DialContext(dialCtx, "tcp", addr)
}

func dialViaProxy(ctx context.Context, p models.ProxyConfig, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if strings.TrimSpace(p.Host) == "" || p.Port <= 0 {
		return nil, errors.New("代理地址或端口配置无效")
	}
	proxyAddr := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))

	switch p.Type {
	case models.ProxySOCKS5:
		var auth *proxy.Auth
		if p.Username != "" || p.Password != "" {
			auth = &proxy.Auth{User: p.Username, Password: p.Password}
		}
		socksDialer, err := proxy.SOCKS5("tcp", proxyAddr, auth, newNetDialer(timeout))
		if err != nil {
			return nil, fmt.Errorf("初始化 SOCKS5 代理失败: %w", err)
		}
		dialCtx := ctx
		var cancel context.CancelFunc
		if timeout > 0 {
			dialCtx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		if ctxDialer, ok := socksDialer.(proxy.ContextDialer); ok {
			return ctxDialer.DialContext(dialCtx, "tcp", targetAddr)
		}
		return socksDialer.Dial("tcp", targetAddr)

	case models.ProxyHTTP:
		return dialHTTPConnect(ctx, proxyAddr, p.Username, p.Password, targetAddr, timeout)

	default:
		return dialDirect(ctx, targetAddr, timeout)
	}
}

func hasHTTPHeaderCtl(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func dialHTTPConnect(ctx context.Context, proxyAddr, username, password, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if hasHTTPHeaderCtl(proxyAddr) || hasHTTPHeaderCtl(targetAddr) {
		return nil, errors.New("代理或目标地址包含非法控制字符")
	}
	conn, err := dialDirect(ctx, proxyAddr, timeout)
	if err != nil {
		return nil, fmt.Errorf("无法连接 HTTP 代理 %s: %w", proxyAddr, err)
	}
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && (deadline.IsZero() || ctxDeadline.Before(deadline)) {
		deadline = ctxDeadline
	}
	if !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})

	reqBuf := make([]byte, 0, 128+len(targetAddr)*2)
	reqBuf = append(reqBuf, "CONNECT "...)
	reqBuf = append(reqBuf, targetAddr...)
	reqBuf = append(reqBuf, " HTTP/1.1\r\nHost: "...)
	reqBuf = append(reqBuf, targetAddr...)
	reqBuf = append(reqBuf, "\r\nProxy-Connection: Keep-Alive\r\n"...)
	if username != "" || password != "" {
		rawCred := make([]byte, 0, len(username)+1+len(password))
		rawCred = append(rawCred, username...)
		rawCred = append(rawCred, ':')
		rawCred = append(rawCred, password...)
		encLen := base64.StdEncoding.EncodedLen(len(rawCred))
		reqBuf = append(reqBuf, "Proxy-Authorization: Basic "...)
		b64Cred := make([]byte, encLen)
		base64.StdEncoding.Encode(b64Cred, rawCred)
		clear(rawCred)
		reqBuf = append(reqBuf, b64Cred...)
		clear(b64Cred)
		reqBuf = append(reqBuf, "\r\n"...)
	}
	reqBuf = append(reqBuf, "\r\n"...)

	_, writeErr := conn.Write(reqBuf)
	clear(reqBuf)
	if writeErr != nil {
		stopped := stopCancel()
		_ = conn.Close()
		if !stopped || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, context.Canceled
		}
		return nil, fmt.Errorf("发送 HTTP CONNECT 请求失败: %w", writeErr)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	stopped := stopCancel()
	if err != nil {
		_ = conn.Close()
		if !stopped || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, context.Canceled
		}
		return nil, fmt.Errorf("读取 HTTP 代理响应失败: %w", err)
	}
	_ = resp.Body.Close()

	if !stopped || ctx.Err() != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, context.Canceled
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("HTTP 代理拒绝连接: %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func upgradeSSHConn(ctx context.Context, conn net.Conn, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	copied := *cfg
	if len(copied.HostKeyAlgorithms) == 0 {
		copied.HostKeyAlgorithms = defaultPreferredHostKeyAlgorithms(addr)
	}
	effCfg := &copied

	var deadline time.Time
	if effCfg.Timeout > 0 {
		deadline = time.Now().Add(effCfg.Timeout)
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && (deadline.IsZero() || ctxDeadline.Before(deadline)) {
		deadline = ctxDeadline
	}

	hsCtx := ctx
	var cancel context.CancelFunc
	if !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
		hsCtx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	if origCB := effCfg.HostKeyCallback; origCB != nil {
		effCfg.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if err := hsCtx.Err(); err != nil {
				return err
			}
			return origCB(hostname, remote, key)
		}
	}

	stopCancel := context.AfterFunc(hsCtx, func() {
		_ = conn.Close()
	})

	type handshakeResult struct {
		c     ssh.Conn
		chans <-chan ssh.NewChannel
		reqs  <-chan *ssh.Request
		err   error
	}
	resCh := make(chan handshakeResult)
	aborted := make(chan struct{})
	go func() {
		c, chans, reqs, err := ssh.NewClientConn(conn, addr, effCfg)
		select {
		case resCh <- handshakeResult{c: c, chans: chans, reqs: reqs, err: err}:
		case <-aborted:
			if c != nil {
				_ = c.Close()
			}
		}
	}()

	select {
	case res := <-resCh:
		stopped := stopCancel()
		if res.err != nil {
			if !stopped || hsCtx.Err() != nil {
				if hsCtx.Err() != nil {
					return nil, hsCtx.Err()
				}
				return nil, context.Canceled
			}
			return nil, res.err
		}
		if !stopped || hsCtx.Err() != nil {
			_ = res.c.Close()
			if hsCtx.Err() != nil {
				return nil, hsCtx.Err()
			}
			return nil, context.Canceled
		}
		_ = conn.SetDeadline(time.Time{})
		return ssh.NewClient(res.c, res.chans, res.reqs), nil

	case <-hsCtx.Done():
		close(aborted)
		_ = stopCancel()
		go func() { _ = conn.Close() }()
		return nil, hsCtx.Err()
	}
}

func defaultPort(p int) int {
	if p <= 0 || p > 65535 {
		return 22
	}
	return p
}

func formatProxyBadge(p models.ProxyConfig) string {
	return fmt.Sprintf("%s(%s:%d)", strings.ToUpper(string(p.Type)), p.Host, p.Port)
}

func closeAll(clients []*ssh.Client) {
	for i := len(clients) - 1; i >= 0; i-- {
		if clients[i] != nil {
			_ = clients[i].Close()
		}
	}
}
