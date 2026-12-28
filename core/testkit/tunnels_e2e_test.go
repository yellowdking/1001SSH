package testkit_test

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/testkit"
	"golang.org/x/net/proxy"
)

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func safeTempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Cleanup(func() {
		for range 30 {
			if os.RemoveAll(d) == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return d
}

func socks5DomainHTTPGet(addr, targetHost string, targetPort int, reqPath string) (string, error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return "", err
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(conn, greetResp[:]); err != nil || greetResp != [2]byte{0x05, 0x00} {
		return "", fmt.Errorf("bad socks5 greeting: %v %v", greetResp, err)
	}
	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(targetHost)))
	req = append(req, targetHost...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(targetPort))
	if _, err := conn.Write(append(req, portBytes[:]...)); err != nil {
		return "", err
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[0] != 0x05 || rep[1] != 0x00 {
		return "", fmt.Errorf("socks5 connect failed: %v %v", rep, err)
	}
	httpReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", reqPath, targetHost, targetPort)
	if _, err := conn.Write([]byte(httpReq)); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(conn)
	return string(raw), err
}

func TestTunnelsLocalRemoteDynamicAndAutoStart(t *testing.T) {
	eng := newEngine(t, "Tunnel-Host")
	mockSSH := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "tun-pw-1"})

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "1001ssh-tunnel-ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	u, _ := url.Parse(backend.URL)
	bHost, bPortStr, _ := net.SplitHostPort(u.Host)
	bPort, _ := strconv.Atoi(bPortStr)

	var srv models.ServerView
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Tunnel-VPS", Host: mockSSH.Host, Port: mockSSH.Port,
		Username: "root", AuthType: models.AuthPassword, Password: "tun-pw-1",
	}, &srv)

	// Invalid tunnel rejected by Schema Registry
	bad := call(t, eng, "saveTunnel", models.TunnelRule{ServerID: srv.ID, Mode: "invalid", ListenPort: 99999})
	if bad.OK || bad.ErrorCode != string(diag.ErrSchemaInvalid) {
		t.Fatalf("expected ERR_SCHEMA_INVALID, got %+v", bad)
	}

	// 1) Local (-L) forwarding without open terminal tab (dedicated SSH transport)
	localPort := pickFreePort(t)
	var localRule models.TunnelView
	mustCall(t, eng, "saveTunnel", models.TunnelRule{
		ServerID: srv.ID, Name: "Web-L", Mode: "local", BindHost: "127.0.0.1",
		ListenPort: localPort, TargetHost: bHost, TargetPort: bPort,
	}, &localRule)
	mustCall(t, eng, "startTunnel", map[string]any{"id": localRule.ID}, &localRule)
	if localRule.Status != "running" {
		t.Fatalf("expected local tunnel running, got %+v", localRule)
	}
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/local-hit", localPort))
	if err != nil {
		t.Fatalf("local tunnel HTTP GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "1001ssh-tunnel-ok:/local-hit" {
		t.Fatalf("unexpected local tunnel body: %q", string(body))
	}

	// 2) Dynamic (-D) SOCKS5 forwarding (both x/net/proxy IPv4 and ATYP=0x03 domain name)
	socksPort := pickFreePort(t)
	var dynRule models.TunnelView
	mustCall(t, eng, "saveTunnel", models.TunnelRule{
		ServerID: srv.ID, Mode: "dynamic", ListenPort: socksPort,
	}, &dynRule)
	mustCall(t, eng, "startTunnel", map[string]any{"id": dynRule.ID}, &dynRule)

	socksDialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	httpCli := &http.Client{Transport: &http.Transport{Dial: socksDialer.Dial}, Timeout: 5 * time.Second}
	sResp, err := httpCli.Get(backend.URL + "/socks-ip")
	if err != nil {
		t.Fatalf("socks5 HTTP GET: %v", err)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	_ = sResp.Body.Close()
	if string(sBody) != "1001ssh-tunnel-ok:/socks-ip" {
		t.Fatalf("unexpected socks5 body: %q", string(sBody))
	}
	domRaw, err := socks5DomainHTTPGet(fmt.Sprintf("127.0.0.1:%d", socksPort), "localhost", bPort, "/socks-domain")
	if err != nil || !strings.Contains(domRaw, "1001ssh-tunnel-ok:/socks-domain") {
		t.Fatalf("socks5 domain-ATYP GET failed: err=%v resp=%q", err, domRaw)
	}

	// 3) Remote (-R) forwarding (tcpip-forward + forwarded-tcpip)
	remotePort := pickFreePort(t)
	var remRule models.TunnelView
	mustCall(t, eng, "saveTunnel", models.TunnelRule{
		ServerID: srv.ID, Mode: "remote", BindHost: "127.0.0.1",
		ListenPort: remotePort, TargetHost: bHost, TargetPort: bPort,
	}, &remRule)
	mustCall(t, eng, "startTunnel", map[string]any{"id": remRule.ID}, &remRule)

	rResp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/remote-hit", remotePort))
	if err != nil {
		t.Fatalf("remote tunnel HTTP GET: %v", err)
	}
	rBody, _ := io.ReadAll(rResp.Body)
	_ = rResp.Body.Close()
	if string(rBody) != "1001ssh-tunnel-ok:/remote-hit" {
		t.Fatalf("unexpected remote tunnel body: %q", string(rBody))
	}

	// Verify byte counters & stop/delete (poll briefly for remote io.Copy goroutine to flush atomic counters)
	var list []models.TunnelView
	deadline := time.Now().Add(2 * time.Second)
	for {
		mustCall(t, eng, "listTunnels", map[string]any{"serverId": srv.ID}, &list)
		if len(list) != 3 {
			t.Fatalf("expected 3 tunnels, got %d", len(list))
		}
		allReady := true
		for _, tv := range list {
			if tv.Status != "running" || tv.BytesTx <= 0 || tv.BytesRx <= 0 {
				allReady = false
				break
			}
		}
		if allReady || time.Now().After(deadline) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	for _, tv := range list {
		if tv.Status != "running" || tv.BytesTx <= 0 || tv.BytesRx <= 0 {
			t.Fatalf("expected running tunnel with non-zero bytes, got %+v", tv)
		}
	}
	mustCall(t, eng, "stopTunnel", map[string]any{"id": localRule.ID}, nil)
	mustCall(t, eng, "deleteTunnel", map[string]any{"id": remRule.ID}, nil)
	mustCall(t, eng, "stopTunnel", map[string]any{"id": dynRule.ID}, nil)

	// 4) AutoStart on connectServer
	autoPort := pickFreePort(t)
	var autoRule models.TunnelView
	mustCall(t, eng, "saveTunnel", models.TunnelRule{
		ServerID: srv.ID, Mode: "local", ListenPort: autoPort,
		TargetHost: bHost, TargetPort: bPort, AutoStart: true,
	}, &autoRule)

	var sess models.SessionInfo
	mustCall(t, eng, "connectServer", map[string]any{"serverId": srv.ID, "cols": 80, "rows": 24}, &sess)
	waitTerminal(t, eng, "mock$")

	autoStarted := false
	for i := 0; i < 40; i++ {
		mustCall(t, eng, "listTunnels", map[string]any{"serverId": srv.ID}, &list)
		for _, tv := range list {
			if tv.ID == autoRule.ID && tv.Status == "running" {
				autoStarted = true
				break
			}
		}
		if autoStarted {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !autoStarted {
		t.Fatalf("expected autoStart tunnel to become running after connectServer, got %+v", list)
	}
}
