package testkit_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/engine"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/testkit"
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

func TestV220TunnelsLocalRemoteDynamicAndAutoStart(t *testing.T) {
	eng := newEngine(t, "Tunnel-Host")
	mockSSH := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "tun-pw-1"})

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "gravity-tunnel-ok:%s", r.URL.Path)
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
	if string(body) != "gravity-tunnel-ok:/local-hit" {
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
	if string(sBody) != "gravity-tunnel-ok:/socks-ip" {
		t.Fatalf("unexpected socks5 body: %q", string(sBody))
	}
	domRaw, err := socks5DomainHTTPGet(fmt.Sprintf("127.0.0.1:%d", socksPort), "localhost", bPort, "/socks-domain")
	if err != nil || !strings.Contains(domRaw, "gravity-tunnel-ok:/socks-domain") {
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
	if string(rBody) != "gravity-tunnel-ok:/remote-hit" {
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

func TestV220OpsDrawerBatchExecBroadcastProbeAndTmux(t *testing.T) {
	eng := newEngine(t, "Ops-Console")
	m1 := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw-m1"})
	m2 := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw-m2"})
	m3 := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw-m3"})
	jump := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{User: "jumper", Password: "pw-jump"})

	var s1, s2, s3 models.ServerView
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Node-1", Group: "Cluster-A", Host: m1.Host, Port: m1.Port,
		Username: "root", AuthType: models.AuthPassword, Password: "pw-m1",
		TmuxAutoAttach: true, TmuxSessionName: "  prod;ops_01 ",
	}, &s1)
	if !s1.TmuxAutoAttach || s1.TmuxSessionName != "prodops_01" {
		t.Fatalf("expected sanitized tmuxSessionName prodops_01, got %+v", s1)
	}

	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Node-2", Group: "Cluster-A", Host: m2.Host, Port: m2.Port,
		Username: "root", AuthType: models.AuthPassword, Password: "pw-m2",
		JumpHost: models.JumpSaveReq{
			Mode: models.JumpCustom, Host: jump.Host, Port: jump.Port,
			Username: "jumper", AuthType: models.AuthPassword, Password: "pw-jump",
		},
	}, &s2)
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Node-3", Group: "Cluster-A", Host: m3.Host, Port: m3.Port,
		Username: "root", AuthType: models.AuthPassword, Password: "pw-m3",
	}, &s3)

	// 1) Latency Probe across direct, jump-host, and unreachable host
	deadPort := pickFreePort(t)
	var deadSrv models.ServerView
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Dead-Node", Group: "Offline", Host: "127.0.0.1", Port: deadPort,
		Username: "root", AuthType: models.AuthPassword, Password: "x",
	}, &deadSrv)

	var probes []models.ServerLatencyResult
	mustCall(t, eng, "probeServersLatency", map[string]any{"serverIds": []string{s1.ID, s2.ID, deadSrv.ID}}, &probes)
	if len(probes) != 3 || !probes[0].Reachable || !probes[1].Reachable || probes[2].Reachable {
		t.Fatalf("unexpected latency probe results: %+v", probes)
	}
	if jump.Forwards() < 1 {
		t.Fatalf("expected probeServersLatency for Node-2 to traverse JumpHost, forwards=%d", jump.Forwards())
	}

	// 2) Connect Node-1 with TmuxAutoAttach -> verify exact tmux command captured on PTY exec!
	var sess1, sess3 models.SessionInfo
	mustCall(t, eng, "connectServer", map[string]any{"serverId": s1.ID, "cols": 100, "rows": 30}, &sess1)
	waitTerminal(t, eng, "mock$")
	wantTmux := "if command -v tmux >/dev/null 2>&1; then exec tmux new-session -A -s 'prodops_01'; else exec \"${SHELL:-/bin/sh}\" -l; fi"
	sawTmux := false
	for _, cmd := range m1.ExecLog() {
		if cmd == wantTmux {
			sawTmux = true
			break
		}
	}
	if !sawTmux {
		t.Fatalf("expected PTY tmux exec %q, got %v", wantTmux, m1.ExecLog())
	}

	// 3) VPS Quick Ops Drawer (opsInspect, opsKillProcess, opsDockerAction, opsDockerLogs)
	var opsSnap models.OpsSnapshot
	mustCall(t, eng, "opsInspect", map[string]any{"sessionId": sess1.SessionID, "section": "all"}, &opsSnap)
	if !opsSnap.DockerAvailable || len(opsSnap.Ports) < 2 || len(opsSnap.Processes) < 2 || len(opsSnap.Containers) != 2 {
		t.Fatalf("unexpected opsInspect snapshot: %+v", opsSnap)
	}
	if len(opsSnap.Containers[0].ID) != 12 || opsSnap.Containers[0].Name != "web-nginx" {
		t.Fatalf("expected 12-char container ID for web-nginx, got %+v", opsSnap.Containers[0])
	}

	// Verify live container names cached by opsInspect flow into suggestCommands without extra SSH calls!
	var liveDockerSuggestions []models.CompletionItem
	mustCall(t, eng, "suggestCommands", map[string]any{
		"input":     "docker logs ",
		"serverId":  s1.ID,
		"sessionId": sess1.SessionID,
	}, &liveDockerSuggestions)
	if len(liveDockerSuggestions) == 0 || liveDockerSuggestions[0].InsertText != "docker logs web-nginx" {
		t.Fatalf("expected live container suggestion 'docker logs web-nginx' after opsInspect, got %+v", liveDockerSuggestions)
	}

	badKill := call(t, eng, "opsKillProcess", map[string]any{"sessionId": sess1.SessionID, "pid": 1, "force": true})
	if badKill.OK || badKill.ErrorCode != string(diag.ErrSSHOps) {
		t.Fatalf("expected pid=1 rejected with ERR_SSH_OPS, got %+v", badKill)
	}
	mustCall(t, eng, "opsKillProcess", map[string]any{"sessionId": sess1.SessionID, "pid": 2345, "force": false}, nil)

	badDocker := call(t, eng, "opsDockerAction", map[string]any{"sessionId": sess1.SessionID, "containerId": "bad;rm -rf /", "action": "restart"})
	if badDocker.OK || badDocker.ErrorCode != string(diag.ErrRPCArgs) {
		t.Fatalf("expected invalid containerId rejected, got %+v", badDocker)
	}
	mustCall(t, eng, "opsDockerAction", map[string]any{"sessionId": sess1.SessionID, "containerId": opsSnap.Containers[0].ID, "action": "restart"}, nil)

	var logs string
	mustCall(t, eng, "opsDockerLogs", map[string]any{"sessionId": sess1.SessionID, "containerId": opsSnap.Containers[0].ID, "tail": 50}, &logs)
	if !strings.Contains(logs, "nginx worker ready") {
		t.Fatalf("unexpected docker logs: %q", logs)
	}

	// 4) Batch Exec by Group ("Cluster-A" -> 3 servers) & non-zero exit code
	var batchRes []models.BatchExecResult
	mustCall(t, eng, "batchExecServers", models.BatchExecRequest{
		Group: "Cluster-A", Command: "echo cluster-ping", TimeoutSec: 10,
	}, &batchRes)
	if len(batchRes) != 3 {
		t.Fatalf("expected 3 batch results for Cluster-A, got %+v", batchRes)
	}
	for i, br := range batchRes {
		if !br.OK || br.ExitCode != 0 || !strings.Contains(br.Output, "cluster-ping@") {
			t.Fatalf("batch[%d] failed: %+v", i, br)
		}
	}

	var failBatch []models.BatchExecResult
	mustCall(t, eng, "batchExecServers", models.BatchExecRequest{
		ServerIDs: []string{s3.ID}, Command: "exit 42",
	}, &failBatch)
	if len(failBatch) != 1 || failBatch[0].OK || failBatch[0].ExitCode != 42 {
		t.Fatalf("expected exitCode=42 on failed batch command, got %+v", failBatch)
	}

	// 5) Terminal Broadcast across 2 active tabs + 1 closed tab
	mustCall(t, eng, "connectServer", map[string]any{"serverId": s3.ID, "cols": 80, "rows": 24}, &sess3)
	waitTerminal(t, eng, "mock$")
	var written int
	mustCall(t, eng, "broadcastTerminalInput", map[string]any{
		"sessionIds": []string{sess1.SessionID, "closed-tab-id", sess3.SessionID},
		"data":       "echo broadcast-ok\r",
	}, &written)
	if written != 2 {
		t.Fatalf("expected broadcast written=2, got %d", written)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if slicesContains(m1.ShellLog(), "echo broadcast-ok") && slicesContains(m3.ShellLog(), "echo broadcast-ok") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !slicesContains(m1.ShellLog(), "echo broadcast-ok") || !slicesContains(m3.ShellLog(), "echo broadcast-ok") {
		t.Fatalf("broadcast command missing on m1=%v or m3=%v", m1.ShellLog(), m3.ShellLog())
	}
}

func slicesContains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func TestV220CrossServerSFTPStreamingAndVaultTimeMachineSnapshots(t *testing.T) {
	dataDir := safeTempDir(t)
	eng := engine.NewEngine()
	key := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if res := eng.Init(engine.InitConfig{DataDir: dataDir, TempDir: safeTempDir(t), DeviceName: "Peer-Box", DeviceKeyHex: key}); !strings.Contains(res, `"ok":true`) {
		t.Fatalf("Init: %s", res)
	}
	t.Cleanup(eng.Shutdown)

	mock1 := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "sftp-pw-1"})
	mock2 := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "sftp-pw-2"})

	// Seed nested folder & 150 KiB binary payload on mock1
	srcAppDir := filepath.Join(mock1.Root, "release", "nested")
	if err := os.MkdirAll(srcAppDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgBytes := []byte("env: production\nport: 8443\n")
	binBytes := bytes.Repeat([]byte("GRAVITY-STREAM-64K-"), 8192) // ~155 KiB
	if err := os.WriteFile(filepath.Join(mock1.Root, "release", "app.yaml"), cfgBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcAppDir, "payload.bin"), binBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	var srv1, srv2 models.ServerView
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Source-S1", Host: mock1.Host, Port: mock1.Port,
		Username: "root", AuthType: models.AuthPassword, Password: "sftp-pw-1",
	}, &srv1)
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "Dest-S2", Host: mock2.Host, Port: mock2.Port,
		Username: "root", AuthType: models.AuthPassword, Password: "sftp-pw-2",
	}, &srv2)

	var sess1 models.SessionInfo
	mustCall(t, eng, "connectServer", map[string]any{"serverId": srv1.ID, "cols": 80, "rows": 24}, &sess1)
	waitTerminal(t, eng, "mock$")
	retryCall(t, eng, "sftpList", map[string]any{"sessionId": sess1.SessionID, "remotePath": "/"})

	// Self-overwrite protection must reject copying /release onto / on the same server
	selfCopy := call(t, eng, "sftpTransferToServer", models.SFTPPeerTransferRequest{
		SrcSessionID: sess1.SessionID, SrcPaths: []string{"/release"},
		DstServerID: srv1.ID, DstDir: "/",
	})
	if selfCopy.OK {
		t.Fatal("expected self-overwrite peer SFTP transfer to be rejected")
	}

	// Stream /release recursively from mock1 -> mock2:/deploy (dialing mock2 on-demand!)
	var xferRes models.SFTPPeerTransferResult
	mustCall(t, eng, "sftpTransferToServer", models.SFTPPeerTransferRequest{
		SrcSessionID: sess1.SessionID,
		SrcPaths:     []string{"/release"},
		DstServerID:  srv2.ID,
		DstDir:       "/deploy",
	}, &xferRes)
	if xferRes.FilesTransferred != 2 || xferRes.BytesTransferred != int64(len(cfgBytes)+len(binBytes)) {
		t.Fatalf("unexpected peer SFTP transfer result: %+v", xferRes)
	}

	gotCfg, err := os.ReadFile(filepath.Join(mock2.Root, "deploy", "release", "app.yaml"))
	if err != nil || !bytes.Equal(gotCfg, cfgBytes) {
		t.Fatalf("transferred app.yaml mismatch: err=%v", err)
	}
	gotBin, err := os.ReadFile(filepath.Join(mock2.Root, "deploy", "release", "nested", "payload.bin"))
	if err != nil || !bytes.Equal(gotBin, binBytes) {
		t.Fatalf("transferred payload.bin mismatch: err=%v len=%d", err, len(gotBin))
	}

	// Verify sftp:progress with Direction == "peer" was emitted
	evRaw := eng.WaitEvents(50, 128)
	if !strings.Contains(evRaw, `"sftp:progress"`) || !strings.Contains(evRaw, `"peer"`) {
		t.Fatalf("expected sftp:progress event with direction=peer, got %s", evRaw)
	}
	mustCall(t, eng, "disconnectSession", map[string]any{"sessionId": sess1.SessionID}, nil)

	// Feature 7: Vault Time-Machine Encrypted Snapshots via JSON-RPC
	// Deleting srv2 must automatically capture a pre-delete encrypted GSV2 snapshot containing BOTH srv1 & srv2!
	mustCall(t, eng, "deleteServer", map[string]any{"id": srv2.ID}, nil)
	var afterDel []models.ServerView
	mustCall(t, eng, "listServers", nil, &afterDel)
	if len(afterDel) != 1 {
		t.Fatalf("expected 1 server after deleteServer, got %d", len(afterDel))
	}

	var snaps []models.VaultSnapshotInfo
	mustCall(t, eng, "listVaultSnapshots", nil, &snaps)
	if len(snaps) == 0 || snaps[0].ServerCount != 2 {
		t.Fatalf("expected auto snapshot with ServerCount=2 before deleteServer, got %+v", snaps)
	}
	targetSnapID := snaps[0].ID

	// Manual snapshot + deleteVaultSnapshot
	var manualSnap models.VaultSnapshotInfo
	mustCall(t, eng, "createVaultSnapshot", map[string]any{"reason": "手动巡检快照"}, &manualSnap)
	mustCall(t, eng, "deleteVaultSnapshot", map[string]any{"id": manualSnap.ID}, nil)

	// Restore targetSnapID -> brings back Dest-S2 & records snapshot-restore in diag!
	var restoredSnap models.VaultSnapshotInfo
	mustCall(t, eng, "restoreVaultSnapshot", map[string]any{"id": targetSnapID}, &restoredSnap)

	var restoredServers []models.ServerView
	mustCall(t, eng, "listServers", nil, &restoredServers)
	if len(restoredServers) != 2 {
		t.Fatalf("expected 2 servers restored from snapshot, got %+v", restoredServers)
	}
	var diagText string
	mustCall(t, eng, "exportDiagnostics", map[string]any{"limit": 100}, &diagText)
	if !strings.Contains(diagText, "snapshot-restore") {
		t.Fatalf("expected snapshot-restore in diagnostics:\n%s", diagText)
	}
	if strings.Contains(diagText, "sftp-pw-1") || strings.Contains(diagText, "sftp-pw-2") {
		t.Fatalf("CRITICAL: diagnostics leaked server password:\n%s", diagText)
	}
}
