package testkit_test

import (
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/testkit"
)

func slicesContains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func TestOpsDrawerBatchExecBroadcastProbeAndTmux(t *testing.T) {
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
