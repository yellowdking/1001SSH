package testkit_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/engine"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/schema"
	"github.com/yellowdking/GravitySSH/core/testkit"
)

type rpcResp struct {
	OK        bool            `json:"ok"`
	Data      json.RawMessage `json:"data"`
	Error     string          `json:"error"`
	ErrorCode string          `json:"errorCode"`
}

func call(t *testing.T, e *engine.Engine, method string, payload any) rpcResp {
	t.Helper()
	raw := "{}"
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw = string(b)
	}
	var r rpcResp
	if err := json.Unmarshal([]byte(e.CallJSON(method, raw)), &r); err != nil {
		t.Fatalf("%s: bad response: %v", method, err)
	}
	return r
}

func mustCall(t *testing.T, e *engine.Engine, method string, payload any, out any) {
	t.Helper()
	r := call(t, e, method, payload)
	if !r.OK {
		t.Fatalf("%s failed: %s (%s)", method, r.Error, r.ErrorCode)
	}
	if out != nil {
		if err := json.Unmarshal(r.Data, out); err != nil {
			t.Fatalf("%s decode: %v (%s)", method, err, r.Data)
		}
	}
}

// retryCall waits for async session readiness (SFTP comes up after connect).
func retryCall(t *testing.T, e *engine.Engine, method string, payload any) {
	t.Helper()
	var r rpcResp
	for i := 0; i < 100; i++ {
		if r = call(t, e, method, payload); r.OK {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s never succeeded: %s (%s)", method, r.Error, r.ErrorCode)
}

func newEngine(t *testing.T, name string) *engine.Engine {
	t.Helper()
	e := engine.NewEngine()
	key := hex.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	res := e.Init(engine.InitConfig{DataDir: t.TempDir(), TempDir: t.TempDir(), DeviceName: name, AppVersion: "9.9.9", DeviceKeyHex: key})
	if !strings.Contains(res, `"ok":true`) {
		t.Fatalf("Init: %s", res)
	}
	t.Cleanup(e.Shutdown)
	return e
}

// waitTerminal drains events until the decoded terminal output contains want.
func waitTerminal(t *testing.T, e *engine.Engine, want string) string {
	t.Helper()
	var acc strings.Builder
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var evs []struct {
			Type    string `json:"type"`
			DataB64 string `json:"dataB64"`
		}
		_ = json.Unmarshal([]byte(e.WaitEvents(300, 64)), &evs)
		for _, ev := range evs {
			if ev.Type == "terminal:data" {
				b, _ := base64.StdEncoding.DecodeString(ev.DataB64)
				acc.Write(b)
			}
		}
		if strings.Contains(acc.String(), want) {
			return acc.String()
		}
	}
	t.Fatalf("terminal never showed %q; got %q", want, acc.String())
	return ""
}

func TestEngineEndToEnd(t *testing.T) {
	eng := newEngine(t, "Win-A")
	if st := call(t, eng, "getVaultLockState", nil); !st.OK {
		t.Fatalf("lock state: %+v", st)
	}

	// Schema validation.
	bad := call(t, eng, "saveServer", models.ServerSaveRequest{Host: "x", Port: 70000})
	if bad.OK || bad.ErrorCode != string(diag.ErrSchemaInvalid) {
		t.Fatalf("expected ERR_SCHEMA_INVALID, got %+v", bad)
	}
	if r := call(t, eng, "noSuchMethod", nil); r.OK || r.ErrorCode != string(diag.ErrRPCUnknown) {
		t.Fatalf("unknown method: %+v", r)
	}
	var schemas []schema.EntitySchema
	mustCall(t, eng, "getSchemas", nil, &schemas)
	if len(schemas) < 5 {
		t.Fatalf("schemas: %d", len(schemas))
	}

	// Mock SSH topology: client -> jump -> target.
	const secretPw = "S3cretPw!9"
	target := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: secretPw})
	jump := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{User: "jumper", Password: "jump-pw-77"})

	var direct, viaJump models.ServerView
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{Name: "direct", Host: target.Host, Port: target.Port, Username: "root", AuthType: models.AuthPassword, Password: secretPw}, &direct)
	mustCall(t, eng, "saveServer", models.ServerSaveRequest{
		Name: "jumped", Host: target.Host, Port: target.Port, Username: "root", AuthType: models.AuthPassword, Password: secretPw,
		JumpHost: models.JumpSaveReq{Mode: models.JumpCustom, Host: jump.Host, Port: jump.Port, Username: "jumper", AuthType: models.AuthPassword, Password: "jump-pw-77"},
	}, &viaJump)

	// Direct PTY session.
	var sess models.SessionInfo
	mustCall(t, eng, "connectServer", map[string]any{"serverId": direct.ID, "cols": 100, "rows": 30}, &sess)
	if sess.SessionID == "" {
		t.Fatalf("session: %+v", sess)
	}
	waitTerminal(t, eng, "mock$")
	if eng.WriteInput(sess.SessionID, []byte("echo gravity-ok\r")) != 0 {
		t.Fatal("WriteInput failed")
	}
	waitTerminal(t, eng, "gravity-ok")

	// SFTP over the mock's disk-backed root.
	retryCall(t, eng, "sftpWriteTextFile", map[string]any{"sessionId": sess.SessionID, "remotePath": "/hello.txt", "content": "你好 gravity"})
	var listing models.SFTPListResult
	mustCall(t, eng, "sftpList", map[string]any{"sessionId": sess.SessionID, "remotePath": "/"}, &listing)
	found := false
	for _, f := range listing.Entries {
		if f.Name == "hello.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("hello.txt missing in %+v", listing)
	}
	var rd struct {
		Content string `json:"content"`
	}
	mustCall(t, eng, "sftpReadTextFile", map[string]any{"sessionId": sess.SessionID, "remotePath": "/hello.txt"}, &rd)
	if rd.Content != "你好 gravity" {
		t.Fatalf("read back %q", rd.Content)
	}
	if b, err := os.ReadFile(filepath.Join(target.Root, "hello.txt")); err != nil || string(b) != "你好 gravity" {
		t.Fatalf("on-disk: %q %v", b, err)
	}
	mustCall(t, eng, "disconnectSession", map[string]any{"sessionId": sess.SessionID}, nil)

	// Jump-host session.
	var jsess models.SessionInfo
	mustCall(t, eng, "connectServer", map[string]any{"serverId": viaJump.ID, "cols": 80, "rows": 24}, &jsess)
	waitTerminal(t, eng, "mock$")
	if jump.Forwards() < 1 {
		t.Fatalf("jump host forwarded %d channels", jump.Forwards())
	}
	mustCall(t, eng, "disconnectSession", map[string]any{"sessionId": jsess.SessionID}, nil)

	// Key generation + deployment, then key-only auth works.
	var keyMeta models.SSHKeyMeta
	mustCall(t, eng, "generateSSHKey", map[string]any{"name": "e2e", "algorithm": "ed25519", "comment": "e2e@test"}, &keyMeta)
	var deploy []models.KeyDeployResult
	mustCall(t, eng, "deploySSHKey", map[string]any{"keyId": keyMeta.ID, "serverIds": []string{direct.ID}}, &deploy)
	if len(deploy) != 1 || !deploy[0].OK {
		t.Fatalf("deploy: %+v\nauthorized_keys=%q\n%s", deploy, target.AuthorizedKeysText(), diag.DefaultRecorder().ExportText(30))
	}
	if !strings.Contains(target.AuthorizedKeysText(), strings.Fields(keyMeta.PublicKey)[1]) {
		t.Fatalf("authorized_keys missing deployed key: %q", target.AuthorizedKeysText())
	}

	// Known host removal + legacy Android import.
	mustCall(t, eng, "deleteKnownHostKey", map[string]any{"hostPort": fmt.Sprintf("%s:%d", target.Host, target.Port)}, nil)
	mustCall(t, eng, "importLegacyVault", models.LegacyAndroidImportRequest{
		Servers:   []models.ServerConfig{{ID: "legacy-1", Name: "legacy", Host: "legacy.example", Port: 2222, Username: "ops", AuthType: models.AuthPassword, Password: "legacy-pw"}},
		Shortcuts: []models.CommandShortcut{{ID: "sc-1", Name: "ls", Command: "ls -la"}},
	}, nil)
	var all []models.ServerView
	mustCall(t, eng, "listServers", nil, &all)
	hasLegacy := false
	for _, s := range all {
		hasLegacy = hasLegacy || (s.Name == "legacy" && s.Port == 2222 && s.HasPassword)
	}
	if !hasLegacy {
		t.Fatalf("legacy server not imported: %+v", all)
	}

	// Relay: connectivity test + E2EE one-shot sync A -> B.
	relay := testkit.NewMockRelayServer(t)
	if relay.Pin == "" || len(relay.Pin) != 64 {
		t.Fatalf("pin: %q", relay.Pin)
	}
	var info map[string]any
	mustCall(t, eng, "testSyncRelay", map[string]any{"rawUri": relay.URI}, &info)
	mustCall(t, eng, "setCustomSyncRelay", map[string]any{"rawUri": relay.URI}, nil)

	peer := newEngine(t, "Mac-B")
	mustCall(t, peer, "setCustomSyncRelay", map[string]any{"rawUri": relay.URI}, nil)
	var send, recv models.SyncFlowStatus
	mustCall(t, eng, "startSyncOneShotSend", map[string]any{"mode": 1}, &send)
	if send.PairURI == "" {
		t.Fatalf("no pair uri: %+v", send)
	}
	mustCall(t, peer, "startSyncReceive", map[string]any{"codeOrUri": send.PairURI}, &recv)
	var st models.SyncFlowStatus
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		mustCall(t, peer, "getSyncFlowStatus", map[string]any{"sessionId": recv.SessionID}, &st)
		if st.State == "ready_preview" || st.State == "error" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st.State != "ready_preview" || st.Preview == nil || st.Preview.ServerCount < 2 || st.Preview.KeyCount < 1 {
		t.Fatalf("receive state: %+v", st)
	}
	var sum models.SyncImportSummary
	mustCall(t, peer, "applySyncReceive", map[string]any{"previewId": st.Preview.PreviewID, "mode": "merge"}, &sum)
	var servers []models.ServerView
	mustCall(t, peer, "listServers", nil, &servers)
	// Servers sharing one endpoint are merged by the importer.
	if len(servers) < 1 || servers[0].Host != target.Host {
		t.Fatalf("peer servers: %+v", servers)
	}
	var peerKeys []models.SSHKeyMeta
	mustCall(t, peer, "listSSHKeys", nil, &peerKeys)
	if len(peerKeys) < 1 {
		t.Fatalf("peer keys: %+v", peerKeys)
	}

	// Diagnostics: entries recorded, secrets redacted.
	diag.DefaultRecorder().RecordError("test", "leak-probe", 1, diag.New(diag.ErrInternal, "test", "probe",
		"password="+secretPw+" -----BEGIN OPENSSH PRIVATE KEY-----\nQUJDREVGRw==\n-----END OPENSSH PRIVATE KEY----- gssh-sync://x?token=abc 1001xxbox"))
	var sumry models.DiagnosticSummary
	mustCall(t, eng, "getDiagnostics", map[string]any{"limit": 200}, &sumry)
	if sumry.TotalRecorded == 0 || len(sumry.Entries) == 0 {
		t.Fatalf("no diagnostics: %+v", sumry)
	}
	var exported string
	mustCall(t, eng, "exportDiagnostics", map[string]any{"limit": 256}, &exported)
	for _, leak := range []string{secretPw, "QUJDREVGRw", "token=abc", "1001xxbox", "jump-pw-77"} {
		if strings.Contains(exported, leak) {
			t.Fatalf("diagnostics leaked %q:\n%s", leak, exported)
		}
	}
	domains := map[string]bool{}
	for _, en := range sumry.Entries {
		domains[en.Domain] = true
	}
	for _, d := range []string{"rpc", "ssh"} {
		if !domains[d] {
			t.Logf("domain %q not present in %v", d, domains)
		}
	}
	mustCall(t, eng, "clearDiagnostics", nil, nil)
	mustCall(t, eng, "getDiagnostics", map[string]any{"limit": 10}, &sumry)
	if len(sumry.Entries) > 1 {
		t.Fatalf("not cleared: %d", len(sumry.Entries))
	}
}
