package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshkey"
	"github.com/yellowdking/1001SSH/core/webdavsync"
	"golang.org/x/crypto/ssh"
)

func newWebDAVTestEngine(t *testing.T) *Engine {
	t.Helper()
	root := testTempDir(t)
	eng := NewEngine()
	t.Cleanup(eng.Shutdown)
	raw := eng.InitSimple(filepath.Join(root, "data"), filepath.Join(root, "tmp"), "TestMobile", "2.8.0", newTestDeviceKeyHex(t), "")
	if !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("InitSimple failed: %s", raw)
	}
	return eng
}

func TestEngineWebDAVRPCRedactionSyncRestoreAndClear(t *testing.T) {
	var (
		mu    sync.Mutex
		dirs  = map[string]bool{"/": true}
		files = map[string][]byte{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "nas-mobile" || p != "dav-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case "PROPFIND":
			dp := r.URL.Path
			if !strings.HasSuffix(dp, "/") {
				dp += "/"
			}
			if dirs[dp] {
				w.WriteHeader(http.StatusMultiStatus)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case "MKCOL":
			dp := r.URL.Path
			if !strings.HasSuffix(dp, "/") {
				dp += "/"
			}
			dirs[dp] = true
			w.WriteHeader(http.StatusCreated)
		case http.MethodHead:
			if _, ok := files[r.URL.Path]; ok {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			files[r.URL.Path] = body
			w.WriteHeader(http.StatusCreated)
		case "MOVE":
			dest, _ := url.Parse(r.Header.Get("Destination"))
			files[dest.Path] = files[r.URL.Path]
			delete(files, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet:
			data, ok := files[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	engA := newWebDAVTestEngine(t)
	_ = callRPC[models.ServerView](t, engA, "saveServer", `{"name":"Mobile-Edge","host":"198.51.100.88","port":22,"username":"ops","authType":"password","password":"pw-mobile"}`)

	saveReq := models.WebDAVSyncSaveRequest{
		Enabled:      true,
		URL:          srv.URL + "/1001ssh",
		Username:     "nas-mobile",
		Password:     "dav-secret",
		SyncPassword: "sync-password-mobile",
	}
	reqJSON, _ := json.Marshal(saveReq)

	// 1. Save config and ensure raw JSON response leaks neither URL nor username nor passwords.
	rawSave := engA.CallJSON("saveWebDAVConfig", string(reqJSON))
	if strings.Contains(rawSave, srv.URL) || strings.Contains(rawSave, "nas-mobile") || strings.Contains(rawSave, "dav-secret") || strings.Contains(rawSave, "sync-password-mobile") {
		t.Fatalf("saveWebDAVConfig leaked secret/connection info: %s", rawSave)
	}
	rawGet := engA.CallJSON("getWebDAVConfig", `{}`)
	if strings.Contains(rawGet, srv.URL) || strings.Contains(rawGet, "nas-mobile") {
		t.Fatalf("getWebDAVConfig leaked connection info: %s", rawGet)
	}
	gotView := callRPC[models.WebDAVSyncView](t, engA, "getWebDAVConfig", `{}`)
	if !gotView.Configured || !gotView.Enabled || !gotView.HasURL || !gotView.HasUsername || !gotView.HasPassword || !gotView.HasSyncPassword {
		t.Fatalf("unexpected redacted view: %+v", gotView)
	}

	// 2. Test connection and sync using keepExisting* flags only (no plaintext resent).
	keepReq := models.WebDAVSyncSaveRequest{
		Enabled:                  true,
		KeepExistingURL:          true,
		KeepExistingUsername:     true,
		KeepExistingPassword:     true,
		KeepExistingSyncPassword: true,
	}
	keepJSON, _ := json.Marshal(keepReq)
	probe := callRPC[models.WebDAVTestResult](t, engA, "testWebDAVConnection", string(keepJSON))
	if !probe.OK {
		t.Fatalf("testWebDAVConnection failed: %+v", probe)
	}

	syncPayload, _ := json.Marshal(map[string]any{
		"config":              keepReq,
		"forceOverwriteEmpty": false,
	})
	syncedView := callRPC[models.WebDAVSyncView](t, engA, "syncWebDAVNow", string(syncPayload))
	if !syncedView.Configured || syncedView.LastSyncAt == "" {
		t.Fatalf("syncWebDAVNow unexpected view: %+v", syncedView)
	}

	// 3. Restore onto a fresh Engine B (different device key).
	engB := newWebDAVTestEngine(t)
	restoreRes := callRPC[models.WebDAVRestoreResult](t, engB, "restoreWebDAVSync", string(reqJSON))
	if restoreRes.ServerCount != 1 {
		t.Fatalf("expected 1 restored server, got %+v", restoreRes)
	}
	srvsB := callRPC[[]models.ServerView](t, engB, "listServers", `{}`)
	if len(srvsB) != 1 || srvsB[0].Host != "198.51.100.88" {
		t.Fatalf("restored servers mismatch: %+v", srvsB)
	}

	// 4. Clear config resets all flags cleanly.
	cleared := callRPC[models.WebDAVSyncView](t, engA, "clearWebDAVConfig", `{}`)
	if cleared.Configured || cleared.Enabled || cleared.HasURL || cleared.HasUsername || cleared.HasPassword || cleared.HasSyncPassword {
		t.Fatalf("clearWebDAVConfig did not reset view: %+v", cleared)
	}
}

func startGatedSSHServerForTunnelTest(t *testing.T, began, gate chan struct{}, credential string) (string, int) {
	t.Helper()
	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "host", "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "test" && string(pass) == credential {
				return nil, nil
			}
			return nil, errors.New("bad auth")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var beganOnce sync.Once
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
	})
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				beganOnce.Do(func() { close(began) })
				select {
				case <-gate:
				case <-done:
					return
				case <-time.After(8 * time.Second):
					return
				}
				sc, chans, reqs, hErr := ssh.NewServerConn(conn, cfg)
				if hErr != nil {
					return
				}
				defer sc.Close()
				go func() {
					for r := range reqs {
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					}
				}()
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "no")
						continue
					}
					ch, chReqs, cErr := nc.Accept()
					if cErr != nil {
						continue
					}
					go func() {
						for req := range chReqs {
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
					}()
					go func() {
						_, _ = io.Copy(io.Discard, ch)
						_ = ch.Close()
					}()
				}
			}(c)
		}
	}()
	ta := ln.Addr().(*net.TCPAddr)
	return ta.IP.String(), ta.Port
}

func TestEngineTunnelLifecycleStopDeleteWebDAVAndInvalidSnapshot(t *testing.T) {
	for _, scenario := range []string{"stop", "delete", "webdav", "invalidSnapshot"} {
		t.Run(scenario, func(t *testing.T) {
			started, gate := make(chan struct{}), make(chan struct{})
			credential := newTestDeviceKeyHex(t)
			host, port := startGatedSSHServerForTunnelTest(t, started, gate, credential)
			eng := newWebDAVTestEngine(t)
			st, m, err := eng.unlockedDeps()
			if err != nil {
				t.Fatal(err)
			}
			payload, _, _, err := st.ExportWebDAVArchive("")
			if err != nil {
				t.Fatal(err)
			}
			srv, err := st.SaveServer(models.ServerSaveRequest{Name: "local", Host: host, Port: port, Username: "test", AuthType: models.AuthPassword, Password: credential})
			if err != nil {
				t.Fatal(err)
			}
			rule, err := st.SaveTunnel(models.TunnelRule{ServerID: srv.ID, Mode: models.TunnelModeDynamic, BindHost: "127.0.0.1", ListenPort: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer m.StopAllTunnels()

			type outcome struct {
				v   models.TunnelView
				err error
			}
			done := make(chan outcome, 1)
			go func() { v, err := m.StartTunnel(context.Background(), rule.ID); done <- outcome{v, err} }()
			select {
			case <-started:
			case first := <-done:
				t.Fatalf("precondition failed: %v", first.err)
			case <-time.After(6 * time.Second):
				t.Fatal("setup timeout")
			}

			if scenario == "stop" || scenario == "delete" {
				raw, _ := json.Marshal(map[string]string{"id": rule.ID})
				if !strings.Contains(eng.CallJSON(scenario+"Tunnel", string(raw)), `"ok":true`) {
					t.Fatalf("%sTunnel failed", scenario)
				}
			}
			close(gate)
			ret := <-done
			if scenario == "stop" || scenario == "delete" {
				if ret.err == nil && ret.v.Status == models.TunnelStatusRunning {
					t.Fatalf("start committed after %s: visible=%d status=%s", scenario, len(m.ListTunnels("")), ret.v.Status)
				}
				return
			}
			if ret.err != nil || ret.v.Status != models.TunnelStatusRunning {
				t.Fatalf("setup tunnel start failed: %v", ret.err)
			}

			if scenario == "invalidSnapshot" {
				raw := eng.CallJSON("restoreVaultSnapshot", `{"id":"missing"}`)
				if !strings.Contains(raw, `"ok":false`) {
					t.Fatalf("expected restore failure, got %s", raw)
				}
				list := m.ListTunnels("")
				if len(list) != 1 || list[0].Status != models.TunnelStatusRunning {
					t.Fatalf("invalid snapshot restore disrupted running tunnel: %+v", list)
				}
				return
			}

			sealed, err := webdavsync.SealArchive(payload, credential)
			if err != nil {
				t.Fatal(err)
			}
			httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				_, _ = w.Write(sealed)
			}))
			defer httpSrv.Close()
			j, _ := json.Marshal(models.WebDAVSyncSaveRequest{URL: httpSrv.URL + "/data", SyncPassword: credential, Enabled: false})
			if !strings.Contains(eng.CallJSON("restoreWebDAVSync", string(j)), `"ok":true`) {
				t.Fatal("restoreWebDAVSync failed")
			}
			if len(m.ListTunnels("")) != 0 {
				t.Fatal("expected restored vault with no tunnels")
			}
			c, err := net.DialTimeout("tcp", ret.v.ListenAddr, time.Second)
			if err == nil {
				_ = c.Close()
				t.Fatal("restored vault empty but old tunnel listener still accepted TCP connection")
			}
		})
	}
}
