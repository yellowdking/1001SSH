package engine

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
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
