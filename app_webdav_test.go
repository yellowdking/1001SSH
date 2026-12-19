package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestAppWebDAVSyncAndRestoreLifecycle(t *testing.T) {
	var (
		mu    sync.Mutex
		dirs  = map[string]bool{"/": true}
		files = map[string][]byte{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "nas" || p != "secret" {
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

	appA, storeA := newTestAppWithVault(t)
	appA.webdavMgr.SetDebounceDelayForTest(30 * time.Millisecond)
	appA.bindStoreHooks(storeA)

	if _, err := appA.SaveServer(models.ServerSaveRequest{
		Name:     "Edge-1",
		Host:     "198.51.100.7",
		Port:     22,
		Username: "ops",
		AuthType: models.AuthPassword,
		Password: "pw-edge-1",
	}); err != nil {
		t.Fatalf("SaveServer: %v", err)
	}

	req := models.WebDAVSyncSaveRequest{
		Enabled:      true,
		URL:          srv.URL + "/1001ssh",
		Username:     "nas",
		Password:     "secret",
		SyncPassword: "vault-sync-password",
	}
	probe, err := appA.TestWebDAVConnection(req)
	if err != nil || !probe.OK {
		t.Fatalf("TestWebDAVConnection failed: probe=%+v err=%v", probe, err)
	}

	view, err := appA.SyncWebDAVNow(req, false)
	if err != nil || !view.HasPassword || !view.HasSyncPassword || view.LastSyncAt == "" {
		t.Fatalf("SyncWebDAVNow failed: view=%+v err=%v", view, err)
	}

	// Restore onto a second fresh App instance using only WebDAV credentials + sync password.
	appB, _ := newTestAppWithVault(t)
	res, err := appB.RestoreWebDAVSync(req)
	if err != nil || res.ServerCount != 1 {
		t.Fatalf("RestoreWebDAVSync failed: res=%+v err=%v", res, err)
	}
	srvsB, err := appB.ListServers()
	if err != nil || len(srvsB) != 1 || srvsB[0].Host != "198.51.100.7" {
		t.Fatalf("restored servers mismatch: %+v err=%v", srvsB, err)
	}
}
