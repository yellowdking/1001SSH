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
	if err != nil || !view.Configured || !view.HasURL || !view.HasUsername || !view.HasPassword || !view.HasSyncPassword || view.LastSyncAt == "" {
		t.Fatalf("SyncWebDAVNow failed: view=%+v err=%v", view, err)
	}

	gotView, err := appA.GetWebDAVConfig()
	if err != nil || !gotView.Configured || !gotView.HasURL || !gotView.HasUsername || !gotView.HasPassword || !gotView.HasSyncPassword {
		t.Fatalf("GetWebDAVConfig unexpected view=%+v err=%v", gotView, err)
	}

	// KeepExisting* flags allow testing and syncing without re-sending plaintext credentials.
	keepReq := models.WebDAVSyncSaveRequest{
		Enabled:                  true,
		KeepExistingURL:          true,
		KeepExistingUsername:     true,
		KeepExistingPassword:     true,
		KeepExistingSyncPassword: true,
	}
	keepProbe, err := appA.TestWebDAVConnection(keepReq)
	if err != nil || !keepProbe.OK || !keepProbe.RemoteExists {
		t.Fatalf("TestWebDAVConnection(keepExisting) failed: probe=%+v err=%v", keepProbe, err)
	}
	keepSyncView, err := appA.SyncWebDAVNow(keepReq, false)
	if err != nil || !keepSyncView.Configured || !keepSyncView.HasURL || !keepSyncView.HasUsername || !keepSyncView.HasPassword || !keepSyncView.HasSyncPassword {
		t.Fatalf("SyncWebDAVNow(keepExisting) failed: view=%+v err=%v", keepSyncView, err)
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

	clearedView, err := appA.ClearWebDAVConfig()
	if err != nil || clearedView.Configured || clearedView.HasURL || clearedView.HasUsername || clearedView.HasPassword || clearedView.HasSyncPassword || clearedView.Enabled {
		t.Fatalf("ClearWebDAVConfig unexpected view=%+v err=%v", clearedView, err)
	}
}

func TestAutoLockIdleTriggersVaultLock(t *testing.T) {
	app, store := newTestAppWithVault(t)
	base := time.Now()
	app.lastActivityNano.Store(base.UnixNano())

	// Without a password, auto-lock must not lock.
	settings := store.GetSettings()
	settings.AutoLockMinutes = 5
	if _, err := app.SaveSettings(settings); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if app.checkAutoLockOnce(base.Add(10 * time.Minute)) {
		t.Fatal("expected auto-lock to stay inactive when no lock password is set")
	}

	// Set a lock password; before 5 minutes elapsed, must remain unlocked.
	if err := app.SetVaultPassword("", "lock-pw-123"); err != nil {
		t.Fatalf("SetVaultPassword: %v", err)
	}
	app.lastActivityNano.Store(base.UnixNano())
	if app.checkAutoLockOnce(base.Add(4 * time.Minute)) {
		t.Fatal("expected vault to remain unlocked before AutoLockMinutes")
	}
	if store.IsLocked() {
		t.Fatal("vault unexpectedly locked early")
	}

	// After 5 minutes idle, auto-lock must trigger and lock the store.
	if !app.checkAutoLockOnce(base.Add(5 * time.Minute)) {
		t.Fatal("expected auto-lock to trigger once idle >= AutoLockMinutes")
	}
	if !store.IsLocked() {
		t.Fatal("expected store to be locked after auto-lock triggered")
	}
}
