package webdavsync

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/crypto"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/vault"
)

type mockWebDAVServer struct {
	mu       sync.Mutex
	user     string
	pass     string
	dirs     map[string]bool
	files    map[string][]byte
	putCount int
	moveCnt  int
}

func newMockWebDAVServer(user, pass string) *mockWebDAVServer {
	return &mockWebDAVServer{
		user:  user,
		pass:  pass,
		dirs:  map[string]bool{"/": true},
		files: map[string][]byte{},
	}
}

func (m *mockWebDAVServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.user != "" || m.pass != "" {
		u, p, ok := r.BasicAuth()
		if !ok || u != m.user || p != m.pass {
			w.Header().Set("WWW-Authenticate", `Basic realm="Synology"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	p := r.URL.Path
	switch r.Method {
	case "PROPFIND":
		dirP := p
		if !strings.HasSuffix(dirP, "/") {
			if _, ok := m.files[p]; ok {
				w.WriteHeader(http.StatusMultiStatus)
				return
			}
			dirP += "/"
		}
		if m.dirs[dirP] {
			w.WriteHeader(http.StatusMultiStatus)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	case "MKCOL":
		dirP := p
		if !strings.HasSuffix(dirP, "/") {
			dirP += "/"
		}
		m.dirs[dirP] = true
		w.WriteHeader(http.StatusCreated)
	case http.MethodHead:
		if _, ok := m.files[p]; ok {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		m.files[p] = body
		m.putCount++
		w.WriteHeader(http.StatusCreated)
	case "MOVE":
		destRaw := r.Header.Get("Destination")
		destU, err := url.Parse(destRaw)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, ok := m.files[p]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		m.files[destU.Path] = data
		delete(m.files, p)
		m.moveCnt++
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		data, ok := m.files[p]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	case http.MethodDelete:
		delete(m.files, p)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestSealOpenArchiveRoundTripAndTamperRejection(t *testing.T) {
	payload := models.WebDAVArchivePayload{
		SchemaVersion: 1,
		AppVersion:    "2.8.0",
		ExportedAt:    time.Now().UTC().Format(time.RFC3339),
		Servers: []models.ServerConfig{
			{ID: "srv-1", Name: "NAS", Host: "10.0.0.5", Port: 2222, Username: "admin", AuthType: models.AuthPassword, Password: "s3cr3t-password"},
		},
		SSHKeys: []models.SSHKeyRecord{
			{ID: "k-1", Name: "prod", KeyType: "ssh-ed25519", PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", Passphrase: "kpw"},
		},
		Settings: models.DefaultSettings(),
	}

	blob, err := SealArchive(payload, "sync-pass-123")
	if err != nil {
		t.Fatalf("SealArchive failed: %v", err)
	}
	if string(blob[:4]) != "GSVW" {
		t.Fatalf("unexpected magic: %q", blob[:4])
	}

	opened, err := OpenArchive(blob, "sync-pass-123")
	if err != nil {
		t.Fatalf("OpenArchive failed: %v", err)
	}
	if len(opened.Servers) != 1 || opened.Servers[0].Password != "s3cr3t-password" || opened.SSHKeys[0].Passphrase != "kpw" {
		t.Fatalf("round-trip mismatch: %+v", opened)
	}

	// Wrong sync password must fail.
	if _, err := OpenArchive(blob, "wrong-password"); err != ErrBadSyncPasswordOrTampered {
		t.Fatalf("expected ErrBadSyncPasswordOrTampered, got %v", err)
	}

	// Flipping ANY single byte in magic, version, flags, salt, nonce, ciphertext, or GCM tag must fail closed.
	positions := []int{0, 4, 5, 10, 30, 60, headerSize, headerSize + len(blob[headerSize:])/2, len(blob) - 1}
	for _, pos := range positions {
		tampered := append([]byte(nil), blob...)
		tampered[pos] ^= 0x01
		if _, err := OpenArchive(tampered, "sync-pass-123"); err == nil {
			t.Fatalf("expected tampered archive at byte %d to fail", pos)
		}
	}
}

func TestResolveTargetURLs(t *testing.T) {
	dir, file, err := ResolveTargetURLs("https://192.168.1.10:5006/1001ssh")
	if err != nil || dir != "https://192.168.1.10:5006/1001ssh/" || file != "https://192.168.1.10:5006/1001ssh/1001ssh-vault.gsvw" {
		t.Fatalf("unexpected dir/file: %q / %q err=%v", dir, file, err)
	}
	dir2, file2, err := ResolveTargetURLs("https://nas.example.com/dav/custom.gsvw")
	if err != nil || dir2 != "https://nas.example.com/dav/" || file2 != "https://nas.example.com/dav/custom.gsvw" {
		t.Fatalf("unexpected custom file dir/file: %q / %q err=%v", dir2, file2, err)
	}
	if _, _, err := ResolveTargetURLs("ftp://192.168.1.10/dav"); err == nil {
		t.Fatal("expected non-http(s) scheme rejected")
	}
}

func TestWebDAVProbeTLSAndLANProxyBypass(t *testing.T) {
	mock := newMockWebDAVServer("nasuser", "naspass")
	tlsSrv := httptest.NewTLSServer(mock)
	defer tlsSrv.Close()

	// Dead AppProxy must be bypassed for loopback/LAN targets.
	deadProxy := models.ProxyConfig{Type: models.ProxyHTTP, Host: "127.0.0.1", Port: 1}

	// Self-signed TLS fails when InsecureSkipVerify is false.
	failRes := Probe(context.Background(), models.WebDAVSyncConfig{
		URL:                tlsSrv.URL + "/1001ssh",
		Username:           "nasuser",
		Password:           "naspass",
		InsecureSkipVerify: false,
	}, deadProxy)
	if failRes.OK || failRes.Message != "证书校验失败" {
		t.Fatalf("expected cert error, got %+v", failRes)
	}

	// Self-signed TLS succeeds when InsecureSkipVerify is true and bypasses deadProxy.
	okRes := Probe(context.Background(), models.WebDAVSyncConfig{
		URL:                tlsSrv.URL + "/1001ssh",
		Username:           "nasuser",
		Password:           "naspass",
		InsecureSkipVerify: true,
	}, deadProxy)
	if !okRes.OK || okRes.RemoteExists {
		t.Fatalf("expected probe OK without remote file, got %+v", okRes)
	}

	// Wrong credentials return 认证失败.
	badAuth := Probe(context.Background(), models.WebDAVSyncConfig{
		URL:                tlsSrv.URL + "/1001ssh",
		Username:           "nasuser",
		Password:           "badpass",
		InsecureSkipVerify: true,
	}, deadProxy)
	if badAuth.OK || badAuth.Message != "认证失败" {
		t.Fatalf("expected auth error, got %+v", badAuth)
	}
}

func TestWebDAVAutoSyncEmptyGuardAndRestoreAcrossMachines(t *testing.T) {
	mock := newMockWebDAVServer("dsm", "dsm-pass")
	srv := httptest.NewServer(mock)
	defer srv.Close()

	// Machine A (protector key A)
	keyA := make([]byte, 32)
	keyA[0] = 0xAA
	protA, err := crypto.NewRawKeyProtector(keyA)
	if err != nil {
		t.Fatalf("NewRawKeyProtector A: %v", err)
	}
	dirA := t.TempDir()
	storeA, err := vault.Open(filepath.Join(dirA, "vault.gsv"), protA)
	if err != nil {
		t.Fatalf("open storeA: %v", err)
	}
	defer storeA.Close()

	mgrA := NewManager(func() *vault.Store { return storeA }, "2.8.0", nil)
	mgrA.SetDebounceDelayForTest(40 * time.Millisecond)
	storeA.SetConfigMutationHook(mgrA.ScheduleAutoSync)

	if _, _, err := storeA.SaveWebDAVConfig(models.WebDAVSyncSaveRequest{
		Enabled:      true,
		URL:          srv.URL + "/backup/1001ssh",
		Username:     "dsm",
		Password:     "dsm-pass",
		SyncPassword: "independent-sync-password",
	}); err != nil {
		t.Fatalf("SaveWebDAVConfig: %v", err)
	}

	// Mutating a server must automatically trigger encrypted WebDAV upload.
	savedSrv, err := storeA.SaveServer(models.ServerSaveRequest{
		Name:     "Prod-1",
		Host:     "203.0.113.10",
		Port:     22,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "root-password-1",
	})
	if err != nil {
		t.Fatalf("SaveServer: %v", err)
	}
	if _, err := storeA.GenerateSSHKey("auto-key", "ed25519", "keypass", "test"); err != nil {
		t.Fatalf("GenerateSSHKey: %v", err)
	}

	wantDigest, err := storeA.ContentSyncDigest()
	if err != nil {
		t.Fatalf("ContentSyncDigest: %v", err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		cfgA, _ := storeA.GetWebDAVConfig()
		mock.mu.Lock()
		_, exists := mock.files["/backup/1001ssh/1001ssh-vault.gsvw"]
		moves := mock.moveCnt
		mock.mu.Unlock()
		if exists && moves >= 1 && cfgA.LastSyncDigest == wantDigest {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	cfgA, _ := storeA.GetWebDAVConfig()
	mock.mu.Lock()
	putCountAfterConfig := mock.putCount
	_, exists := mock.files["/backup/1001ssh/1001ssh-vault.gsvw"]
	mock.mu.Unlock()
	if !exists || putCountAfterConfig == 0 || cfgA.LastSyncDigest != wantDigest {
		t.Fatalf("expected auto-sync upload to mock WebDAV server, exists=%v puts=%d digestMatch=%v", exists, putCountAfterConfig, cfgA.LastSyncDigest == wantDigest)
	}

	// Recording terminal command history must NOT trigger WebDAV upload.
	if _, err := storeA.RecordCommand(savedSrv.ID, savedSrv.Name, "sess-1", "ls -la"); err != nil {
		t.Fatalf("RecordCommand: %v", err)
	}
	if err := storeA.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	mock.mu.Lock()
	putCountAfterHistory := mock.putCount
	mock.mu.Unlock()
	if putCountAfterHistory != putCountAfterConfig {
		t.Fatalf("command history must not trigger WebDAV upload: before=%d after=%d", putCountAfterConfig, putCountAfterHistory)
	}

	// Machine B (fresh blank vault with completely different machine protector key B):
	keyB := make([]byte, 32)
	keyB[0] = 0xBB
	protB, err := crypto.NewRawKeyProtector(keyB)
	if err != nil {
		t.Fatalf("NewRawKeyProtector B: %v", err)
	}
	dirB := t.TempDir()
	storeB, err := vault.Open(filepath.Join(dirB, "vault.gsv"), protB)
	if err != nil {
		t.Fatalf("open storeB: %v", err)
	}
	defer storeB.Close()
	mgrB := NewManager(func() *vault.Store { return storeB }, "2.8.0", nil)
	mgrB.SetDebounceDelayForTest(40 * time.Millisecond)

	if _, _, err := storeB.SaveWebDAVConfig(models.WebDAVSyncSaveRequest{
		Enabled:      true,
		URL:          srv.URL + "/backup/1001ssh",
		Username:     "dsm",
		Password:     "dsm-pass",
		SyncPassword: "independent-sync-password",
	}); err != nil {
		t.Fatalf("SaveWebDAVConfig B: %v", err)
	}

	// Blank local vault MUST refuse to overwrite existing remote backup on manual sync without force.
	if _, err := mgrB.SyncNow(context.Background(), false); err == nil || !strings.HasPrefix(err.Error(), RemoteBackupExistsErrCode) {
		t.Fatalf("expected RemoteBackupExistsErrCode guard on blank vault, got %v", err)
	}

	// Restore with wrong sync password must fail cleanly.
	if _, err := mgrB.Restore(context.Background(), models.WebDAVSyncSaveRequest{
		URL:          srv.URL + "/backup/1001ssh",
		Username:     "dsm",
		Password:     "dsm-pass",
		SyncPassword: "wrong-sync-password",
	}); err == nil {
		t.Fatal("expected wrong sync password to fail restore")
	}

	// Restore with correct independent sync password recovers all servers + passwords + SSH keys.
	res, err := mgrB.Restore(context.Background(), models.WebDAVSyncSaveRequest{
		Enabled:      true,
		URL:          srv.URL + "/backup/1001ssh",
		Username:     "dsm",
		Password:     "dsm-pass",
		SyncPassword: "independent-sync-password",
	})
	if err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if res.ServerCount != 1 || res.KeyCount != 1 {
		t.Fatalf("unexpected restore counts: %+v", res)
	}
	srvsB := storeB.ListServers()
	if len(srvsB) != 1 || srvsB[0].Host != "203.0.113.10" {
		t.Fatalf("restored servers mismatch: %+v", srvsB)
	}
	internalB, err := storeB.GetServerInternal(srvsB[0].ID)
	if err != nil || internalB.Password != "root-password-1" {
		t.Fatalf("restored server password mismatch: %+v err=%v", internalB, err)
	}
}

func newWebDAVGuardStore(t *testing.T, addr string) (*vault.Store, *Manager, models.WebDAVSyncSaveRequest) {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	prot, err := crypto.NewRawKeyProtector(key)
	if err != nil {
		t.Fatal(err)
	}
	st, err := vault.Open(filepath.Join(t.TempDir(), "test.gsv"), prot)
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(func() *vault.Store { return st }, "", nil)
	t.Cleanup(func() { m.CancelOnLock(); _ = st.Close() })
	req := models.WebDAVSyncSaveRequest{Enabled: true, URL: addr, SyncPassword: hex.EncodeToString(key)}
	if _, _, err := st.SaveWebDAVConfig(req); err != nil {
		t.Fatal(err)
	}
	return st, m, req
}

func TestWebDAVBlankVaultFailClosedOnLookupError(t *testing.T) {
	for _, mode := range []string{"manual", "auto"} {
		t.Run(mode, func(t *testing.T) {
			mock := newMockWebDAVServer("", "")
			var fail atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodHead && fail.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				mock.ServeHTTP(w, r)
			}))
			defer srv.Close()
			_, m, req := newWebDAVGuardStore(t, srv.URL+"/copy")
			_, target, err := ResolveTargetURLs(req.URL)
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(target)
			original, err := SealArchive(models.WebDAVArchivePayload{SchemaVersion: 1, Servers: []models.ServerConfig{{Name: "original"}}}, req.SyncPassword)
			if err != nil {
				t.Fatal(err)
			}
			mock.files[u.Path] = original

			fail.Store(true)
			err = m.runUpload(context.Background(), mode == "auto", false)
			mock.mu.Lock()
			defer mock.mu.Unlock()
			if err == nil || mock.putCount != 0 || string(mock.files[u.Path]) != string(original) {
				t.Fatalf("blank vault overwrote backup on lookup 503: puts=%d moves=%d err=%v", mock.putCount, mock.moveCnt, err)
			}
		})
	}
}

func TestWebDAVConcurrentUploadTempIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mock := newMockWebDAVServer("", "")
	var puts atomic.Int32
	first := make(chan struct{})
	second := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			n := puts.Add(1)
			mock.ServeHTTP(w, r)
			if n == 1 {
				close(first)
				select {
				case <-second:
				case <-ctx.Done():
				}
			}
			if n == 2 {
				close(second)
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			return
		}
		mock.ServeHTTP(w, r)
	}))
	defer srv.Close()

	cfg := models.WebDAVSyncConfig{URL: srv.URL + "/copy"}
	_, u, err := ResolveTargetURLs(cfg.URL)
	if err != nil {
		t.Fatal(err)
	}
	dest, _ := url.Parse(u)
	a := make(chan error, 1)
	b := make(chan error, 1)
	go func() { a <- UploadAtomic(ctx, cfg, models.ProxyConfig{}, []byte("A")) }()
	<-first
	go func() { b <- UploadAtomic(ctx, cfg, models.ProxyConfig{}, []byte("B")) }()
	e1 := <-a
	mock.mu.Lock()
	seen := string(mock.files[dest.Path])
	mock.mu.Unlock()
	close(release)
	e2 := <-b
	if e1 != nil || seen != "A" || e2 != nil {
		t.Fatalf("concurrent temp collision: e1=%v seen=%q e2=%v", e1, seen, e2)
	}
}

func TestWebDAVTargetChangeIgnoresStaleUploadMeta(t *testing.T) {
	mock := newMockWebDAVServer("", "")
	reached := make(chan struct{})
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "MOVE" {
			close(reached)
			select {
			case <-release:
			case <-ctx.Done():
				return
			}
		}
		mock.ServeHTTP(w, r)
	}))
	defer srv.Close()

	st, m, req := newWebDAVGuardStore(t, srv.URL+"/first")
	done := make(chan error, 1)
	go func() { done <- m.runUpload(ctx, false, false) }()
	<-reached
	req.URL = srv.URL + "/second"
	_, _, err := st.SaveWebDAVConfig(req)
	close(release)
	uploadErr := <-done
	if err != nil || uploadErr != nil {
		t.Fatalf("setup failed: save=%v upload=%v", err, uploadErr)
	}
	cfg, err := st.GetWebDAVConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LastSyncDigest != "" || cfg.LastSyncAt != "" {
		t.Fatalf("stale upload marked new target synced: digest=%q at=%q", cfg.LastSyncDigest, cfg.LastSyncAt)
	}
}

func TestWebDAVRestoreFailurePreservesPendingAndShutdownFlushBounded(t *testing.T) {
	mock := newMockWebDAVServer("", "")
	srv := httptest.NewServer(mock)
	defer srv.Close()

	st, m, req := newWebDAVGuardStore(t, srv.URL+"/empty")
	m.SetDebounceDelayForTest(time.Hour)
	signal := make(chan struct{}, 1)
	st.SetConfigMutationHook(func() { m.ScheduleAutoSync(); select { case signal <- struct{}{}: default: } })
	if _, err := st.SaveServer(models.ServerSaveRequest{Name: "local", Host: "127.0.0.1", Port: 22, Username: "test", AuthType: models.AuthPassword, Password: req.SyncPassword}); err != nil {
		t.Fatal(err)
	}
	<-signal
	if _, err := m.Restore(context.Background(), req); err == nil {
		t.Fatal("expected restore failure on empty remote")
	}
	m.stateMu.Lock()
	pendingAfterFail := m.pending && m.timer != nil
	m.stateMu.Unlock()
	if !pendingAfterFail {
		t.Fatal("failed restore cleared pending auto-sync")
	}

	// Bounded ShutdownFlush while another sync holds the lock.
	m2 := NewManager(nil, "", nil)
	m2.SetDebounceDelayForTest(time.Hour)
	m2.ScheduleAutoSync()
	if err := m2.lockSync(context.Background()); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { m2.ShutdownFlush(30 * time.Millisecond); close(done) }()
	select {
	case <-done:
		m2.unlockSync()
	case <-time.After(500 * time.Millisecond):
		m2.unlockSync()
		<-done
		t.Fatal("ShutdownFlush exceeded timeout while waiting for sync lock")
	}
}
