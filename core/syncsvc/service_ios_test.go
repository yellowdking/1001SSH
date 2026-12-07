package syncsvc

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"github.com/yellowdking/GravitySSH/core/vault"
	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

var testRelayBinPath string

func findGoExecutableIOS() string {
	candidates := []string{
		`C:\Users\me\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.0.windows-amd64\bin\go.exe`,
		`C:\Users\me\AppData\Local\GravitySSHTools\go\bin\go.exe`,
	}
	if goroot := runtime.GOROOT(); goroot != "" {
		exe := "go"
		if runtime.GOOS == "windows" {
			exe = "go.exe"
		}
		candidates = append(candidates, filepath.Join(goroot, "bin", exe))
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "go"
}

func testTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		for i := 0; i < 25; i++ {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return dir
}

func startLiveRelayIOS(t *testing.T, spoolMode string) string {
	t.Helper()
	if testRelayBinPath == "" {
		t.Fatal("synctool-relay binary was not built in TestMain")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dataDir := testTempDir(t)
	initCmd := exec.Command(testRelayBinPath, "init", "--public-host", "127.0.0.1", "--listen", addr, "--data-dir", dataDir)
	initOut, err := initCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("synctool-relay init failed: %v\n%s", err, string(initOut))
	}
	var relayURI string
	for _, line := range strings.Split(string(initOut), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "synctool://relay?") {
			relayURI = trimmed
			break
		}
	}
	if relayURI == "" {
		t.Fatalf("failed to find synctool://relay URI in init output:\n%s", string(initOut))
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveCmd := exec.CommandContext(ctx, testRelayBinPath, "serve",
		"--listen", addr,
		"--public-host", "127.0.0.1",
		"--profile", "standard",
		"--spool", spoolMode,
		"--spool-ephemeral-wrap",
		"--data-dir", dataDir,
	)
	if err := serveCmd.Start(); err != nil {
		cancel()
		t.Fatalf("start synctool-relay serve: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = serveCmd.Wait()
	})

	// Wait until Ping succeeds.
	mgr := NewManager(nil, nil)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, pErr := mgr.TestRelay(context.Background(), nil, relayURI); pErr == nil {
			return relayURI
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for live synctool-relay at %s", addr)
	return ""
}

type testPeer struct {
	store     *vault.Store
	mgr       *Manager
	mu        sync.Mutex
	previews  map[string]models.SyncBundle
	events    []models.SyncFlowStatus
	inboxHits int
}

func newTestPeerIOS(t *testing.T, label string) *testPeer {
	t.Helper()
	store, err := vault.Open(filepath.Join(testTempDir(t), "vault.gsv"), nil)
	if err != nil {
		t.Fatalf("vault.Open: %v", err)
	}
	p := &testPeer{
		store:    store,
		previews: make(map[string]models.SyncBundle),
	}
	t.Cleanup(func() {
		if p.mgr != nil {
			p.mgr.CloseAllOnLock()
		}
		_ = store.Close()
	})
	p.mgr = NewManager(
		func(eventName string, payload any) {
			p.mu.Lock()
			defer p.mu.Unlock()
			switch eventName {
			case "sync:flow_status":
				if st, ok := payload.(models.SyncFlowStatus); ok {
					p.events = append(p.events, st)
				}
			case "sync:inbox_updated":
				p.inboxHits++
			}
		},
		func(bundle models.SyncBundle) models.SyncReceivePreview {
			p.mu.Lock()
			defer p.mu.Unlock()
			id := fmt.Sprintf("pv-%d", len(p.previews)+1)
			p.previews[id] = bundle
			return models.SyncReceivePreview{
				PreviewID:      id,
				SchemaVersion:  bundle.SchemaVersion,
				ExportedAt:     bundle.ExportedAt,
				SourcePlatform: bundle.SourcePlatform,
				SourceDevice:   bundle.SourceDevice,
				ServerCount:    len(bundle.Servers),
				KeyCount:       len(bundle.SSHKeys),
				ShortcutCount:  len(bundle.Shortcuts),
				TemplateCount:  len(bundle.Templates),
			}
		},
	)
	if err := p.mgr.SetDeviceLabel(store, label); err != nil {
		t.Fatalf("SetDeviceLabel: %v", err)
	}
	return p
}

func seedVaultSampleIOS(t *testing.T, st *vault.Store) models.SSHKeyMeta {
	t.Helper()
	pemStr, _, err := sshkey.GenerateKeyPair("ed25519", "alice@pc", "")
	if err != nil {
		t.Fatal(err)
	}
	keyMeta, err := st.ImportSSHKey("Prod-Ed25519", pemStr, "", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SaveServer(models.ServerSaveRequest{
		Name:     "HK-Edge-1",
		Host:     "198.51.100.88",
		Port:     2222,
		Username: "ubuntu",
		AuthType: models.AuthBoth,
		Password: "edge-password-secret",
		SSHKeyID: keyMeta.ID,
	}); err != nil {
		t.Fatal(err)
	}
	return keyMeta
}

func waitFlowStateIOS(t *testing.T, mgr *Manager, sessionID string, wantStates ...string) models.SyncFlowStatus {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		st, err := mgr.GetFlowStatus(sessionID)
		if err != nil {
			t.Fatalf("GetFlowStatus(%s): %v", sessionID, err)
		}
		for _, w := range wantStates {
			if st.State == w {
				return st
			}
		}
		if st.State == "error" || st.State == "cancelled" {
			t.Fatalf("flow %s entered unexpected terminal state %q: %s", sessionID, st.State, st.Message)
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, _ := mgr.GetFlowStatus(sessionID)
	t.Fatalf("timed out waiting for %v on flow %s (last=%+v)", wantStates, sessionID, st)
	return models.SyncFlowStatus{}
}

func TestParcelCodecAlwaysTwoPartRoleFallbacksAndBombGuardIOS(t *testing.T) {
	bundle := models.SyncBundle{
		SchemaVersion:  1,
		ExportedAt:     "2026-11-28T00:00:00Z",
		SourcePlatform: "windows",
		SourceDevice:   "Alice-Desktop",
		Servers:        []models.ServerConfig{{ID: "s1", Name: "S1", Host: "10.0.0.1", Port: 22, Username: "root", Password: "TOP_SECRET_PASSWORD"}},
		SSHKeys:        []models.SSHKeyRecord{{ID: "k1", Name: "K1", PrivateKeyPEM: "PRIVATE_PEM_SECRET"}},
	}

	parcel, cleanup, err := BuildVaultParcel(bundle)
	if err != nil {
		t.Fatalf("BuildVaultParcel failed: %v", err)
	}
	defer cleanup()

	if parcel.AppID != AppID || parcel.Schema != Schema || len(parcel.Blobs) != 1 {
		t.Fatalf("unexpected parcel structure: %+v", parcel)
	}
	inlineBytes, _ := json.Marshal(parcel.InlinePayload)
	if len(inlineBytes) >= MaxInlineSummaryBytes {
		t.Fatalf("inline summary exceeded 512B: %d", len(inlineBytes))
	}
	if bytes.Contains(inlineBytes, []byte("TOP_SECRET_PASSWORD")) || bytes.Contains(inlineBytes, []byte("PRIVATE_PEM_SECRET")) {
		t.Fatal("CRITICAL: InlinePayload leaked secrets!")
	}
	if parcel.Blobs[0].Role != RoleVaultBundle || parcel.Blobs[0].Encoding != "gzip" || parcel.Blobs[0].MIME != BlobMIMEGzip {
		t.Fatalf("unexpected blob descriptor: %+v", parcel.Blobs[0])
	}

	// Write gzipped stream to a staging file and verify DecodeReceivedParcel gunzips AND wipes/deletes SafePath!
	rc, sz, err := parcel.Blobs[0].OpenStream()
	if err != nil || sz <= 0 {
		t.Fatalf("OpenStream failed: sz=%d err=%v", sz, err)
	}
	stagePath := filepath.Join(t.TempDir(), "part_1.verified")
	gzData := make([]byte, sz)
	_, _ = rc.Read(gzData)
	_ = rc.Close()
	if err := os.WriteFile(stagePath, gzData, 0o600); err != nil {
		t.Fatal(err)
	}

	decoded, err := DecodeReceivedParcel(envelope.ReceivedParcel{
		Manifest: envelope.Manifest{
			EnvelopeVersion: 1,
			AppID:           AppID,
			Schema:          Schema,
			InlinePayload:   parcel.InlinePayload,
		},
		Blobs: []envelope.ReceivedBlob{{
			Descriptor: envelope.BlobDescriptor{PartID: 1, Role: RoleVaultDump, Encoding: "gzip"},
			SafePath:   stagePath,
		}},
	})
	if err != nil {
		t.Fatalf("DecodeReceivedParcel (role=vault_dump, gzip) failed: %v", err)
	}
	if len(decoded.Servers) != 1 || decoded.Servers[0].Password != "TOP_SECRET_PASSWORD" {
		t.Fatalf("decoded bundle mismatch: %+v", decoded)
	}
	if _, statErr := os.Stat(stagePath); !os.IsNotExist(statErr) {
		t.Fatal("expected staging SafePath to be wiped and removed by DecodeReceivedParcel")
	}

	// Verify identity encoding + empty-blobs inline_payload fallback + >16MiB gzip bomb rejection.
	rawPath := filepath.Join(t.TempDir(), "raw.json")
	rawJSON, _ := json.Marshal(bundle)
	_ = os.WriteFile(rawPath, rawJSON, 0o600)
	if _, err := DecodeReceivedParcel(envelope.ReceivedParcel{
		Manifest: envelope.Manifest{AppID: AppID, Schema: Schema},
		Blobs: []envelope.ReceivedBlob{{
			Descriptor: envelope.BlobDescriptor{PartID: 1, Role: RoleVaultBundle, Encoding: "identity"},
			SafePath:   rawPath,
		}},
	}); err != nil {
		t.Fatalf("identity blob decode failed: %v", err)
	}

	if _, err := DecodeReceivedParcel(envelope.ReceivedParcel{
		Manifest: envelope.Manifest{
			AppID:         AppID,
			Schema:        Schema,
			InlinePayload: map[string]any{"bundle": string(rawJSON)},
		},
	}); err != nil {
		t.Fatalf("empty-blobs inline_payload fallback failed: %v", err)
	}

	// Gzip bomb (> 16 MiB zeros compressed into ~17 KB) must be rejected cleanly!
	var bombBuf bytes.Buffer
	gzw := gzip.NewWriter(&bombBuf)
	zeros := make([]byte, 1024*1024)
	for i := 0; i < 17; i++ {
		_, _ = gzw.Write(zeros)
	}
	_ = gzw.Close()
	bombPath := filepath.Join(t.TempDir(), "bomb.gz")
	_ = os.WriteFile(bombPath, bombBuf.Bytes(), 0o600)
	if _, err := DecodeReceivedParcel(envelope.ReceivedParcel{
		Manifest: envelope.Manifest{AppID: AppID, Schema: Schema},
		Blobs: []envelope.ReceivedBlob{{
			Descriptor: envelope.BlobDescriptor{PartID: 1, Role: RoleVaultBundle, Encoding: "gzip"},
			SafePath:   bombPath,
		}},
	}); err == nil {
		t.Fatal("expected >16MiB gzip bomb to be rejected")
	}
}

func TestBuiltInRelayAndFormatSyncErrorMinimalistCopy(t *testing.T) {
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", "")
	prof, err := BuiltInRelayProfile()
	if err != nil {
		t.Fatalf("BuiltInRelayProfile failed: %v", err)
	}
	if prof.Endpoint != "https://62.234.66.51:36125" {
		t.Fatalf("unexpected default endpoint: %s", prof.Endpoint)
	}
	if len(prof.SPKIPins) != 1 || prof.SPKIPins[0] != "18f6783428fa59c878547fdd29b5de971c8b67d8ba5c129bcad3234568a32b27" {
		t.Fatalf("unexpected default SPKI pins: %+v", prof.SPKIPins)
	}

	cases := []struct {
		err  error
		want string
	}{
		{envelope.NewError(envelope.ErrCodeSpoolDisabled, false, 403, "--spool=off", nil), "当前中继不支持离线暂存，请改用直传"},
		{envelope.NewError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "chacha20poly1305: auth failed", nil), "数据校验失败，已拒绝导入"},
		{envelope.NewError(envelope.ErrCodeManifestInvalid, false, 0, "ed25519 signature invalid", nil), "数据校验失败，已拒绝导入"},
		{envelope.NewError(envelope.ErrCodeUnsupportedVersion, false, 400, "unsupported proto_v 99", nil), "版本不兼容，请将两端升级至最新版本"},
		{envelope.NewError(envelope.ErrCodeKeystoreError, false, 0, "open keystore", nil), "本地数据读写失败"},
		{envelope.NewError(envelope.ErrCodeStorageIO, false, 0, "create synctool temp dir", nil), "本地数据读写失败"},
		{envelope.NewError(envelope.ErrCodeInterruptedResumable, true, 0, "blob download interrupted with checkpoint saved", nil), "传输已中断，请重试以继续"},
		{envelope.NewError(envelope.ErrCodeCancelled, false, 0, "operation cancelled", nil), "同步操作已取消"},
		{envelope.NewError(envelope.ErrCodeBadRequest, false, 400, "open staging blob", nil), "同步请求无效"},
		{envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, "synctool://relay?u=https://1.2.3.4:54843#k=TOP_SECRET", nil), "中继或同步链接格式无效"},
	}
	for _, tc := range cases {
		got := FormatSyncError(tc.err).Error()
		if got != tc.want {
			t.Fatalf("FormatSyncError(%v) = %q, want %q", tc.err, got, tc.want)
		}
		if strings.Contains(got, "TOP_SECRET") || strings.Contains(got, "ERR_") || strings.Contains(got, "--spool") {
			t.Fatalf("FormatSyncError leaked technical details or secret: %q", got)
		}
	}
}

func TestLiveOfficialRelayWhenRequestedIOS(t *testing.T) {
	if os.Getenv("GSSH_LIVE_OFFICIAL_RELAY") != "1" {
		t.Skip("skipping live official relay probe (set GSSH_LIVE_OFFICIAL_RELAY=1 to enable)")
	}
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", "")
	peer := newTestPeerIOS(t, "iOS-Verify")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Out-of-the-box must be disabled before unlocking.
	if _, err := peer.mgr.TestRelay(ctx, peer.store, ""); err == nil || err.Error() != "未配置同步中继" {
		t.Fatalf("expected TestRelay before unlock to fail with 未配置同步中继, got %v", err)
	}
	if st, err := peer.mgr.UnlockOfficialRelay(peer.store, "1001xxbox"); err != nil || st.Mode != "default" || !st.OfficialUnlocked {
		t.Fatalf("UnlockOfficialRelay failed: %+v err=%v", st, err)
	}

	pingInfo, err := peer.mgr.TestRelay(ctx, peer.store, "")
	if err != nil {
		t.Fatalf("live official TestRelay failed: %v", err)
	}
	if pingInfo.SpoolMode != "disk" || pingInfo.RTTMs < 0 {
		t.Fatalf("unexpected live TestRelay result: %+v", pingInfo)
	}

	cli, prof, mode, err := peer.mgr.getOrCreateClient(peer.store)
	if err != nil {
		t.Fatalf("getOrCreateClient failed: %v", err)
	}
	pingRaw, err := cli.Ping(ctx)
	if err != nil {
		t.Fatalf("live Ping failed: %v", err)
	}
	capsRaw, err := cli.Capabilities(ctx)
	if err != nil {
		t.Fatalf("live Capabilities failed: %v", err)
	}
	hasWrap := false
	for _, f := range capsRaw.Features {
		if f == "spool_ephemeral_wrap" {
			hasWrap = true
			break
		}
	}
	t.Logf("live relay mode=%s endpoint=%s server_version=%s rtt_ms=%d spool=%s ephemeral_wrap=%v features=%v",
		mode, prof.Endpoint, pingRaw.ServerVersion, pingInfo.RTTMs, pingInfo.SpoolMode, hasWrap, capsRaw.Features)
	if pingRaw.ServerVersion != "v0.5.0" || capsRaw.ServerVersion != "v0.5.0" || !hasWrap {
		t.Fatalf("expected v0.5.0 with spool_ephemeral_wrap=true, got ping=%s caps=%s features=%v",
			pingRaw.ServerVersion, capsRaw.ServerVersion, capsRaw.Features)
	}
}

func TestAckSpoolItemDirectWireHandling(t *testing.T) {
	var mode atomic.Int32
	var skewAttempts atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			// Stealth empty-body 404 from auth gate
			w.WriteHeader(http.StatusNotFound)
		case 2:
			// JSON ERR_NOT_FOUND (already burned)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"ERR_NOT_FOUND","message":"not found"}`))
		case 3:
			// 409 ERR_CLOCK_SKEW -> 1x retry -> 200 OK
			if skewAttempts.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_, _ = fmt.Fprintf(w, `{"error":"ERR_CLOCK_SKEW","server_ts":%d}`, time.Now().Unix())
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case 4:
			// 429 ERR_RATE_LIMITED preserved
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"ERR_RATE_LIMITED","retryable":true,"message":"slow down"}`))
		case 5:
			// HTTP 3xx blocked -> ERR_RELAY_UNREACHABLE
			w.Header().Set("Location", "https://evil.example/ack")
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer srv.Close()

	leaf := srv.Certificate()
	pinSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	pinHex := hex.EncodeToString(pinSum[:])
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	prof := &envelope.RelayProfile{
		RelayID:   synccrypto.DeriveRelayID(srv.URL),
		Endpoint:  srv.URL,
		AccessKey: "test-access-key",
		TLSMode:   envelope.TLSModeSPKIPin,
		SPKIPins:  []string{pinHex},
	}

	// Bare IP without spki_pin must be rejected
	if _, err := buildPinnedControlClient(&envelope.RelayProfile{Endpoint: "https://127.0.0.1:54843"}); !envelope.IsCode(err, envelope.ErrCodeURIInvalid) {
		t.Fatalf("expected bare IP without spki_pin to return ErrCodeURIInvalid, got %v", err)
	}

	ctx := context.Background()
	mode.Store(1)
	if err := ackSpoolItemDirect(ctx, prof, "mb1", priv, "item-1", 0); !envelope.IsCode(err, envelope.ErrCodeAuthFailed) {
		t.Fatalf("expected stealth empty 404 -> ErrCodeAuthFailed, got %v", err)
	}

	mode.Store(2)
	if err := ackSpoolItemDirect(ctx, prof, "mb1", priv, "item-1", 0); err != nil {
		t.Fatalf("expected JSON ERR_NOT_FOUND -> nil, got %v", err)
	}

	mode.Store(3)
	if err := ackSpoolItemDirect(ctx, prof, "mb1", priv, "item-1", 3600); err != nil {
		t.Fatalf("expected 409 server_ts calibration + 1x retry -> nil, got %v", err)
	}
	if skewAttempts.Load() != 2 {
		t.Fatalf("expected exactly 2 attempts for 409 skew retry, got %d", skewAttempts.Load())
	}

	mode.Store(4)
	if err := ackSpoolItemDirect(ctx, prof, "mb1", priv, "item-1", 0); !envelope.IsCode(err, envelope.ErrCodeRateLimited) {
		t.Fatalf("expected 429 ERR_RATE_LIMITED preserved, got %v", err)
	}

	mode.Store(5)
	if err := ackSpoolItemDirect(ctx, prof, "mb1", priv, "item-1", 0); !envelope.IsCode(err, envelope.ErrCodeRelayUnreachable) {
		t.Fatalf("expected HTTP 302 -> ErrCodeRelayUnreachable, got %v", err)
	}
}

func TestWatchInboxLifecycleAndWrappedURI(t *testing.T) {
	spoolRelay := startLiveRelayIOS(t, "disk")
	offRelay := startLiveRelayIOS(t, "off")
	peer := newTestPeerIOS(t, "iOS-Watch")

	// Wrapped synctool:// URI with spaces, tabs, and CRLF must normalize cleanly.
	wrapped := "  SYNCTOOL://" + spoolRelay[len("synctool://"):len("synctool://")+12] + "\r\n  \t" + spoolRelay[len("synctool://")+12:] + "  "
	if _, err := peer.mgr.SetCustomRelay(peer.store, wrapped); err != nil {
		t.Fatalf("SetCustomRelay with wrapped URI failed: %v", err)
	}
	if _, err := peer.mgr.TestRelay(context.Background(), peer.store, wrapped); err != nil {
		t.Fatalf("TestRelay with wrapped URI failed: %v", err)
	}
	if _, _, _, err := validateCodeOrPairURI("  synctool://pair?v=1&\nr=ABCD2345\t&m=2&p=pair  "); err != nil {
		t.Fatalf("validateCodeOrPairURI with wrapped pair URI failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start watch on --spool=off relay: watchDesired stays true even if watch goroutine exits.
	if _, err := peer.mgr.SetCustomRelay(peer.store, offRelay); err != nil {
		t.Fatalf("SetCustomRelay(off) failed: %v", err)
	}
	if err := peer.mgr.StartWatchInbox(ctx, peer.store); err != nil {
		t.Fatalf("StartWatchInbox failed: %v", err)
	}
	peer.mgr.watchMu.Lock()
	desiredBeforeSwitch := peer.mgr.watchDesired
	peer.mgr.watchMu.Unlock()
	if !desiredBeforeSwitch {
		t.Fatal("expected watchDesired=true")
	}

	// Switching to spool=disk relay must restart WatchInbox cleanly.
	if _, err := peer.mgr.SetCustomRelay(peer.store, spoolRelay); err != nil {
		t.Fatalf("SetCustomRelay(disk) failed: %v", err)
	}
	peer.mgr.watchMu.Lock()
	activeAfterSwitch := peer.mgr.watchCancel != nil && peer.mgr.watchDesired
	peer.mgr.watchMu.Unlock()
	if !activeAfterSwitch {
		t.Fatal("expected WatchInbox restarted on SetCustomRelay")
	}

	// SetDeviceLabel with 0 active flows must close old client/tempDir immediately and restart WatchInbox.
	peer.mgr.mu.Lock()
	oldTmp := peer.mgr.activeTempDir
	peer.mgr.mu.Unlock()
	if err := peer.mgr.SetDeviceLabel(peer.store, "iPad-Pro"); err != nil {
		t.Fatalf("SetDeviceLabel failed: %v", err)
	}
	peer.mgr.mu.Lock()
	retiredCount := len(peer.mgr.retiredClients) + len(peer.mgr.retiredTempDirs)
	peer.mgr.mu.Unlock()
	if retiredCount != 0 {
		t.Fatalf("expected 0 retired clients/tempDirs when no active flows, got %d", retiredCount)
	}
	if oldTmp != "" {
		if _, statErr := os.Stat(oldTmp); !os.IsNotExist(statErr) {
			t.Fatalf("expected old tempDir %q removed immediately", oldTmp)
		}
	}
	peer.mgr.watchMu.Lock()
	activeAfterLabel := peer.mgr.watchCancel != nil && peer.mgr.watchDesired
	peer.mgr.watchMu.Unlock()
	if !activeAfterLabel {
		t.Fatal("expected WatchInbox restarted after SetDeviceLabel")
	}

	// PauseWatchInbox -> cancels active stream while keeping watchDesired=true; ResumeWatchInbox -> restarts it.
	peer.mgr.PauseWatchInbox()
	peer.mgr.watchMu.Lock()
	pausedOK := peer.mgr.watchPaused && peer.mgr.watchDesired && peer.mgr.watchCancel == nil
	peer.mgr.watchMu.Unlock()
	if !pausedOK {
		t.Fatal("expected PauseWatchInbox to cancel watch while keeping watchDesired=true")
	}
	peer.mgr.ResumeWatchInbox()
	peer.mgr.watchMu.Lock()
	resumedOK := !peer.mgr.watchPaused && peer.mgr.watchDesired && peer.mgr.watchCancel != nil
	peer.mgr.watchMu.Unlock()
	if !resumedOK {
		t.Fatal("expected ResumeWatchInbox to restore active watch")
	}

	// StopWatchInbox clears watchDesired so ResumeWatchInbox/RestartWatchInboxIfDesired do not restart.
	peer.mgr.StopWatchInbox()
	peer.mgr.ResumeWatchInbox()
	peer.mgr.RestartWatchInboxIfDesired()
	peer.mgr.watchMu.Lock()
	stoppedOK := !peer.mgr.watchDesired && peer.mgr.watchCancel == nil
	peer.mgr.watchMu.Unlock()
	if !stoppedOK {
		t.Fatal("expected StopWatchInbox to stay stopped across Resume/Restart")
	}
}

func TestReadyPreviewCancelAndMultiEvictionPurgesStagedPreviews(t *testing.T) {
	var mu sync.Mutex
	cleared := make(map[string]int)
	mgr := NewManager(nil, nil)
	mgr.SetPreviewClearer(func(previewID string) {
		mu.Lock()
		cleared[previewID]++
		mu.Unlock()
	})

	// 1. CancelFlow on ready_preview must clear Preview and transition State -> "cancelled".
	f1 := mgr.registerFlow("receive", "responder", 1, nil)
	mgr.updateFlow(f1, func(st *models.SyncFlowStatus) bool {
		st.State = "ready_preview"
		st.Preview = &models.SyncReceivePreview{PreviewID: "pv-cancel-single"}
		return true
	})
	if err := mgr.CancelFlow(f1.sessionID); err != nil {
		t.Fatalf("CancelFlow failed: %v", err)
	}
	st1, err := mgr.GetFlowStatus(f1.sessionID)
	if err != nil {
		t.Fatalf("GetFlowStatus failed: %v", err)
	}
	if st1.State != "cancelled" || st1.Preview != nil {
		t.Fatalf("expected ready_preview flow to become cancelled with nil Preview, got %+v", st1)
	}

	// 2. cancelAllFlows on ready_preview must clear Preview and transition State -> "cancelled".
	f2 := mgr.registerFlow("receive", "responder", 1, nil)
	mgr.updateFlow(f2, func(st *models.SyncFlowStatus) bool {
		st.State = "ready_preview"
		st.Preview = &models.SyncReceivePreview{PreviewID: "pv-cancel-all"}
		return true
	})
	mgr.cancelAllFlows("保险库已锁定")
	snap2 := f2.snapshot()
	if snap2.State != "cancelled" || snap2.Preview != nil || snap2.Message != "保险库已锁定" {
		t.Fatalf("expected cancelAllFlows to transition ready_preview -> cancelled, got %+v", snap2)
	}

	// 3. Multi-eviction in registerFlow when len(m.flows) > maxTrackedFlows must clear every evicted preview ID.
	mgr.flowMu.Lock()
	for i := 0; i < maxTrackedFlows+2; i++ {
		id := fmt.Sprintf("pre-evict-%02d", i)
		pvID := fmt.Sprintf("pv-evict-%02d", i)
		mgr.flows[id] = &flowSession{
			sessionID: id,
			createdAt: time.Now().Add(time.Duration(i) * time.Millisecond),
			status: models.SyncFlowStatus{
				SessionID: id,
				State:     "ready_preview",
				Preview:   &models.SyncReceivePreview{PreviewID: pvID},
			},
		}
	}
	mgr.flowMu.Unlock()

	_ = mgr.registerFlow("receive", "responder", 1, nil)

	mu.Lock()
	defer mu.Unlock()
	for _, wantID := range []string{"pv-cancel-single", "pv-cancel-all", "pv-evict-00", "pv-evict-01", "pv-evict-02"} {
		if cleared[wantID] != 1 {
			t.Fatalf("expected preview %q cleared once, got %d (all=%v)", wantID, cleared[wantID], cleared)
		}
	}
}

func TestDefaultDisabledRelayFailClosedUnlockAndCustomFallback(t *testing.T) {
	customURI := startLiveRelayIOS(t, "disk")
	defaultURI := startLiveRelayIOS(t, "disk")
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", defaultURI)

	vp := filepath.Join(testTempDir(t), "vault_gate.gsv")
	store, err := vault.Open(vp, nil)
	if err != nil {
		t.Fatalf("vault.Open failed: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = store.Close()
		}
	}()
	mgr := NewManager(nil, nil)
	defer mgr.CloseAllOnLock()
	ctx := context.Background()

	// 1. Out-of-the-box default is "disabled" with zero network dials.
	ov, err := mgr.GetOverview(store)
	if err != nil || ov.Relay.Mode != "disabled" || ov.Relay.OfficialUnlocked || ov.Relay.Endpoint != "" {
		t.Fatalf("expected out-of-the-box disabled relay overview, got %+v err=%v", ov, err)
	}
	if items, err := mgr.ListInbox(ctx, store); err != nil || len(items) != 0 {
		t.Fatalf("expected ListInbox when disabled to return empty slice without error, got %+v err=%v", items, err)
	}
	if err := mgr.StartWatchInbox(ctx, store); err != nil {
		t.Fatalf("expected StartWatchInbox when disabled to succeed without dialing, got %v", err)
	}
	mgr.watchMu.Lock()
	disabledWatchOK := mgr.watchDesired && mgr.watchCancel == nil
	mgr.watchMu.Unlock()
	mgr.mu.Lock()
	disabledNoClient := mgr.activeClient == nil
	mgr.mu.Unlock()
	if !disabledWatchOK || !disabledNoClient {
		t.Fatalf("expected watchDesired=true with nil watchCancel and nil activeClient when disabled")
	}

	// 2. Active operations fail fast with "未配置同步中继" when disabled.
	checkDisabledErr := func(name string, got error) {
		t.Helper()
		if got == nil || got.Error() != "未配置同步中继" {
			t.Fatalf("%s: expected 未配置同步中继, got %v", name, got)
		}
	}
	_, err = mgr.TestRelay(ctx, store, "")
	checkDisabledErr("TestRelay(empty)", err)
	_, _, _, err = mgr.getOrCreateClient(store)
	checkDisabledErr("getOrCreateClient", err)
	_, err = mgr.StartDeviceBind(ctx, store, 1, false)
	checkDisabledErr("StartDeviceBind", err)
	_, err = mgr.AcceptDeviceBind(ctx, store, "ABCD-2345")
	checkDisabledErr("AcceptDeviceBind", err)
	_, err = mgr.StartOneShotSend(ctx, store, 1, false)
	checkDisabledErr("StartOneShotSend", err)
	_, err = mgr.StartReceive(ctx, store, "ABCD-2345")
	checkDisabledErr("StartReceive", err)
	_, err = mgr.SendToDevice(ctx, store, "peer-dev", "auto")
	checkDisabledErr("SendToDevice", err)
	_, err = mgr.ApplyInboxItem(ctx, store, "item-1", "merge")
	checkDisabledErr("ApplyInboxItem", err)
	err = mgr.DismissInboxItem(ctx, store, "item-1")
	checkDisabledErr("DismissInboxItem", err)

	// 3. Self-hosted custom relay tests and saves without needing unlock code; clearing returns to "disabled".
	if ping, err := mgr.TestRelay(ctx, store, customURI); err != nil || ping.SpoolMode != "disk" {
		t.Fatalf("TestRelay(customURI) while disabled failed: %+v err=%v", ping, err)
	}
	stCustom, err := mgr.SetCustomRelay(store, customURI)
	if err != nil || stCustom.Mode != "custom" || stCustom.OfficialUnlocked {
		t.Fatalf("SetCustomRelay failed: %+v err=%v", stCustom, err)
	}
	mgr.watchMu.Lock()
	watchStartedOnCustom := mgr.watchDesired && mgr.watchCancel != nil
	mgr.watchMu.Unlock()
	if !watchStartedOnCustom {
		t.Fatal("expected desired WatchInbox to start automatically once custom relay is configured")
	}

	stCleared, err := mgr.SetCustomRelay(store, "")
	if err != nil || stCleared.Mode != "disabled" || stCleared.OfficialUnlocked {
		t.Fatalf("expected clearing custom relay before unlock to return disabled, got %+v err=%v", stCleared, err)
	}
	mgr.watchMu.Lock()
	watchStoppedOnDisabled := mgr.watchDesired && mgr.watchCancel == nil
	mgr.watchMu.Unlock()
	if !watchStoppedOnDisabled {
		t.Fatal("expected clearing custom relay back to disabled to stop active watch stream")
	}

	// 4. Wrong unlock codes return "口令错误"; correct code "1001xxbox" unlocks official relay and clears custom relay.
	for _, bad := range []string{"", "   ", "wrong", "1001xxboX", "1001xxbox!"} {
		if _, err := mgr.UnlockOfficialRelay(store, bad); err == nil || err.Error() != "口令错误" {
			t.Fatalf("expected UnlockOfficialRelay(%q) -> 口令错误, got %v", bad, err)
		}
	}
	if _, err := mgr.SetCustomRelay(store, customURI); err != nil {
		t.Fatalf("re-set custom relay failed: %v", err)
	}
	stUnlocked, err := mgr.UnlockOfficialRelay(store, "  1001xxbox  ")
	if err != nil || stUnlocked.Mode != "default" || !stUnlocked.OfficialUnlocked {
		t.Fatalf("UnlockOfficialRelay(1001xxbox) failed: %+v err=%v", stUnlocked, err)
	}
	if pingDef, err := mgr.TestRelay(ctx, store, ""); err != nil || pingDef.SpoolMode != "disk" {
		t.Fatalf("TestRelay(empty) after unlock failed: %+v err=%v", pingDef, err)
	}

	// Custom relay after unlock keeps OfficialUnlocked=true, and clearing custom relay restores "default".
	stCustom2, err := mgr.SetCustomRelay(store, customURI)
	if err != nil || stCustom2.Mode != "custom" || !stCustom2.OfficialUnlocked {
		t.Fatalf("expected custom relay with OfficialUnlocked=true, got %+v err=%v", stCustom2, err)
	}
	stRestored, err := mgr.SetCustomRelay(store, "")
	if err != nil || stRestored.Mode != "default" || !stRestored.OfficialUnlocked {
		t.Fatalf("expected clearing custom relay after unlock to restore default, got %+v err=%v", stRestored, err)
	}

	// 5. Persistence across close & reopen.
	mgr.CloseAllOnLock()
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close failed: %v", err)
	}
	closed = true

	reopened, err := vault.Open(vp, nil)
	if err != nil {
		t.Fatalf("reopen vault failed: %v", err)
	}
	defer reopened.Close()
	ovReopen, err := mgr.GetOverview(reopened)
	if err != nil || ovReopen.Relay.Mode != "default" || !ovReopen.Relay.OfficialUnlocked {
		t.Fatalf("expected unlocked official relay persisted across reopen, got %+v err=%v", ovReopen, err)
	}
}
