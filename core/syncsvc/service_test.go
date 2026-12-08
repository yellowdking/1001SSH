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
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"github.com/yellowdking/GravitySSH/core/vault"
	"github.com/yellowdking/synctool/sdk/go/client"
	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

var testRelayBinPath string

func findGoExecutable() string {
	var candidates []string
	if goroot := runtime.GOROOT(); goroot != "" {
		exe := "go"
		if runtime.GOOS == "windows" {
			exe = "go.exe"
		}
		candidates = append(candidates, filepath.Join(goroot, "bin", exe))
	}
	candidates = append(candidates,
		`C:\Users\me\go\pkg\mod\golang.org\toolchain@v0.0.1-go1.26.0.windows-amd64\bin\go.exe`,
		`C:\Users\me\AppData\Local\GravitySSHTools\go\bin\go.exe`,
	)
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

func TestMain(m *testing.M) {
	tmpBuildDir, err := os.MkdirTemp("", "gssh-synctool-relay-bin-*")
	if err == nil {
		goExe := findGoExecutable()
		binName := "synctool-relay"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		binPath := filepath.Join(tmpBuildDir, binName)
		buildCmd := exec.Command(goExe, "build", "-o", binPath, "github.com/yellowdking/synctool/cmd/synctool-relay")
		if bOut, bErr := buildCmd.CombinedOutput(); bErr == nil {
			testRelayBinPath = binPath
		} else {
			fmt.Fprintf(os.Stderr, "build synctool-relay failed: %v\n%s\n", bErr, string(bOut))
		}
	}

	code := m.Run()
	if tmpBuildDir != "" {
		_ = os.RemoveAll(tmpBuildDir)
	}
	os.Exit(code)
}

func startLiveRelay(t *testing.T, spoolMode string) string {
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

	dataDir := t.TempDir()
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
	serveArgs := []string{
		"serve",
		"--listen", addr,
		"--public-host", "127.0.0.1",
		"--profile", "standard",
		"--spool", spoolMode,
		"--data-dir", dataDir,
	}
	if spoolMode == "disk" {
		serveArgs = append(serveArgs, "--spool-ephemeral-wrap")
	}
	serveCmd := exec.CommandContext(ctx, testRelayBinPath, serveArgs...)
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

func testSyncTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		for range 30 {
			if os.RemoveAll(dir) == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return dir
}

func newTestPeer(t *testing.T, label string) *testPeer {
	t.Helper()
	store, err := vault.Open(filepath.Join(testSyncTempDir(t), "vault.gsv"), nil)
	if err != nil {
		t.Fatalf("vault.Open: %v", err)
	}
	p := &testPeer{
		store:    store,
		previews: make(map[string]models.SyncBundle),
	}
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
	t.Cleanup(func() {
		p.mgr.CloseAllOnLock()
		_ = store.Close()
	})
	return p
}

func seedVaultSample(t *testing.T, st *vault.Store) models.SSHKeyMeta {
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

func waitFlowState(t *testing.T, mgr *Manager, sessionID string, wantStates ...string) models.SyncFlowStatus {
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

func TestParcelCodecAlwaysTwoPartRoleFallbacksAndBombGuard(t *testing.T) {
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

func TestDefaultDisabledRelayGateFailClosedAndUnlockLifecycle(t *testing.T) {
	if got := sha256.Sum256([]byte("1001xxbox")); got != officialRelayUnlockCodeSHA256 {
		t.Fatalf("SHA-256 digest mismatch for official unlock code: got %x, table %x", got, officialRelayUnlockCodeSHA256)
	}

	// Point SYNCTOOL_DEFAULT_RELAY_URI at a TCP accept-counter listener so ANY accidental default dial is caught immediately!
	var dialHits atomic.Int32
	trapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen trap: %v", err)
	}
	defer trapLn.Close()
	go func() {
		for {
			conn, aErr := trapLn.Accept()
			if aErr != nil {
				return
			}
			dialHits.Add(1)
			_ = conn.Close()
		}
	}()
	trapURI := fmt.Sprintf(
		"synctool://relay?v=1&u=%s&pin=%s#k=%s",
		"https%3A%2F%2F"+strings.ReplaceAll(trapLn.Addr().String(), ":", "%3A"),
		strings.Repeat("ab", 32),
		strings.Repeat("K", 43),
	)
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", trapURI)

	peer := newTestPeer(t, "Fresh-Disabled-Peer")
	ctx := context.Background()

	// 1. Out-of-the-box overview & status must be mode="disabled", officialUnlocked=false, zero dials.
	relSt, err := peer.mgr.GetRelayStatus(peer.store)
	if err != nil || relSt.Mode != "disabled" || relSt.OfficialUnlocked || relSt.Endpoint != "" {
		t.Fatalf("expected GetRelayStatus disabled, got %+v err=%v", relSt, err)
	}
	ov, err := peer.mgr.GetOverview(peer.store)
	if err != nil || ov.Relay.Mode != "disabled" || ov.Relay.OfficialUnlocked {
		t.Fatalf("expected GetOverview disabled, got %+v err=%v", ov, err)
	}

	// 2. WatchInbox and ListInbox while disabled must succeed cleanly with zero network traffic!
	if err := peer.mgr.StartWatchInbox(ctx, peer.store); err != nil {
		t.Fatalf("StartWatchInbox while disabled failed: %v", err)
	}
	peer.mgr.watchMu.Lock()
	wd, wc := peer.mgr.watchDesired, peer.mgr.watchCancel
	peer.mgr.watchMu.Unlock()
	if !wd || wc != nil {
		t.Fatalf("expected watchDesired=true and watchCancel=nil while disabled, got desired=%v cancel=%v", wd, wc != nil)
	}
	inbox, err := peer.mgr.ListInbox(ctx, peer.store)
	if err != nil || len(inbox) != 0 {
		t.Fatalf("expected empty ListInbox without error while disabled, got %+v err=%v", inbox, err)
	}

	// 3. All active relay operations must fail fast with "未配置同步中继" and ZERO network connections!
	disabledOps := []struct {
		name string
		fn   func() error
	}{
		{"TestRelayEmpty", func() error { _, e := peer.mgr.TestRelay(ctx, peer.store, ""); return e }},
		{"StartDeviceBind", func() error { _, e := peer.mgr.StartDeviceBind(ctx, peer.store, 1, false); return e }},
		{"AcceptDeviceBindRoom", func() error { _, e := peer.mgr.AcceptDeviceBind(ctx, peer.store, "01AB-9XYZ"); return e }},
		{"StartOneShotSend", func() error { _, e := peer.mgr.StartOneShotSend(ctx, peer.store, 1, false); return e }},
		{"StartReceiveRoom", func() error { _, e := peer.mgr.StartReceive(ctx, peer.store, "01AB-9XYZ"); return e }},
		{"SendToDevice", func() error {
			_, e := peer.mgr.SendToDevice(ctx, peer.store, strings.Repeat("a1", 16), "auto")
			return e
		}},
		{"ApplyInboxItem", func() error { _, e := peer.mgr.ApplyInboxItem(ctx, peer.store, "item-1", "merge"); return e }},
		{"DismissInboxItem", func() error { return peer.mgr.DismissInboxItem(ctx, peer.store, "item-1") }},
		{"RevokeDevice", func() error { return peer.mgr.RevokeDevice(ctx, peer.store, strings.Repeat("a1", 16)) }},
	}
	for _, op := range disabledOps {
		gotErr := op.fn()
		if gotErr == nil || gotErr.Error() != "未配置同步中继" {
			t.Fatalf("%s: expected 未配置同步中继, got %v", op.name, gotErr)
		}
	}
	if _, err := peer.mgr.UnlockOfficialRelay(peer.store, "wrong-code"); err == nil || err.Error() != "口令错误" {
		t.Fatalf("expected 口令错误 on wrong code, got %v", err)
	}
	if hits := dialHits.Load(); hits != 0 {
		t.Fatalf("CRITICAL: expected 0 network dials while relay mode is disabled, got %d!", hits)
	}

	// 4. Custom relay TestRelay(rawURI) & SetCustomRelay(rawURI) work WITHOUT unlocking official relay,
	//    and clearing custom relay transitions back to "disabled" while stopping active WatchInbox stream!
	customURI := startLiveRelay(t, "disk")
	if ping, err := peer.mgr.TestRelay(ctx, peer.store, customURI); err != nil || ping.SpoolMode != "disk" {
		t.Fatalf("TestRelay(customURI) while disabled failed: %+v err=%v", ping, err)
	}
	customSt, err := peer.mgr.SetCustomRelay(peer.store, customURI)
	if err != nil || customSt.Mode != "custom" || customSt.OfficialUnlocked {
		t.Fatalf("SetCustomRelay(customURI) failed: %+v err=%v", customSt, err)
	}
	clearedSt, err := peer.mgr.SetCustomRelay(peer.store, "")
	if err != nil || clearedSt.Mode != "disabled" || clearedSt.OfficialUnlocked {
		t.Fatalf("expected SetCustomRelay('') to return to disabled when not unlocked, got %+v err=%v", clearedSt, err)
	}
	peer.mgr.watchMu.Lock()
	wdAfterClear, wcAfterClear := peer.mgr.watchDesired, peer.mgr.watchCancel
	peer.mgr.watchMu.Unlock()
	if !wdAfterClear || wcAfterClear != nil {
		t.Fatalf("expected active watch stream stopped (watchCancel=nil) while keeping watchDesired=true, got desired=%v cancel=%v", wdAfterClear, wcAfterClear != nil)
	}
	if hits := dialHits.Load(); hits != 0 {
		t.Fatalf("expected 0 dials to default trap relay during custom lifecycle, got %d", hits)
	}

	// 5. Point default env at live relay, set custom relay first, then UnlockOfficialRelay("1001xxbox"):
	//    must clear custom relay, activate mode="default", and revive WatchInbox!
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", customURI)
	if _, err := peer.mgr.SetCustomRelay(peer.store, customURI); err != nil {
		t.Fatal(err)
	}
	unlockedSt, err := peer.mgr.UnlockOfficialRelay(peer.store, "1001xxbox")
	if err != nil || unlockedSt.Mode != "default" || !unlockedSt.OfficialUnlocked {
		t.Fatalf("UnlockOfficialRelay('1001xxbox') failed: %+v err=%v", unlockedSt, err)
	}
	if customProf, _ := peer.store.SyncKeyStore().GetCustomRelay(); customProf != nil {
		t.Fatalf("expected UnlockOfficialRelay to clear custom relay, got %+v", customProf)
	}
	if ping, err := peer.mgr.TestRelay(ctx, peer.store, ""); err != nil || ping.SpoolMode != "disk" {
		t.Fatalf("TestRelay('') after unlock failed: %+v err=%v", ping, err)
	}
}

func TestLiveRelayE2EOneshotQRAndSASAndPairedSpoolWatchAckRevoke(t *testing.T) {
	relayURI := startLiveRelay(t, "disk")
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", relayURI)

	alice := newTestPeer(t, "Alice-PC")
	bob := newTestPeer(t, "Bob-Laptop")
	if initOv, err := alice.mgr.GetOverview(alice.store); err != nil || initOv.Relay.Mode != "disabled" {
		t.Fatalf("expected fresh Alice peer disabled before unlock, got %+v err=%v", initOv, err)
	}
	if _, err := alice.mgr.UnlockOfficialRelay(alice.store, "1001xxbox"); err != nil {
		t.Fatalf("UnlockOfficialRelay Alice failed: %v", err)
	}
	if _, err := bob.mgr.UnlockOfficialRelay(bob.store, "1001xxbox"); err != nil {
		t.Fatalf("UnlockOfficialRelay Bob failed: %v", err)
	}
	keyMeta := seedVaultSample(t, alice.store)

	// Ping check & secret redaction verification
	pingInfo, err := alice.mgr.TestRelay(context.Background(), alice.store, "")
	if err != nil || pingInfo.SpoolMode != "disk" || pingInfo.CertExpiresAt == "" {
		t.Fatalf("TestRelay failed: %+v err=%v", pingInfo, err)
	}
	ovA, err := alice.mgr.GetOverview(alice.store)
	if err != nil {
		t.Fatalf("GetOverview failed: %v", err)
	}
	ovBytes, _ := json.Marshal(ovA)
	if strings.Contains(string(ovBytes), "#k=") || !strings.Contains(ovA.Relay.RedactedURI, "#[REDACTED]") {
		t.Fatalf("GetOverview leaked #k= or missed #[REDACTED]: %s", string(ovBytes))
	}

	// 1. Mode 1 One-Shot QR (m=1)
	ctx := context.Background()
	send1, err := alice.mgr.StartOneShotSend(ctx, alice.store, 1, false)
	if err != nil || send1.PairURI == "" || send1.ServerCount != 1 || send1.KeyCount != 1 {
		t.Fatalf("StartOneShotSend m=1 failed: %+v err=%v", send1, err)
	}
	recv1, err := bob.mgr.StartReceive(ctx, bob.store, send1.PairURI)
	if err != nil {
		t.Fatalf("StartReceive m=1 failed: %v", err)
	}
	recv1Final := waitFlowState(t, bob.mgr, recv1.SessionID, "ready_preview")
	waitFlowState(t, alice.mgr, send1.SessionID, "completed")
	if recv1Final.Preview == nil || recv1Final.Preview.ServerCount != 1 {
		t.Fatalf("expected preview with 1 server, got %+v", recv1Final.Preview)
	}

	// 2. Mode 2 One-Shot SAS (m=2) with 1 wrong initiator attempt + mandatory Responder ConfirmSAS
	send2, err := alice.mgr.StartOneShotSend(ctx, alice.store, 2, false)
	if err != nil || send2.RoomCode == "" {
		t.Fatalf("StartOneShotSend m=2 failed: %+v err=%v", send2, err)
	}
	recv2, err := bob.mgr.StartReceive(ctx, bob.store, send2.RoomCode)
	if err != nil {
		t.Fatalf("StartReceive m=2 failed: %v", err)
	}
	bobSASState := waitFlowState(t, bob.mgr, recv2.SessionID, "awaiting_sas_confirm")
	aliceSASState := waitFlowState(t, alice.mgr, send2.SessionID, "awaiting_sas_input")
	if len(bobSASState.SAS) != 6 || aliceSASState.SASAttemptsRemaining != 3 {
		t.Fatalf("unexpected SAS states: bob=%+v alice=%+v", bobSASState, aliceSASState)
	}
	// Approve on Responder
	if err := bob.mgr.ConfirmSAS(recv2.SessionID, true); err != nil {
		t.Fatalf("ConfirmSAS(true) failed: %v", err)
	}
	// Submit 1 wrong SAS on Initiator -> must decrement attempts to 2 without burning room yet!
	wrongSAS := "000000"
	if bobSASState.SAS == wrongSAS {
		wrongSAS = "999999"
	}
	if err := alice.mgr.SubmitSASInput(send2.SessionID, wrongSAS); err != nil {
		t.Fatalf("SubmitSASInput wrong failed: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, _ := alice.mgr.GetFlowStatus(send2.SessionID)
		if st.State == "awaiting_sas_input" && st.SASAttemptsRemaining == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Now submit matching 6-digit SAS -> transfer completes!
	if err := alice.mgr.SubmitSASInput(send2.SessionID, bobSASState.SAS); err != nil {
		t.Fatalf("SubmitSASInput correct failed: %v", err)
	}
	waitFlowState(t, bob.mgr, recv2.SessionID, "ready_preview")
	waitFlowState(t, alice.mgr, send2.SessionID, "completed")

	// 3. Bidirectional Device Bind (custom relay 1-scan import via includeRelay=true!) + 0-RTT Spool + Watch + ACK + Dismiss + Revoke
	charlie := newTestPeer(t, "Charlie-Phone")
	// Configure Alice with explicit custom relay, leave Charlie on broken default env to prove 1-scan import!
	if _, err := alice.mgr.SetCustomRelay(alice.store, relayURI); err != nil {
		t.Fatalf("SetCustomRelay on Alice failed: %v", err)
	}
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", "")

	bindOffer, err := alice.mgr.StartDeviceBind(ctx, alice.store, 1, true)
	if err != nil {
		t.Fatalf("StartDeviceBind failed: %v", err)
	}
	bindAccept, err := charlie.mgr.AcceptDeviceBind(ctx, charlie.store, bindOffer.PairURI)
	if err != nil {
		t.Fatalf("AcceptDeviceBind failed: %v", err)
	}
	waitFlowState(t, alice.mgr, bindOffer.SessionID, "completed")
	charlieDone := waitFlowState(t, charlie.mgr, bindAccept.SessionID, "completed")
	if charlieDone.PairedDevice == nil || charlieDone.PairedDevice.Label != "Alice-PC" {
		t.Fatalf("unexpected paired device on Charlie: %+v", charlieDone.PairedDevice)
	}
	ovCharlie, err := charlie.mgr.GetOverview(charlie.store)
	if err != nil || ovCharlie.Relay.Mode != "custom" || len(ovCharlie.PairedDevices) != 1 {
		t.Fatalf("expected Charlie to auto-import custom relay and 1 paired device: %+v err=%v", ovCharlie, err)
	}

	// Start WatchInbox on Charlie before Alice pushes 0-RTT spool parcel!
	if err := charlie.mgr.StartWatchInbox(ctx, charlie.store); err != nil {
		t.Fatalf("StartWatchInbox failed: %v", err)
	}
	pushRes, err := alice.mgr.SendToDevice(ctx, alice.store, ovCharlie.LocalDeviceID, "auto")
	if err != nil || pushRes.Status != "sent_spool" || pushRes.MsgID == "" {
		t.Fatalf("SendToDevice spool failed: %+v err=%v", pushRes, err)
	}

	// Verify WatchInbox emitted "sync:inbox_updated".
	watchDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(watchDeadline) {
		charlie.mu.Lock()
		hits := charlie.inboxHits
		charlie.mu.Unlock()
		if hits > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	charlie.mu.Lock()
	gotInboxWatch := charlie.inboxHits
	charlie.mu.Unlock()
	if gotInboxWatch == 0 {
		t.Fatal("expected WatchInbox to emit sync:inbox_updated event")
	}

	// Phase-1 ListInbox returns counts without downloading blob; ApplyInboxItem imports & burns!
	items, err := charlie.mgr.ListInbox(ctx, charlie.store)
	if err != nil || len(items) != 1 || items[0].ServerCount != 1 || items[0].KeyCount != 1 || items[0].SenderLabel != "Alice-PC" {
		t.Fatalf("unexpected ListInbox items: %+v err=%v", items, err)
	}
	impSum, err := charlie.mgr.ApplyInboxItem(ctx, charlie.store, items[0].ItemID, "merge")
	if err != nil || impSum.ServersAdded != 1 || impSum.KeysAdded != 1 {
		t.Fatalf("ApplyInboxItem failed: %+v err=%v", impSum, err)
	}
	if len(charlie.store.ListServers()) != 1 || charlie.store.ListSSHKeys()[0].Fingerprint != keyMeta.Fingerprint {
		t.Fatal("imported Charlie vault contents mismatch")
	}
	afterApply, err := charlie.mgr.ListInbox(ctx, charlie.store)
	if err != nil || len(afterApply) != 0 {
		t.Fatalf("expected empty inbox after ACK burn, got %+v err=%v", afterApply, err)
	}

	// Push a second item and DismissInboxItem (zero-blob direct /ack burn)!
	if _, err := alice.mgr.SendToDevice(ctx, alice.store, ovCharlie.LocalDeviceID, "spool"); err != nil {
		t.Fatalf("second SendToDevice failed: %v", err)
	}
	items2, err := charlie.mgr.ListInbox(ctx, charlie.store)
	if err != nil || len(items2) != 1 {
		t.Fatalf("expected 1 item before dismiss, got %+v err=%v", items2, err)
	}
	if err := charlie.mgr.DismissInboxItem(ctx, charlie.store, items2[0].ItemID); err != nil {
		t.Fatalf("DismissInboxItem failed: %v", err)
	}
	if rem, err := charlie.mgr.ListInbox(ctx, charlie.store); err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 items after DismissInboxItem, got %+v err=%v", rem, err)
	}

	// Revoke Alice on Charlie -> Alice's next spool push must be rejected by relay!
	ovAlice, _ := alice.mgr.GetOverview(alice.store)
	if err := charlie.mgr.RevokeDevice(ctx, charlie.store, ovAlice.LocalDeviceID); err != nil {
		t.Fatalf("RevokeDevice failed: %v", err)
	}
	if _, err := alice.mgr.SendToDevice(ctx, alice.store, ovCharlie.LocalDeviceID, "spool"); err == nil {
		t.Fatal("expected spool push using revoked deposit_token to be rejected")
	}
}

func TestLiveRelaySpoolOffSuggestPipeAndDirectPipeTransfer(t *testing.T) {
	noSpoolURI := startLiveRelay(t, "off")
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", noSpoolURI)

	alice := newTestPeer(t, "Alice-NoSpool")
	bob := newTestPeer(t, "Bob-NoSpool")
	if _, err := alice.mgr.UnlockOfficialRelay(alice.store, "1001xxbox"); err != nil {
		t.Fatalf("UnlockOfficialRelay Alice-NoSpool failed: %v", err)
	}
	if _, err := bob.mgr.UnlockOfficialRelay(bob.store, "1001xxbox"); err != nil {
		t.Fatalf("UnlockOfficialRelay Bob-NoSpool failed: %v", err)
	}
	seedVaultSample(t, alice.store)
	ctx := context.Background()

	// Pair over --spool=off relay
	bOffer, err := alice.mgr.StartDeviceBind(ctx, alice.store, 1, false)
	if err != nil {
		t.Fatalf("StartDeviceBind on --spool=off failed: %v", err)
	}
	bAcc, err := bob.mgr.AcceptDeviceBind(ctx, bob.store, bOffer.PairURI)
	if err != nil {
		t.Fatalf("AcceptDeviceBind on --spool=off failed: %v", err)
	}
	waitFlowState(t, alice.mgr, bOffer.SessionID, "completed")
	waitFlowState(t, bob.mgr, bAcc.SessionID, "completed")

	ovBob, _ := bob.mgr.GetOverview(bob.store)
	// "auto" on --spool=off must cleanly return status="suggest_pipe" instead of error!
	autoRes, err := alice.mgr.SendToDevice(ctx, alice.store, ovBob.LocalDeviceID, "auto")
	if err != nil || autoRes.Status != "suggest_pipe" {
		t.Fatalf("expected status='suggest_pipe' on --spool=off relay, got %+v err=%v", autoRes, err)
	}

	// Switching to "pipe" streams 0-RTT direct room transfer end-to-end!
	pipeRes, err := alice.mgr.SendToDevice(ctx, alice.store, ovBob.LocalDeviceID, "pipe")
	if err != nil || pipeRes.Status != "pipe_offer_ready" || pipeRes.PairURI == "" {
		t.Fatalf("SendToDevice('pipe') failed: %+v err=%v", pipeRes, err)
	}
	recvDirect, err := bob.mgr.StartReceive(ctx, bob.store, pipeRes.PairURI)
	if err != nil {
		t.Fatalf("StartReceive direct failed: %v", err)
	}
	directPreview := waitFlowState(t, bob.mgr, recvDirect.SessionID, "ready_preview")
	waitFlowState(t, alice.mgr, pipeRes.SessionID, "completed")
	if directPreview.Preview == nil || directPreview.Preview.ServerCount != 1 {
		t.Fatalf("unexpected direct preview: %+v", directPreview.Preview)
	}
}

func TestFormatSyncErrorMinimalistCopyAndRedaction(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{
			err:  envelope.NewError(envelope.ErrCodeSpoolDisabled, false, 403, "--spool=off on relay", nil),
			want: "当前中继不支持离线暂存，请改用直传",
		},
		{
			err:  envelope.NewError(envelope.ErrCodeCryptoDecryptFailed, false, 0, "chacha20poly1305: message authentication failed", nil),
			want: "数据校验失败，已拒绝导入",
		},
		{
			err:  envelope.NewError(envelope.ErrCodeUnsupportedVersion, false, 0, "unsupported synctool-v1 protocol version 99", nil),
			want: "版本不兼容，请将两端升级至最新版本",
		},
		{
			err:  envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, "spki_pin mode requires SPKI pin #k=SUPER_SECRET_KEY", nil),
			want: "同步链接或中继地址格式无效",
		},
		{
			err:  envelope.NewError(envelope.ErrCodeInterruptedResumable, true, 0, "blob download interrupted with checkpoint saved", nil),
			want: "同步传输中断，请重试",
		},
		{
			err:  envelope.NewError("ERR_FUTURE_V060_WIRE", false, 500, "internal synctool-v1 protocol debug #k=SUPER_SECRET_KEY", nil),
			want: "同步操作失败",
		},
	}
	for _, tc := range cases {
		got := FormatSyncError(tc.err).Error()
		if got != tc.want {
			t.Fatalf("FormatSyncError(%v) = %q, want %q", tc.err, got, tc.want)
		}
		for _, banned := range []string{"--spool", "chacha20", "synctool-v1", "spki_pin", "协议", "SUPER_SECRET_KEY", "ERR_"} {
			if strings.Contains(got, banned) {
				t.Fatalf("FormatSyncError leaked non-minimalist token %q in %q", banned, got)
			}
		}
	}

	allV050Codes := []string{
		envelope.ErrCodeBadRequest,
		envelope.ErrCodeReplayDetected,
		envelope.ErrCodeUnauthorizedToken,
		envelope.ErrCodeSpoolDisabled,
		envelope.ErrCodeDownloadLimitExceeded,
		envelope.ErrCodeNotFound,
		envelope.ErrCodeClockSkew,
		envelope.ErrCodeRoomBusy,
		envelope.ErrCodeInvalidState,
		envelope.ErrCodeConflict,
		envelope.ErrCodeRoomBurned,
		envelope.ErrCodeChunkTooLarge,
		envelope.ErrCodeOfflineQuotaExceeded,
		envelope.ErrCodeRateLimited,
		envelope.ErrCodePipePeerTimeout,
		envelope.ErrCodeRelayUnreachable,
		envelope.ErrCodeTLSPinMismatch,
		envelope.ErrCodeTLSCertInvalid,
		envelope.ErrCodeAuthFailed,
		envelope.ErrCodeHandshakeTimeout,
		envelope.ErrCodeSASMismatch,
		envelope.ErrCodeCryptoHandshakeFailed,
		envelope.ErrCodeCryptoDecryptFailed,
		envelope.ErrCodeCryptoSignatureInvalid,
		envelope.ErrCodeStreamTruncated,
		envelope.ErrCodeMsgReplayDetected,
		envelope.ErrCodeHashMismatch,
		envelope.ErrCodeManifestInvalid,
		envelope.ErrCodeUnsupportedVersion,
		envelope.ErrCodeDeviceUntrusted,
		envelope.ErrCodeInterruptedResumable,
		envelope.ErrCodeURIInvalid,
		envelope.ErrCodeKeystoreError,
		envelope.ErrCodeStorageIO,
		envelope.ErrCodeCancelled,
	}
	for _, code := range allV050Codes {
		got := FormatSyncError(envelope.NewError(code, false, 0, "raw wire debug #k=SEC_KEY", nil)).Error()
		if got == "" || got == "同步操作失败" || strings.Contains(got, "ERR_") || strings.Contains(got, "SEC_KEY") || strings.Contains(got, "raw wire") {
			t.Fatalf("code %s was not mapped cleanly to minimalist Chinese copy: %q", code, got)
		}
	}
}

func TestLiveOfficialRelayWhenRequested(t *testing.T) {
	if os.Getenv("GSSH_LIVE_OFFICIAL_RELAY") != "1" {
		t.Skip("skipping live official relay check (set GSSH_LIVE_OFFICIAL_RELAY=1 to enable)")
	}
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", "")
	prof, err := BuiltInRelayProfile()
	if err != nil {
		t.Fatalf("BuiltInRelayProfile failed: %v", err)
	}
	if prof.Endpoint != "https://62.234.66.51:36125" {
		t.Fatalf("unexpected built-in endpoint: %s", prof.Endpoint)
	}
	if prof.SPKISHA256 != "18f6783428fa59c878547fdd29b5de971c8b67d8ba5c129bcad3234568a32b27" {
		t.Fatalf("unexpected built-in SPKI pin: %s", prof.SPKISHA256)
	}

	cli, err := client.New(client.Config{
		AppID:    AppID,
		Platform: currentSyncPlatform(),
		Relay:    prof,
		KeyStore: envelope.NewMemoryKeyStore(),
	})
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pingRes, err := cli.Ping(ctx)
	if err != nil {
		t.Fatalf("live Ping failed: %v", err)
	}
	capsRes, err := cli.Capabilities(ctx)
	if err != nil {
		t.Fatalf("live Capabilities failed: %v", err)
	}

	store, err := vault.Open(filepath.Join(testSyncTempDir(t), "live_check.gsv"), nil)
	if err != nil {
		t.Fatalf("vault.Open failed: %v", err)
	}
	defer store.Close()
	mgr := NewManager(nil, nil)
	if initOv, err := mgr.GetOverview(store); err != nil || initOv.Relay.Mode != "disabled" || initOv.Relay.OfficialUnlocked {
		t.Fatalf("expected fresh live_check store to default to disabled, got %+v err=%v", initOv, err)
	}
	if _, err := mgr.TestRelay(ctx, store, ""); err == nil || err.Error() != "未配置同步中继" {
		t.Fatalf("expected TestRelay('') before unlock to fail with 未配置同步中继, got %v", err)
	}
	if _, err := mgr.UnlockOfficialRelay(store, "wrong"); err == nil || err.Error() != "口令错误" {
		t.Fatalf("expected UnlockOfficialRelay('wrong') to fail with 口令错误, got %v", err)
	}
	if relSt, err := mgr.UnlockOfficialRelay(store, "1001xxbox"); err != nil || relSt.Mode != "default" || !relSt.OfficialUnlocked {
		t.Fatalf("UnlockOfficialRelay('1001xxbox') failed: %+v err=%v", relSt, err)
	}
	pingInfo, err := mgr.TestRelay(ctx, store, "")
	if err != nil {
		t.Fatalf("Manager.TestRelay failed: %v", err)
	}

	t.Logf("Live relay verified: server_version=%s profile=%s rtt_ms=%d spool=%s features=%v cert_expires_at=%s",
		pingRes.ServerVersion, pingRes.Profile, pingRes.RTTMs, capsRes.Spool.Backend, capsRes.Features, pingInfo.CertExpiresAt)

	if pingRes.ServerVersion != "v0.5.0" || capsRes.ServerVersion != "v0.5.0" {
		t.Fatalf("expected server_version=v0.5.0, got ping=%q caps=%q", pingRes.ServerVersion, capsRes.ServerVersion)
	}
	if !capsRes.Spool.Enabled || capsRes.Spool.Backend != "disk" || pingInfo.SpoolMode != "disk" {
		t.Fatalf("expected spool=disk, got caps=%+v pingInfo=%+v", capsRes.Spool, pingInfo)
	}
	if !slices.Contains(capsRes.Features, "spool_ephemeral_wrap") {
		t.Fatalf("expected spool_ephemeral_wrap in caps.Features, got %v", capsRes.Features)
	}
}

func TestAckSpoolItemDirectStealth404JSON404ClockSkewAndErrors(t *testing.T) {
	var mode atomic.Int32
	var seenAttempts atomic.Int32
	var secondReqTS atomic.Int64
	skewedServerTS := time.Now().Unix() + 3600

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seenAttempts.Add(1)
		switch mode.Load() {
		case 1:
			// Stealth empty-body 404 (auth gate rejection) -> ErrCodeAuthFailed
			w.WriteHeader(http.StatusNotFound)
		case 2:
			// JSON ERR_NOT_FOUND (already burned) -> nil success
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"ERR_NOT_FOUND","message":"already burned"}`))
		case 3:
			// 409 ERR_CLOCK_SKEW with JSON server_ts -> calibrate + 1x retry -> 200 OK
			if n == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_, _ = fmt.Fprintf(w, `{"error":"ERR_CLOCK_SKEW","server_ts":%d}`, skewedServerTS)
				return
			}
			tsVal, _ := strconv.ParseInt(r.Header.Get(synccrypto.HeaderRelayTS), 10, 64)
			secondReqTS.Store(tsVal)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case 4:
			// Preserve wire error code ERR_RATE_LIMITED
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"ERR_RATE_LIMITED","retryable":true,"message":"slow down"}`))
		case 5:
			// HTTP 3xx redirect blocked -> ErrCodeRelayUnreachable
			w.Header().Set("Location", "https://evil.example/steal")
			w.WriteHeader(http.StatusFound)
		}
	}))
	srv.StartTLS()
	defer srv.Close()

	leaf := srv.Certificate()
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	pinHex := hex.EncodeToString(sum[:])

	prof := &envelope.RelayProfile{
		RelayID:   synccrypto.DeriveRelayID(srv.URL),
		Endpoint:  srv.URL,
		AccessKey: "test-access-key-32-chars-minimum-ok",
		TLSMode:   envelope.TLSModeSPKIPin,
		SPKIPins:  []string{pinHex},
	}
	_, mbPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. Stealth empty-body 404 must fail with ErrCodeAuthFailed (NOT nil!).
	mode.Store(1)
	seenAttempts.Store(0)
	if err := ackSpoolItemDirect(ctx, prof, "mb-1", mbPriv, "item-1", 0, nil); !envelope.IsCode(err, envelope.ErrCodeAuthFailed) {
		t.Fatalf("expected ErrCodeAuthFailed on empty 404, got %v", err)
	}

	// 2. JSON ERR_NOT_FOUND must succeed cleanly as idempotent burn.
	mode.Store(2)
	seenAttempts.Store(0)
	if err := ackSpoolItemDirect(ctx, prof, "mb-1", mbPriv, "item-1", 0, nil); err != nil {
		t.Fatalf("expected nil on JSON ERR_NOT_FOUND, got %v", err)
	}

	// 3. 409 ERR_CLOCK_SKEW JSON server_ts calibrates offset, notifies callback, and retries once!
	mode.Store(3)
	seenAttempts.Store(0)
	var calibrated atomic.Int64
	if err := ackSpoolItemDirect(ctx, prof, "mb-1", mbPriv, "item-1", 0, func(off int64) { calibrated.Store(off) }); err != nil {
		t.Fatalf("expected 409 ERR_CLOCK_SKEW retry to succeed, got %v", err)
	}
	if seenAttempts.Load() != 2 {
		t.Fatalf("expected 2 attempts on clock skew retry, got %d", seenAttempts.Load())
	}
	if calibrated.Load() < 3590 || calibrated.Load() > 3610 {
		t.Fatalf("expected calibrated offset ~3600s, got %d", calibrated.Load())
	}
	if secondReqTS.Load() < skewedServerTS-5 || secondReqTS.Load() > skewedServerTS+5 {
		t.Fatalf("expected retried X-Sync-TS near %d, got %d", skewedServerTS, secondReqTS.Load())
	}

	// 4. ERR_RATE_LIMITED preserves wire error code.
	mode.Store(4)
	seenAttempts.Store(0)
	if err := ackSpoolItemDirect(ctx, prof, "mb-1", mbPriv, "item-1", 0, nil); !envelope.IsCode(err, envelope.ErrCodeRateLimited) {
		t.Fatalf("expected ErrCodeRateLimited, got %v", err)
	}

	// 5. HTTP 3xx redirect blocked as ErrCodeRelayUnreachable.
	mode.Store(5)
	seenAttempts.Store(0)
	if err := ackSpoolItemDirect(ctx, prof, "mb-1", mbPriv, "item-1", 0, nil); !envelope.IsCode(err, envelope.ErrCodeRelayUnreachable) {
		t.Fatalf("expected ErrCodeRelayUnreachable on 302, got %v", err)
	}

	// 6. Bare-IP https relay without spki_pin must be rejected by buildPinnedControlClient.
	bareIPProf := &envelope.RelayProfile{
		Endpoint:  "https://62.234.66.51:36125",
		AccessKey: "test-access-key-32-chars-minimum-ok",
		TLSMode:   envelope.TLSModeSystemCA,
	}
	if _, err := buildPinnedControlClient(bareIPProf); !envelope.IsCode(err, envelope.ErrCodeURIInvalid) {
		t.Fatalf("expected ErrCodeURIInvalid for bare-IP system_ca relay, got %v", err)
	}
}

func TestWrappedSynctoolURINormalizationAndWatchAcrossRelayAndLabelSwitch(t *testing.T) {
	noSpoolURI := startLiveRelay(t, "off")
	diskURI := startLiveRelay(t, "disk")

	// Wrapped multi-line synctool://relay URI with \r\n, \t, and spaces must work in TestRelay, SetCustomRelay, and validateCodeOrPairURI.
	rest := noSpoolURI[len("synctool://"):]
	p1, p2 := len(rest)/3, (2*len(rest))/3
	wrappedRelayURI := "  SYNCTOOL://" + rest[:p1] + "\r\n  " + rest[p1:p2] + "\t\n " + rest[p2:] + "  "
	if got := normalizeSynctoolInput(wrappedRelayURI); !strings.EqualFold(got, noSpoolURI) || strings.ContainsAny(got, " \t\r\n") {
		t.Fatalf("normalizeSynctoolInput failed: %q", got)
	}

	alice := newTestPeer(t, "Alice-Watch")
	bob := newTestPeer(t, "Bob-Watch")
	seedVaultSample(t, alice.store)
	ctx := context.Background()

	if _, err := alice.mgr.SetCustomRelay(alice.store, diskURI); err != nil {
		t.Fatalf("SetCustomRelay(diskURI) on Alice failed: %v", err)
	}
	if _, err := bob.mgr.SetCustomRelay(bob.store, wrappedRelayURI); err != nil {
		t.Fatalf("SetCustomRelay(wrappedRelayURI) on Bob failed: %v", err)
	}
	if pingInfo, err := bob.mgr.TestRelay(ctx, bob.store, wrappedRelayURI); err != nil || pingInfo.SpoolMode != "off" {
		t.Fatalf("TestRelay with wrapped URI failed: %+v err=%v", pingInfo, err)
	}

	// Start WatchInbox while Bob is on --spool=off relay (WatchInbox exits, watchDesired must remain true!).
	if err := bob.mgr.StartWatchInbox(ctx, bob.store); err != nil {
		t.Fatalf("StartWatchInbox on --spool=off failed: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	// Start an active flow on Bob, then switch relay -> active flow must cancel and WatchInbox must revive on diskURI!
	offerWhileOff, err := bob.mgr.StartDeviceBind(ctx, bob.store, 1, false)
	if err != nil {
		t.Fatalf("StartDeviceBind on --spool=off failed: %v", err)
	}
	if _, err := bob.mgr.SetCustomRelay(bob.store, diskURI); err != nil {
		t.Fatalf("SetCustomRelay(diskURI) on Bob failed: %v", err)
	}
	cancelledFound := false
	cancelDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(cancelDeadline) {
		bob.mu.Lock()
		for _, ev := range bob.events {
			if ev.SessionID == offerWhileOff.SessionID && ev.State == "cancelled" {
				cancelledFound = true
				break
			}
		}
		bob.mu.Unlock()
		if cancelledFound {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cancelledFound {
		bob.mu.Lock()
		evSnap := append([]models.SyncFlowStatus(nil), bob.events...)
		bob.mu.Unlock()
		t.Fatalf("expected active flow cancelled event on SetCustomRelay, got events=%+v", evSnap)
	}

	// Pair Alice & Bob on diskURI using a wrapped synctool://pair URI!
	bindOffer, err := alice.mgr.StartDeviceBind(ctx, alice.store, 1, false)
	if err != nil {
		t.Fatalf("StartDeviceBind on Alice failed: %v", err)
	}
	mid := len(bindOffer.PairURI) / 2
	wrappedPairURI := bindOffer.PairURI[:mid] + "\r\n  " + bindOffer.PairURI[mid:]
	bindAcc, err := bob.mgr.AcceptDeviceBind(ctx, bob.store, wrappedPairURI)
	if err != nil {
		t.Fatalf("AcceptDeviceBind(wrappedPairURI) failed: %v", err)
	}
	waitFlowState(t, alice.mgr, bindOffer.SessionID, "completed")
	waitFlowState(t, bob.mgr, bindAcc.SessionID, "completed")

	// Rename Bob's device label -> WatchInbox must continue running!
	if err := bob.mgr.SetDeviceLabel(bob.store, "Bob-Renamed"); err != nil {
		t.Fatalf("SetDeviceLabel failed: %v", err)
	}
	time.Sleep(200 * time.Millisecond)

	ovBob, _ := bob.mgr.GetOverview(bob.store)
	if _, err := alice.mgr.SendToDevice(ctx, alice.store, ovBob.LocalDeviceID, "spool"); err != nil {
		t.Fatalf("SendToDevice spool failed: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		bob.mu.Lock()
		hits := bob.inboxHits
		bob.mu.Unlock()
		if hits > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	bob.mu.Lock()
	gotHits := bob.inboxHits
	bob.mu.Unlock()
	if gotHits == 0 {
		t.Fatal("expected WatchInbox to survive --spool=off -> disk relay switch and SetDeviceLabel")
	}

	// StopWatchInbox clears watchDesired so subsequent SetCustomRelay does NOT restart watching.
	bob.mgr.StopWatchInbox()
	if resetSt, err := bob.mgr.SetCustomRelay(bob.store, ""); err != nil || resetSt.Mode != "disabled" {
		t.Fatalf("SetCustomRelay reset failed: %+v err=%v", resetSt, err)
	}
	bob.mgr.watchMu.Lock()
	stillWatching := bob.mgr.watchDesired || bob.mgr.watchCancel != nil
	bob.mgr.watchMu.Unlock()
	if stillWatching {
		t.Fatal("expected StopWatchInbox to clear watchDesired across SetCustomRelay")
	}
}

func TestPreviewDiscardedOnCancelCloseAllEvictionAndOpDoneAbort(t *testing.T) {
	var (
		mu        sync.Mutex
		discarded []string
	)
	mgr := NewManager(nil, nil)
	mgr.SetPreviewDiscarder(func(previewID string) {
		mu.Lock()
		discarded = append(discarded, previewID)
		mu.Unlock()
	})

	// 1. CancelFlow on ready_preview wipes staged PreviewID and transitions to cancelled.
	s1 := mgr.registerFlow("receive", "responder", 0, func() {})
	mgr.updateFlow(s1, func(st *models.SyncFlowStatus) bool {
		st.State = "ready_preview"
		st.Preview = &models.SyncReceivePreview{PreviewID: "pv-cancel"}
		return false
	})
	if err := mgr.CancelFlow(s1.sessionID); err != nil {
		t.Fatalf("CancelFlow failed: %v", err)
	}
	st1, err := mgr.GetFlowStatus(s1.sessionID)
	if err != nil || st1.State != "cancelled" || st1.Preview != nil {
		t.Fatalf("expected ready_preview cancelled with nil Preview, got %+v err=%v", st1, err)
	}

	// 2. Evicting oldest ready_preview flow beyond maxTrackedFlows wipes PreviewID.
	evictSess := mgr.registerFlow("receive", "responder", 0, func() {})
	mgr.updateFlow(evictSess, func(st *models.SyncFlowStatus) bool {
		st.State = "ready_preview"
		st.Preview = &models.SyncReceivePreview{PreviewID: "pv-evict"}
		return false
	})
	for i := 0; i < maxTrackedFlows; i++ {
		_ = mgr.registerFlow("oneshot", "initiator", 1, func() {})
	}

	// 3. CloseAllOnLock wipes remaining ready_preview AND aborts bindOpContext immediately.
	lockSess := mgr.registerFlow("receive", "responder", 0, func() {})
	mgr.updateFlow(lockSess, func(st *models.SyncFlowStatus) bool {
		st.State = "ready_preview"
		st.Preview = &models.SyncReceivePreview{PreviewID: "pv-lock"}
		return false
	})
	opCtx, opCancel := mgr.bindOpContext(context.Background(), 30*time.Second)
	defer opCancel()

	mgr.CloseAllOnLock()
	select {
	case <-opCtx.Done():
	default:
		t.Fatal("expected CloseAllOnLock to cancel bindOpContext immediately")
	}

	// Fresh bindOpContext after CloseAllOnLock must NOT be pre-cancelled.
	nextCtx, nextCancel := mgr.bindOpContext(context.Background(), 5*time.Second)
	defer nextCancel()
	if nextCtx.Err() != nil {
		t.Fatalf("expected post-lock rotated opDone open, got %v", nextCtx.Err())
	}

	mu.Lock()
	gotDiscarded := append([]string(nil), discarded...)
	mu.Unlock()
	for _, wantID := range []string{"pv-cancel", "pv-evict", "pv-lock"} {
		if !slices.Contains(gotDiscarded, wantID) {
			t.Fatalf("expected %q discarded, got %v", wantID, gotDiscarded)
		}
	}

	// 4. StartWatchInbox when vault is locked fails and resets watchDesired = false.
	lockedStore, err := vault.Open(filepath.Join(testSyncTempDir(t), "vault.gsv"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lockedStore.Close()
	if err := lockedStore.SetPassword("", "pw"); err != nil {
		t.Fatal(err)
	}
	if err := lockedStore.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := mgr.StartWatchInbox(context.Background(), lockedStore); err == nil {
		t.Fatal("expected StartWatchInbox to fail on locked vault")
	}
	mgr.watchMu.Lock()
	wd := mgr.watchDesired
	mgr.watchMu.Unlock()
	if wd {
		t.Fatal("expected watchDesired reset to false when StartWatchInbox acquireClient fails")
	}
}
