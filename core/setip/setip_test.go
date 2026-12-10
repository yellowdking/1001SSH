package setip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
)

func TestProvinceCatalogAndNormalizeRegionTokens(t *testing.T) {
	provs := Provinces()
	if len(provs) != 34 {
		t.Fatalf("expected 34 provinces, got %d", len(provs))
	}
	if provs[0].Index != 1 || provs[0].Code != "110000" || provs[0].Name != "北京" || provs[0].Short != "bj" {
		t.Fatalf("unexpected first province: %+v", provs[0])
	}
	if provs[33].Index != 34 || provs[33].Code != "820000" || provs[33].Name != "澳门" || provs[33].Short != "mo" {
		t.Fatalf("unexpected 34th province: %+v", provs[33])
	}

	toks, comboKey, err := NormalizeRegionTokens("20, 440000，湖北省_gx")
	if err != nil {
		t.Fatalf("NormalizeRegionTokens failed: %v", err)
	}
	if strings.Join(toks, ",") != "gx,gd,hb" {
		t.Fatalf("unexpected ordered tokens: %v", toks)
	}
	if comboKey != "gd_gx_hb" {
		t.Fatalf("unexpected comboKey: %q", comboKey)
	}

	toks2, comboKey2, err := NormalizeRegionTokens("全国除港澳台")
	if err != nil || len(toks2) != 1 || toks2[0] != "china" || comboKey2 != "china" {
		t.Fatalf("expected china preset, got toks=%v key=%q err=%v", toks2, comboKey2, err)
	}

	toks3, comboKey3, err := NormalizeRegionTokens("全国")
	if err != nil || len(toks3) != 1 || toks3[0] != "cn" || comboKey3 != "cn" {
		t.Fatalf("expected cn preset, got toks=%v key=%q err=%v", toks3, comboKey3, err)
	}

	if _, _, err := NormalizeRegionTokens("unknown_place"); err == nil {
		t.Fatal("expected error on invalid region token")
	}
}

func TestCollapseCIDRsIPv4AndIPv6(t *testing.T) {
	raw := `
# comment line
10.0.0.0/25
10.0.0.128/25
10.0.1.0/24
10.0.0.42/32
192.168.1.0/24
192.168.1.128/25
2001:db8::/33
2001:db8:8000::/33
2001:db8:1234::/48
`
	parsed, err := ParseCIDRsFromBytes([]byte(raw))
	if err != nil {
		t.Fatalf("ParseCIDRsFromBytes failed: %v", err)
	}
	collapsed := CollapseCIDRs(parsed)
	got := make([]string, len(collapsed))
	for i, p := range collapsed {
		got[i] = p.String()
	}
	want := []string{
		"10.0.0.0/23",
		"192.168.1.0/24",
		"2001:db8::/32",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("CollapseCIDRs got %v, want %v", got, want)
	}

	for _, probe := range []string{"10.0.0.1", "10.0.1.254", "192.168.1.200", "2001:db8:ffff::1"} {
		ip := netip.MustParseAddr(probe)
		hit := false
		for _, p := range collapsed {
			if p.Contains(ip) {
				hit = true
				break
			}
		}
		if !hit {
			t.Fatalf("expected collapsed set to contain %s", probe)
		}
	}
}

func startForwardHTTPProxy(t *testing.T) (models.ProxyConfig, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)

	h, pStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	p, _ := strconv.Atoi(pStr)
	return models.ProxyConfig{
		Type: models.ProxyHTTP,
		Host: h,
		Port: p,
	}, &hits
}

func makeFakeELF(tag string) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	b.Write(make([]byte, 1024))
	b.WriteString(tag)
	return b.Bytes()
}

func startMockSetipV3Upstream(t *testing.T, gxCIDR string, ver string) UpstreamSources {
	t.Helper()
	amd64ELF := makeFakeELF("setip-v" + ver + "-amd64")
	arm64ELF := makeFakeELF("setip-v" + ver + "-arm64")
	sumAmd := sha256.Sum256(amd64ELF)
	sumArm := sha256.Sum256(arm64ELF)
	checksumsTxt := fmt.Sprintf("%s  setip-linux-amd64\n%s  setip-linux-arm64\n",
		hex.EncodeToString(sumAmd[:]), hex.EncodeToString(sumArm[:]))

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	rawLists := map[string]string{
		"special/china.txt": "# raw header comment\n1.0.1.0/24\n1.0.2.0/23\n",
		"country/CN.txt":    "# raw CN comment\n1.0.1.0/24\n1.0.2.0/23\n103.10.0.0/24\n",
	}
	for _, p := range Provinces() {
		var body string
		switch p.Short {
		case "gd":
			body = "14.20.0.0/25\n"
		case "gx":
			body = gxCIDR + "\n"
		case "hb":
			body = "27.16.0.0/24\n"
		default:
			body = fmt.Sprintf("100.%d.0.0/24\n", p.Index)
		}
		rawLists["cncity/"+p.Code+".txt"] = body
	}

	mfEntries := make(map[string]ipDataManifestFile, len(rawLists))
	for rel, content := range rawLists {
		s := sha256.Sum256([]byte(content))
		mfEntries[rel] = ipDataManifestFile{
			CIDRs:  1,
			IPs:    256,
			Bytes:  int64(len(content)),
			SHA256: hex.EncodeToString(s[:]),
		}
	}
	mf := ipDataManifest{
		SchemaVersion: 2,
		GeneratedAt:   "2026-12-10T01:00:00Z",
		TotalFiles:    len(mfEntries),
		Files:         mfEntries,
	}
	mfBytes, _ := json.MarshalIndent(mf, "", "  ")
	sigBytes := ed25519.Sign(priv, mfBytes)

	mux := http.NewServeMux()
	mux.HandleFunc("/rel/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(checksumsTxt))
	})
	mux.HandleFunc("/rel/setip-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(amd64ELF)
	})
	mux.HandleFunc("/rel/setip-linux-arm64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(arm64ELF)
	})
	mux.HandleFunc("/iplist/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(mfBytes)
	})
	mux.HandleFunc("/iplist/manifest.json.sig", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(hex.EncodeToString(sigBytes) + "\n"))
	})
	for rel, content := range rawLists {
		relPath, body := rel, content
		mux.HandleFunc("/iplist/"+relPath, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		})
	}

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return UpstreamSources{
		ReleaseBaseURL: srv.URL + "/rel",
		IPListBaseURL:  srv.URL + "/iplist",
	}
}

type mockExecCall struct {
	cmd   string
	stdin []byte
}

type mockSessionExecutor struct {
	mu      sync.Mutex
	calls   []mockExecCall
	handler func(cmd string, stdin []byte) ([]byte, error)
}

func (m *mockSessionExecutor) ExecOnSession(ctx context.Context, sessionID, cmd string, stdin io.Reader, timeout time.Duration) ([]byte, error) {
	var inBytes []byte
	if stdin != nil {
		inBytes, _ = io.ReadAll(stdin)
	}
	m.mu.Lock()
	m.calls = append(m.calls, mockExecCall{cmd: cmd, stdin: inBytes})
	h := m.handler
	m.mu.Unlock()
	if h != nil {
		return h(cmd, inBytes)
	}
	return nil, nil
}

func decodeWrappedScript(cmd string) string {
	const prefix = "printf '%s' '"
	idx := strings.Index(cmd, prefix)
	if idx < 0 {
		return cmd
	}
	rest := cmd[idx+len(prefix):]
	end := strings.IndexByte(rest, '\'')
	if end < 0 {
		return cmd
	}
	raw, err := base64.StdEncoding.DecodeString(rest[:end])
	if err != nil {
		return cmd
	}
	return string(raw)
}

func decodeEmbeddedConfigTOML(script string) string {
	const marker = "printf '%s' '"
	idx := strings.Index(script, marker)
	if idx < 0 {
		return ""
	}
	rest := script[idx+len(marker):]
	end := strings.IndexByte(rest, '\'')
	if end < 0 {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(rest[:end])
	if err != nil {
		return ""
	}
	return string(raw)
}

func readTarGzEntries(t *testing.T, archive []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	entries := make(map[string]string)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar next failed: %v", err)
		}
		b, _ := io.ReadAll(tr)
		entries[hdr.Name] = string(b)
	}
	return entries
}

func setipTestTempDir(t *testing.T) string {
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

func TestV3SignedListsELFBundleAndLocalVsServerApply(t *testing.T) {
	if LatestKnownSetipVersion != "3.0.1" {
		t.Fatalf("expected LatestKnownSetipVersion == 3.0.1, got %q", LatestKnownSetipVersion)
	}
	proxyCfg, proxyHits := startForwardHTTPProxy(t)
	sources1 := startMockSetipV3Upstream(t, "14.20.0.128/25", "3.0.1")
	cacheDir := setipTestTempDir(t)

	combos := []models.SetipComboPreset{
		{ID: "c1", Name: "两广", Regions: []string{"gd", "gx"}, ComboKey: "gd_gx"},
	}

	status, err := RefreshLocalListsFromSources(context.Background(), proxyCfg, cacheDir, combos, []string{"gd,gx,hb"}, sources1)
	if err != nil {
		t.Fatalf("RefreshLocalListsFromSources failed: %v", err)
	}
	if !status.Ready || status.FileCount != 36 || status.ScriptVersion != "3.0.1" || len(status.ScriptSHA256) != 64 {
		t.Fatalf("unexpected cache status: %+v", status)
	}
	if proxyHits.Load() < 38 {
		t.Fatalf("expected all downloads to go through App Proxy, got %d hits", proxyHits.Load())
	}

	// Verify raw bytes (including # comment) were preserved verbatim so manifest.json SHA-256 matches!
	chinaRaw, err := os.ReadFile(filepath.Join(cacheDir, "raw", "china.txt"))
	if err != nil || !strings.HasPrefix(string(chinaRaw), "# raw header comment\n") {
		t.Fatalf("expected verbatim raw china.txt bytes preserved for manifest SHA-256, got %q (err=%v)", string(chinaRaw), err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "raw", "manifest.json.sig")); err != nil {
		t.Fatalf("expected manifest.json.sig cached: %v", err)
	}

	// Local mode apply targeting arm64 server: must download arm64 ELF, push signed tar.gz, write config.toml (cron=false),
	// run `setip apply --cache` (without --force), and run `setip confirm --json`.
	var pushedTar []byte
	var writtenLocalTOML string
	var sawApplyCache, sawConfirm bool

	mockExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.TrimSpace(cmd) == "uname -m" {
				return []byte("aarch64\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if len(stdin) > 0 && strings.Contains(script, "tar -xzf -") {
				pushedTar = stdin
			}
			if strings.Contains(script, "/usr/local/bin/setip apply --cache") {
				sawApplyCache = true
				if strings.Contains(script, "--force") {
					t.Fatalf("ApplyConfig local mode must NOT pass --force so SSH watchdog remains active:\n%s", script)
				}
				writtenLocalTOML = decodeEmbeddedConfigTOML(script)
			}
			if strings.Contains(script, "/usr/local/bin/setip confirm --json") {
				sawConfirm = true
				return []byte(`{"ok":true}`), nil
			}
			return []byte("OK\n"), nil
		},
	}

	localCfg := models.SetipServerConfig{
		ServerID: "srv-v3-arm64",
		Mode:     models.SetipModeLocal,
		Rules: []models.SetipRuleSpec{
			{Ports: "8080 8443", Regions: "广东,广西,湖北", Enabled: true},
		},
		Forwards: []models.SetipPortForwardSpec{
			{ListenPort: "10080", TargetHost: "10.10.0.2", TargetPort: "80", Proto: "both", Enabled: true},
		},
		WhitelistV4: "1.1.1.1/32",
		EnableNPM:   true,
		NPMGroups:   []string{"south_group|gd,gx"},
	}

	appliedLocal, err := ApplyConfigWithSources(context.Background(), mockExec, "sess-arm", proxyCfg, cacheDir, localCfg, combos, sources1)
	if err != nil {
		t.Fatalf("ApplyConfigWithSources (local) failed: %v", err)
	}
	if !sawApplyCache || !sawConfirm || appliedLocal.LastPushedScriptVersion != "3.0.1" {
		t.Fatalf("expected apply+confirm+3.0.1, got apply=%v confirm=%v cfg=%+v", sawApplyCache, sawConfirm, appliedLocal)
	}

	tarEntries := readTarGzEntries(t, pushedTar)
	if !strings.HasPrefix(tarEntries["setip"], "\x7fELF") || !strings.Contains(tarEntries["setip"], "arm64") {
		t.Fatalf("expected arm64 ELF binary in pushed tar.gz")
	}
	if tarEntries["cache/manifest.json"] == "" || tarEntries["cache/manifest.json.sig"] == "" || tarEntries["cache/china.txt"] != string(chinaRaw) {
		t.Fatalf("expected signed manifest + exact raw lists in tar.gz")
	}
	if _, hasCombos := tarEntries["cache/combos/gd_gx.txt"]; hasCombos {
		t.Fatalf("combos/*.txt should not be packed into v3 cache bundle")
	}
	if !strings.Contains(writtenLocalTOML, "schema_version = 3") ||
		!strings.Contains(writtenLocalTOML, "enabled = false") ||
		!strings.Contains(writtenLocalTOML, `regions = ["gd", "gx", "hb"]`) ||
		!strings.Contains(writtenLocalTOML, `ports = ["8080", "8443"]`) ||
		!strings.Contains(writtenLocalTOML, `name = "south_group"`) {
		t.Fatalf("unexpected v3 config.toml:\n%s", writtenLocalTOML)
	}

	// InspectRemote on v3 server parses status --json + config.toml
	inspectExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			out := "__GSSH_META__|1|3.0.1|0|36|2026-01-01T00:00:00Z|x86_64|0|1|0|0|1\n" +
				"__GSSH_STATUS_JSON_START__\n" +
				`{"ok":true,"version":"3.0.1","applied_data_ts":"2026-01-01T00:00:00Z","modules":{"fw":{"enabled":true,"paused":false,"unconfirmed":false},"pf":{"enabled":true,"paused":false},"npm":{"enabled":true}},"fw_rules":[{"regions":["gd","gx","hb"],"ports":["8080","8443"],"enabled":true}],"pf_rules":[{"listen_port":"10080","target_host":"10.10.0.2","target_port":"80","proto":"both","label":"pf_10080","enabled":true}],"npm_groups":[{"name":"south_group","regions":["gd","gx"],"enabled":true}]}` + "\n" +
				"__GSSH_STATUS_JSON_END__\n" +
				"__GSSH_TOML_START__\n" + writtenLocalTOML + "\n__GSSH_TOML_END__\n" +
				"__GSSH_CONF_START__\n\n__GSSH_CONF_END__\n"
			return []byte(out), nil
		},
	}
	curStatus := GetCacheStatus(cacheDir, combos)
	inspected, err := InspectRemote(context.Background(), inspectExec, "sess-1", appliedLocal, curStatus)
	if err != nil {
		t.Fatalf("InspectRemote failed: %v", err)
	}
	if !inspected.Installed || inspected.LegacyDetected || inspected.Version != "3.0.1" || inspected.Arch != "amd64" || len(inspected.Rules) != 1 || len(inspected.NPMGroups) != 1 {
		t.Fatalf("unexpected v3 InspectRemote result: %+v", inspected)
	}

	// Server mode: sets cron enabled=true and runs `setip update` + `setip confirm --json`
	var writtenServerTOML string
	var sawServerUpdate, sawServerConfirm bool
	serverExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.TrimSpace(cmd) == "uname -m" {
				return []byte("x86_64\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if strings.Contains(script, "/usr/local/bin/setip update") {
				sawServerUpdate = true
				writtenServerTOML = decodeEmbeddedConfigTOML(script)
			}
			if strings.Contains(script, "/usr/local/bin/setip confirm --json") {
				sawServerConfirm = true
				return []byte(`{"ok":true}`), nil
			}
			return []byte("OK\n"), nil
		},
	}
	serverCfg := localCfg
	serverCfg.Mode = models.SetipModeServer
	if _, err := ApplyConfigWithSources(context.Background(), serverExec, "sess-srv", proxyCfg, cacheDir, serverCfg, combos, sources1); err != nil {
		t.Fatalf("ApplyConfigWithSources (server) failed: %v", err)
	}
	if !sawServerUpdate || !sawServerConfirm || !strings.Contains(writtenServerTOML, "[cron]\nenabled = true") {
		t.Fatalf("expected server mode cron=true + update + confirm, got update=%v confirm=%v toml:\n%s", sawServerUpdate, sawServerConfirm, writtenServerTOML)
	}
}

func TestV3RejectsDirectApplyOnLegacyServerAndDetectsLegacyInInspect(t *testing.T) {
	legacyExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.Contains(cmd, "LEGACY_CONF") && !strings.Contains(cmd, "__GSSH_META__") {
				return []byte("LEGACY_CONF\n"), nil
			}
			return []byte("__GSSH_META__|1|2.1.2|0|38|2026-01-01T00:00:00Z|x86_64|1|0|1|0|0\n__GSSH_STATUS_JSON_START__\n\n__GSSH_STATUS_JSON_END__\n__GSSH_TOML_START__\n\n__GSSH_TOML_END__\n__GSSH_CONF_START__\nENABLE_FW=\"yes\"\nRULES=(\n\"gx|443|on\"\n)\n__GSSH_CONF_END__\n"), nil
		},
	}

	insp, err := InspectRemote(context.Background(), legacyExec, "sess-leg", models.SetipServerConfig{ServerID: "srv-leg"}, models.SetipListCacheStatus{})
	if err != nil {
		t.Fatalf("InspectRemote failed: %v", err)
	}
	if !insp.LegacyDetected || !insp.NeedsScriptUpgrade || insp.Version != "2.1.2" || len(insp.Rules) != 1 {
		t.Fatalf("expected LegacyDetected=true with 1 parsed rule, got %+v", insp)
	}

	if _, err := ApplyConfigWithSources(context.Background(), legacyExec, "sess-leg", models.ProxyConfig{}, t.TempDir(), models.SetipServerConfig{ServerID: "srv-leg"}, nil, UpstreamSources{}); err == nil || !strings.Contains(err.Error(), "升级") {
		t.Fatalf("expected ApplyConfig on legacy server to refuse with upgrade prompt, got: %v", err)
	}
}

func TestParseNPMGroupSpecWithUnderscoreRegionNames(t *testing.T) {
	cases := []struct {
		raw        string
		wantName   string
		wantRegion string
		wantState  string
	}{
		{"gx_hb_gd|gx,hb,gd", "gx_hb_gd", "gx,hb,gd", "on"},
		{"gx,hb,gd|gx_hb_gd", "gx_hb_gd", "gx,hb,gd", "on"},
		{"gx_hb|gx,hb", "gx_hb", "gx,hb", "on"},
		{"gx_gd|gx,gd", "gx_gd", "gx,gd", "on"},
		{"gx_hb|gx", "gx_hb", "gx", "on"},
		{"south_group|gx,gd", "south_group", "gx,gd", "on"},
		{"gx,gd|south_group", "south_group", "gx,gd", "on"},
		{"gx_hb_gd|gx,hb,gd|off", "gx_hb_gd", "gx,hb,gd", "off"},
		{"gx,hb,gd|gx_hb_gd|off", "gx_hb_gd", "gx,hb,gd", "off"},
	}
	for _, tc := range cases {
		name, regs, st, err := parseNPMGroupSpec(tc.raw)
		if err != nil {
			t.Fatalf("parseNPMGroupSpec(%q) unexpected error: %v", tc.raw, err)
		}
		if name != tc.wantName || regs != tc.wantRegion || st != tc.wantState {
			t.Fatalf("parseNPMGroupSpec(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.raw, name, regs, st, tc.wantName, tc.wantRegion, tc.wantState)
		}
	}
}
