package setip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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

	"github.com/yellowdking/1001SSH/core/models"
)

func TestProvinceCatalogAndNormalizeRegionTokens(t *testing.T) {
	provs := Provinces()
	if len(provs) != 31 {
		t.Fatalf("expected 31 mainland provinces, got %d", len(provs))
	}
	if provs[0].Index != 1 || provs[0].Code != "110000" || provs[0].Name != "北京" || provs[0].Short != "bj" {
		t.Fatalf("unexpected first province: %+v", provs[0])
	}
	if provs[30].Index != 31 || provs[30].Code != "650000" || provs[30].Name != "新疆" || provs[30].Short != "xj" {
		t.Fatalf("unexpected 31st province: %+v", provs[30])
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

	toks2, comboKey2, err := NormalizeRegionTokens("全国")
	if err != nil || len(toks2) != 1 || toks2[0] != "china" || comboKey2 != "china" {
		t.Fatalf("expected china preset, got toks=%v key=%q err=%v", toks2, comboKey2, err)
	}

	for _, rejected := range []string{"cn", "中国", "中国含港澳台", "hk", "mo", "tw", "710000", "810000", "820000", "32", "香港", "unknown_place"} {
		if _, _, err := NormalizeRegionTokens(rejected); err == nil {
			t.Fatalf("expected error on removed/invalid region token %q", rejected)
		}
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

	rawLists := map[string]string{
		"special/china.txt": "# raw header comment\n1.0.1.0/24\n1.0.2.0/23\n",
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

func TestV3ListsELFBundleAndLocalVsServerApply(t *testing.T) {
	if LatestKnownSetipVersion != "3.3.1" {
		t.Fatalf("expected LatestKnownSetipVersion == 3.3.1, got %q", LatestKnownSetipVersion)
	}
	proxyCfg, proxyHits := startForwardHTTPProxy(t)
	sources1 := startMockSetipV3Upstream(t, "14.20.0.128/25", "3.3.1")
	cacheDir := setipTestTempDir(t)

	// Seed stale legacy cache files that must be pruned on RefreshLocalLists
	rawDir := filepath.Join(cacheDir, "raw")
	_ = os.MkdirAll(rawDir, 0o755)
	_ = os.WriteFile(filepath.Join(rawDir, "cn.txt"), []byte("1.0.1.0/24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(rawDir, "manifest.json.sig"), []byte("old"), 0o644)

	combos := []models.SetipComboPreset{
		{ID: "c1", Name: "两广", Regions: []string{"gd", "gx"}, ComboKey: "gd_gx"},
	}

	status, err := RefreshLocalListsFromSources(context.Background(), proxyCfg, cacheDir, combos, []string{"gd,gx,hb"}, sources1)
	if err != nil {
		t.Fatalf("RefreshLocalListsFromSources failed: %v", err)
	}
	if !status.Ready || status.FileCount != 32 || status.ScriptVersion != "3.3.1" || len(status.ScriptSHA256) != 64 {
		t.Fatalf("unexpected cache status: %+v", status)
	}
	if proxyHits.Load() < 34 {
		t.Fatalf("expected all downloads to go through App Proxy, got %d hits", proxyHits.Load())
	}

	chinaRaw, err := os.ReadFile(filepath.Join(rawDir, "china.txt"))
	if err != nil || !strings.HasPrefix(string(chinaRaw), "# raw header comment\n") {
		t.Fatalf("expected raw china.txt preserved, got %q (err=%v)", string(chinaRaw), err)
	}
	if _, err := os.Stat(filepath.Join(rawDir, "cn.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected stale cn.txt pruned on refresh")
	}
	if _, err := os.Stat(filepath.Join(rawDir, "manifest.json.sig")); !os.IsNotExist(err) {
		t.Fatalf("expected stale manifest.json.sig pruned on refresh")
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
				if strings.Contains(script, "cp -f /usr/local/bin/setip /opt/geoip/.setip.prev") {
					t.Fatalf("bundle push script must not create residual .setip.prev:\n%s", script)
				}
				if !strings.Contains(script, `rm -rf /opt/geoip/cache.old "$STAGE" /opt/geoip/.setip.prev`) {
					t.Fatalf("bundle push script should clean any existing .setip.prev:\n%s", script)
				}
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
	if !sawApplyCache || !sawConfirm || appliedLocal.LastPushedScriptVersion != "3.3.1" {
		t.Fatalf("expected apply+confirm+3.3.1, got apply=%v confirm=%v cfg=%+v", sawApplyCache, sawConfirm, appliedLocal)
	}

	tarEntries := readTarGzEntries(t, pushedTar)
	if !strings.HasPrefix(tarEntries["setip"], "\x7fELF") || !strings.Contains(tarEntries["setip"], "arm64") {
		t.Fatalf("expected arm64 ELF binary in pushed tar.gz")
	}
	if tarEntries["cache/china.txt"] != string(chinaRaw) {
		t.Fatalf("expected exact raw china.txt in tar.gz")
	}
	if _, hasMF := tarEntries["cache/manifest.json"]; hasMF {
		t.Fatalf("manifest.json must not be packed into v3.2+ bundle")
	}
	if _, hasCombos := tarEntries["cache/combos/gd_gx.txt"]; hasCombos {
		t.Fatalf("combos/*.txt should not be packed into v3 cache bundle")
	}
	if !strings.Contains(writtenLocalTOML, "schema_version = 3") ||
		!strings.Contains(writtenLocalTOML, "enabled = false") ||
		!strings.Contains(writtenLocalTOML, `base_url = "https://metowolf.github.io/iplist/data"`) ||
		!strings.Contains(writtenLocalTOML, `regions = ["gd", "gx", "hb"]`) ||
		!strings.Contains(writtenLocalTOML, `ports = ["8080", "8443"]`) ||
		!strings.Contains(writtenLocalTOML, `name = "south_group"`) {
		t.Fatalf("unexpected v3 config.toml:\n%s", writtenLocalTOML)
	}

	// InspectRemote on v3 server parses status --json + config.toml
	inspectExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			out := "__GSSH_META__|1|3.2.4|0|32|2026-01-01T00:00:00Z|x86_64|0|1|0|0|0\n" +
				"__GSSH_STATUS_JSON_START__\n" +
				`{"ok":true,"version":"3.2.4","applied_data_ts":"2026-01-01T00:00:00Z","modules":{"fw":{"enabled":true,"paused":false,"unconfirmed":false},"pf":{"enabled":true,"paused":false},"npm":{"enabled":true}},"fw_rules":[{"regions":["gd","gx","hb"],"ports":["8080","8443"],"enabled":true}],"pf_rules":[{"listen_port":"10080","target_host":"10.10.0.2","target_port":"80","proto":"both","label":"pf_10080","enabled":true}],"npm_groups":[{"name":"south_group","regions":["gd","gx"],"enabled":true}]}` + "\n" +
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
	if !inspected.Installed || inspected.LegacyDetected || inspected.HasResiduals || inspected.Version != "3.2.4" || inspected.Arch != "amd64" || len(inspected.Rules) != 1 || len(inspected.NPMGroups) != 1 {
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

func TestRefreshLocalListsKeepsUpdatedAtStableWhenDatasetUnchanged(t *testing.T) {
	sources1 := startMockSetipV3Upstream(t, "14.20.0.128/25", "3.2.5")
	cacheDir := setipTestTempDir(t)

	// Seed legacy v2 CF files that should be silently cleaned on refresh
	rawDir := filepath.Join(cacheDir, "raw")
	_ = os.MkdirAll(rawDir, 0o755)
	_ = os.WriteFile(filepath.Join(rawDir, "cf-ips-v4.txt"), []byte("1.1.1.0/24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(rawDir, "cf-ips-v6.txt"), []byte("2606:4700::/32\n"), 0o644)

	st1, err := RefreshLocalListsFromSources(context.Background(), models.ProxyConfig{}, cacheDir, nil, nil, sources1)
	if err != nil {
		t.Fatalf("initial RefreshLocalListsFromSources failed: %v", err)
	}
	if st1.FileCount != 32 || st1.UpdatedAt == "" {
		t.Fatalf("expected clean 32-file status, got %+v", st1)
	}

	// Simulate an older UpdatedAt + older CheckedAt (matching an existing server push timestamp)
	metaPath := filepath.Join(cacheDir, "meta.json")
	oldTS := "2026-12-01T00:00:00Z"
	metaBytes, _ := os.ReadFile(metaPath)
	updatedJSON := strings.ReplaceAll(string(metaBytes), st1.UpdatedAt, oldTS)
	if err := os.WriteFile(metaPath, []byte(updatedJSON), 0o644); err != nil {
		t.Fatalf("rewrite meta.json: %v", err)
	}
	if !IsUpstreamCheckDue(cacheDir, 10*time.Minute) {
		t.Fatalf("expected IsUpstreamCheckDue true for backdated meta.json")
	}

	// Refreshing again with identical metowolf dataset must NOT advance UpdatedAt, while refreshing CheckedAt
	st2, err := RefreshLocalListsFromSources(context.Background(), models.ProxyConfig{}, cacheDir, nil, nil, sources1)
	if err != nil {
		t.Fatalf("second RefreshLocalListsFromSources failed: %v", err)
	}
	if st2.UpdatedAt != oldTS {
		t.Fatalf("expected UpdatedAt preserved (%q) when dataset is unchanged, got %q", oldTS, st2.UpdatedAt)
	}
	if IsUpstreamCheckDue(cacheDir, 10*time.Minute) {
		t.Fatalf("expected IsUpstreamCheckDue false right after refresh")
	}

	// Refreshing with altered upstream CIDR MUST advance UpdatedAt
	sources2 := startMockSetipV3Upstream(t, "14.20.0.0/24", "3.2.5")
	st3, err := RefreshLocalListsFromSources(context.Background(), models.ProxyConfig{}, cacheDir, nil, nil, sources2)
	if err != nil {
		t.Fatalf("third RefreshLocalListsFromSources failed: %v", err)
	}
	if !IsTimestampNewer(st3.UpdatedAt, oldTS) {
		t.Fatalf("expected UpdatedAt to advance when upstream CIDR changes, old=%q new=%q", oldTS, st3.UpdatedAt)
	}
}

func TestPushArm64UpdatesStaleCachedBinaryAndPreservesClearedRemoteRules(t *testing.T) {
	sources := startMockSetipV3Upstream(t, "14.20.0.128/25", "3.3.1")
	cacheDir := setipTestTempDir(t)

	// Refresh local cache (amd64 + lists)
	if _, err := RefreshLocalListsFromSources(context.Background(), models.ProxyConfig{}, cacheDir, nil, nil, sources); err != nil {
		t.Fatalf("RefreshLocalListsFromSources failed: %v", err)
	}
	// Seed a stale arm64 cached binary (no binVersions["arm64"], older bytes)
	staleArmELF := makeFakeELF("setip-v3.2.4-arm64-stale")
	if err := writeFileAtomic(cachedBinaryPath(cacheDir, "arm64"), staleArmELF, 0o755); err != nil {
		t.Fatal(err)
	}

	var pushedTar []byte
	var writtenTOML string
	// Remote server is arm64 and has an existing /opt/geoip/config.toml where all fw_rules/pf_rules/npm_groups were intentionally cleared
	remoteClearedTOML := `schema_version = 3

[general]
proxy = ""
base_url = "https://metowolf.github.io/iplist/data"

[firewall]
enabled = false
local_allow = true
ipv6_mode = "drop"
extra_allow = []
ssh_rollback = true
ssh_rollback_timeout = 60

[forward]
enabled = false
dns_cron = true

[npm]
enabled = false
runtime = "auto"
container = "npm"
out_dir = "/opt/npm/data/geoip"
include_prefix = "/data/geoip"
all_provinces = true

[cron]
enabled = true
schedule = "30 4 * * 2"
`
	mockExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.TrimSpace(cmd) == "uname -m" {
				return []byte("aarch64\n"), nil
			}
			if strings.Contains(cmd, "cat /opt/geoip/config.toml") {
				return []byte(remoteClearedTOML), nil
			}
			script := decodeWrappedScript(cmd)
			if len(stdin) > 0 && strings.Contains(script, "tar -xzf -") {
				pushedTar = stdin
			}
			if strings.Contains(script, "/usr/local/bin/setip apply --cache --force") {
				writtenTOML = decodeEmbeddedConfigTOML(script)
			}
			return []byte("OK\n"), nil
		},
	}

	// Client vault config still holds stale rules; PushLatestListsOnlyWithSources must NOT resurrect them onto remoteClearedTOML
	clientStaleCfg := models.SetipServerConfig{
		ServerID:  "srv-arm64",
		Mode:      models.SetipModeLocal,
		EnableNPM: true,
		Rules: []models.SetipRuleSpec{
			{Ports: "22", Regions: "gx", Enabled: true},
		},
		Forwards: []models.SetipPortForwardSpec{
			{ListenPort: "8080", TargetHost: "192.168.1.2", TargetPort: "80", Proto: "tcp", Enabled: true},
		},
		NPMGroups: []string{"mygrp|gx,gd"},
	}

	if _, err := PushLatestListsOnlyWithSources(context.Background(), mockExec, "sess-arm", models.ProxyConfig{}, cacheDir, clientStaleCfg, nil, sources); err != nil {
		t.Fatalf("PushLatestListsOnlyWithSources failed: %v", err)
	}

	// 1. Verify stale arm64 cached binary was replaced with the new upstream arm64 binary before bundling
	entries := readTarGzEntries(t, pushedTar)
	if strings.Contains(entries["setip"], "3.2.4-arm64-stale") || !strings.Contains(entries["setip"], "setip-v3.3.1-arm64") {
		t.Fatalf("expected updated upstream arm64 ELF in bundle, got %q", entries["setip"])
	}
	// 2. Verify cleared remote config.toml was NOT overwritten with stale client rules/forwards/npm_groups
	for _, banned := range []string{"[[fw_rules]]", "[[pf_rules]]", "[[npm_groups]]", "enabled = true\n"} {
		if banned == "enabled = true\n" {
			continue
		}
		if strings.Contains(writtenTOML, banned) {
			t.Fatalf("expected cleared remote config not to resurrect %q:\n%s", banned, writtenTOML)
		}
	}
	if !strings.Contains(writtenTOML, "[npm]\nenabled = false") {
		t.Fatalf("expected remote npm.enabled=false preserved:\n%s", writtenTOML)
	}
}

func TestConfigTOMLMirrorRoundTripAndValidation(t *testing.T) {
	raw := `# setip v3 配置文件
schema_version = 3

[general]
proxy = ""
mirror = "https://hubproxy.wlyarlya.space"
base_url = "https://metowolf.github.io/iplist/data"
`
	parsed := parseConfigTOML(raw)
	if !parsed.found || parsed.mirror != "https://hubproxy.wlyarlya.space" {
		t.Fatalf("expected mirror parsed, got %+v", parsed)
	}

	cfg := models.SetipServerConfig{
		ServerID: "srv-1",
		Mode:     models.SetipModeServer,
		Mirror:   "https://hubproxy.wlyarlya.space/",
		Rules:    []models.SetipRuleSpec{{Ports: "443", Regions: "gx", Enabled: true}},
	}
	tomlOut, err := buildConfigTOML(cfg, parsed, true)
	if err != nil {
		t.Fatalf("buildConfigTOML failed: %v", err)
	}
	if !strings.Contains(tomlOut, `mirror = "https://hubproxy.wlyarlya.space"`) {
		t.Fatalf("expected normalized mirror in rendered TOML:\n%s", tomlOut)
	}

	badCfg := cfg
	badCfg.Mirror = "http://insecure.example.com"
	if _, err := buildConfigTOML(badCfg, parsed, true); err == nil {
		t.Fatal("expected error for non-HTTPS mirror")
	}

	u := "https://github.com/yellowdking/setip/releases/latest/download/checksums.txt"
	got := ApplyMirrorURL(u, "https://hubproxy.wlyarlya.space/")
	if got != "https://hubproxy.wlyarlya.space/"+u || ApplyMirrorURL(got, "https://hubproxy.wlyarlya.space") != got {
		t.Fatalf("ApplyMirrorURL mismatch: %q", got)
	}
}

func TestConfigTOMLV1StandardSyntaxCompatibility(t *testing.T) {
	raw := "\ufeff# standard TOML v1.0.0\r\n" +
		"schema_version = 3\r\n" +
		"general.mirror = 'https://hubproxy.wlyarlya.space'\r\n" +
		"\r\n" +
		"[firewall]\r\n" +
		"extra_allow = [\r\n" +
		"  '203.0.113.5', # inline comment\r\n" +
		"  \"2001:db8::/32\",\r\n" +
		"]\r\n" +
		"\r\n" +
		"[[fw_rules]]\r\n" +
		"regions = [\r\n" +
		"  \"gx\",\r\n" +
		"  \"gd\",\r\n" +
		"]\r\n" +
		"ports = [\"443\", \"8000-8010\",]\r\n" +
		"\r\n" +
		"[[pf_rules]]\r\n" +
		"listen_port = \"40588\"\r\n" +
		"target_host = \"192.168.5.14\"\r\n" +
		"target_port = \"same\"\r\n"

	parsed := parseConfigTOML(raw)
	if !parsed.found || parsed.mirror != "https://hubproxy.wlyarlya.space" {
		t.Fatalf("expected standard TOML mirror parsed, got %+v", parsed)
	}
	if parsed.whitelistV4 != "203.0.113.5" || parsed.whitelistV6 != "2001:db8::/32" {
		t.Fatalf("expected multiline extra_allow parsed, got v4=%q v6=%q", parsed.whitelistV4, parsed.whitelistV6)
	}
	if len(parsed.rules) != 1 || parsed.rules[0].Regions != "gx,gd" || parsed.rules[0].Ports != "443 8000-8010" || !parsed.rules[0].Enabled {
		t.Fatalf("expected multiline fw_rules parsed with default enabled=true, got %+v", parsed.rules)
	}
	if len(parsed.forwards) != 1 || parsed.forwards[0].Proto != "tcp" || !parsed.forwards[0].Enabled {
		t.Fatalf("expected pf_rules default proto=tcp enabled=true, got %+v", parsed.forwards)
	}
}
