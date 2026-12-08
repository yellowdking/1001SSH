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

	// Verify containment preservation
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

func startMockSetipUpstream(t *testing.T, gxCIDR string) UpstreamSources {
	return startMockSetipUpstreamVersion(t, gxCIDR, "2.1.2")
}

func startMockSetipUpstreamVersion(t *testing.T, gxCIDR string, scriptVer string) UpstreamSources {
	t.Helper()
	fakeScript := fmt.Sprintf("#!/usr/bin/env bash\nSETIP_VERSION=%q\necho \"setip mock\"\n", scriptVer)
	sum := sha256.Sum256([]byte(fakeScript))
	fakeSHA := hex.EncodeToString(sum[:]) + "  setip.sh\n"

	mux := http.NewServeMux()
	mux.HandleFunc("/setip.sh", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fakeScript))
	})
	mux.HandleFunc("/setip.sh.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fakeSHA))
	})
	mux.HandleFunc("/iplist/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"generated_at":"2026-12-08T14:30:26Z","schema_version":1,"total_files":36}`))
	})
	mux.HandleFunc("/iplist/special/china.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.0.1.0/24\n1.0.2.0/23\n"))
	})
	mux.HandleFunc("/iplist/country/CN.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.0.1.0/24\n1.0.2.0/23\n103.10.0.0/24\n"))
	})
	for _, p := range Provinces() {
		prov := p
		mux.HandleFunc("/iplist/cncity/"+prov.Code+".txt", func(w http.ResponseWriter, r *http.Request) {
			switch prov.Short {
			case "gd":
				// 14.20.0.0/25
				_, _ = w.Write([]byte("14.20.0.0/25\n"))
			case "gx":
				// e.g. 14.20.0.128/25 -> collapses with gd into 14.20.0.0/24!
				_, _ = w.Write([]byte(gxCIDR + "\n"))
			case "hb":
				_, _ = w.Write([]byte("27.16.0.0/24\n"))
			default:
				_, _ = w.Write([]byte(fmt.Sprintf("100.%d.0.0/24\n", prov.Index)))
			}
		})
	}
	mux.HandleFunc("/cf-v4", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("173.245.48.0/20\n"))
	})
	mux.HandleFunc("/cf-v6", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2400:cb00::/32\n"))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return UpstreamSources{
		SetipScriptURL: srv.URL + "/setip.sh",
		SetipSHA256URL: srv.URL + "/setip.sh.sha256",
		IPListBaseURL:  srv.URL + "/iplist",
		CFIPv4URL:      srv.URL + "/cf-v4",
		CFIPv6URL:      srv.URL + "/cf-v6",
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

func decodeEmbeddedGeoipConf(script string) string {
	// Look for: printf '%s' '<b64>' | base64 -d > "$TMP_CONF"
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

func TestRefreshLocalListsComboRebuildAndLocalVsServerApply(t *testing.T) {
	proxyCfg, proxyHits := startForwardHTTPProxy(t)
	sources1 := startMockSetipUpstream(t, "14.20.0.128/25")
	cacheDir := setipTestTempDir(t)

	combos := []models.SetipComboPreset{
		{
			ID:       "c1",
			Name:     "两广",
			Regions:  []string{"gd", "gx"},
			ComboKey: "gd_gx",
		},
		{
			ID:       "c2",
			Name:     "旧组合",
			Regions:  []string{"bj", "tj"},
			ComboKey: "bj_tj",
		},
	}

	status, err := RefreshLocalListsFromSources(context.Background(), proxyCfg, cacheDir, combos, []string{"gd,gx,hb"}, sources1)
	if err != nil {
		t.Fatalf("RefreshLocalListsFromSources failed: %v", err)
	}
	if !status.Ready || status.FileCount < 36 || status.ComboCount != 3 || status.ScriptVersion != "2.1.2" || len(status.ScriptSHA256) != 64 {
		t.Fatalf("unexpected cache status: %+v", status)
	}
	if proxyHits.Load() < 38 {
		t.Fatalf("expected all downloads to go through App Proxy, got %d hits", proxyHits.Load())
	}

	// Verify gd (14.20.0.0/25) + gx (14.20.0.128/25) collapsed cleanly into 14.20.0.0/24!
	gdGxRaw, err := os.ReadFile(filepath.Join(cacheDir, "combos", "gd_gx.txt"))
	if err != nil {
		t.Fatalf("read gd_gx.txt: %v", err)
	}
	if strings.TrimSpace(string(gdGxRaw)) != "14.20.0.0/24" {
		t.Fatalf("expected collapsed 14.20.0.0/24 in gd_gx.txt, got %q", string(gdGxRaw))
	}

	// Verify active multi-region rule gd_gx_hb.txt was also generated!
	gdGxHbRaw, err := os.ReadFile(filepath.Join(cacheDir, "combos", "gd_gx_hb.txt"))
	if err != nil {
		t.Fatalf("read gd_gx_hb.txt: %v", err)
	}
	if strings.TrimSpace(string(gdGxHbRaw)) != "14.20.0.0/24\n27.16.0.0/24" {
		t.Fatalf("unexpected gd_gx_hb.txt: %q", string(gdGxHbRaw))
	}

	// Now update upstream gx CIDR AND remove bj_tj combo -> verify Local Mode ApplyConfig regenerates combos,
	// removes stale bj_tj.txt, pushes tar.gz bundle via stdin, and enforces ENABLE_CRON="no" + PF_DNS_CRON="no"!
	sources2 := startMockSetipUpstream(t, "14.21.0.0/24")
	keptCombos := combos[:1] // only gd_gx

	var pushedTar []byte
	var writtenLocalConf string
	var sawLocalApplyCache bool

	mockExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			script := decodeWrappedScript(cmd)
			if len(stdin) > 0 && strings.Contains(script, "tar -xzf -") {
				pushedTar = stdin
			}
			if strings.Contains(script, "setip apply --cache --force") {
				sawLocalApplyCache = true
				writtenLocalConf = decodeEmbeddedGeoipConf(script)
			}
			return []byte("OK\n"), nil
		},
	}

	localCfg := models.SetipServerConfig{
		ServerID: "srv-local-1",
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
		NPMCFRealIP: true,
	}

	appliedLocal, err := ApplyConfigWithSources(context.Background(), mockExec, "sess-1", proxyCfg, cacheDir, localCfg, keptCombos, sources2)
	if err != nil {
		t.Fatalf("ApplyConfigWithSources (local) failed: %v", err)
	}
	if !sawLocalApplyCache || appliedLocal.LastPushedListAt == "" || appliedLocal.LastAppliedAt == "" || appliedLocal.LastPushedScriptVersion != "2.1.2" {
		t.Fatalf("expected local cache apply + timestamps + LastPushedScriptVersion=2.1.2, got %+v", appliedLocal)
	}

	// Stale bj_tj.txt must be deleted locally and absent from pushed tar.gz!
	if _, err := os.Stat(filepath.Join(cacheDir, "combos", "bj_tj.txt")); !os.IsNotExist(err) {
		t.Fatal("expected stale combo file bj_tj.txt to be cleaned up")
	}
	tarEntries := readTarGzEntries(t, pushedTar)
	if _, exists := tarEntries["cache/combos/bj_tj.txt"]; exists {
		t.Fatal("expected stale bj_tj.txt absent from pushed tar.gz")
	}
	if gotCombo := strings.TrimSpace(tarEntries["cache/combos/gd_gx.txt"]); gotCombo != "14.20.0.0/25\n14.21.0.0/24" {
		t.Fatalf("expected refreshed gd_gx.txt in tar.gz, got %q", gotCombo)
	}
	if tarEntries["setip.sh"] == "" || tarEntries["cache/china.txt"] == "" || tarEntries["cache/450000.txt"] == "" || tarEntries["cache/.gssh_pushed_at"] == "" || strings.TrimSpace(tarEntries["cache/.gssh_setip_ver"]) != "2.1.2" {
		t.Fatalf("missing required files or .gssh_setip_ver in pushed tar.gz bundle: ver=%q", tarEntries["cache/.gssh_setip_ver"])
	}

	// Verify ENABLE_CRON="no" and PF_DNS_CRON="no" in local mode geoip.conf!
	if !strings.Contains(writtenLocalConf, `ENABLE_CRON="no"`) || !strings.Contains(writtenLocalConf, `PF_DNS_CRON="no"`) {
		t.Fatalf("expected ENABLE_CRON=\"no\" and PF_DNS_CRON=\"no\" in local mode conf:\n%s", writtenLocalConf)
	}
	if !strings.Contains(writtenLocalConf, `"gd,gx,hb|8080 8443"`) || !strings.Contains(writtenLocalConf, `"gd,gx|south_group"`) {
		t.Fatalf("expected firewall & NPM group rules in local mode conf:\n%s", writtenLocalConf)
	}

	// Test InspectRemote detecting NeedsListPush when localUpdatedAt > serverListUpdatedAt
	inspectExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			out := "__GSSH_META__|1|2.0.0|0|38|2026-01-01T00:00:00Z\n" +
				"__GSSH_FW_JSON_START__\n{\"enable_fw\":\"yes\",\"paused\":false,\"rules\":[{\"index\":1,\"ports\":\"8080 8443\",\"regions\":\"gd,gx,hb\",\"state\":\"on\"}]}\n__GSSH_FW_JSON_END__\n" +
				"__GSSH_CONF_START__\n" + writtenLocalConf + "\n__GSSH_CONF_END__\n"
			return []byte(out), nil
		},
	}
	curStatus := GetCacheStatus(cacheDir, keptCombos)
	inspected, err := InspectRemote(context.Background(), inspectExec, "sess-1", appliedLocal, curStatus)
	if err != nil {
		t.Fatalf("InspectRemote failed: %v", err)
	}
	if !inspected.Installed || inspected.Version != "2.0.0" || inspected.LocalScriptVersion != "2.1.2" || !inspected.NeedsScriptUpgrade || !inspected.NeedsListPush || inspected.EnableCron {
		t.Fatalf("unexpected InspectRemote result: %+v", inspected)
	}

	// Now test Server Mode: sets ENABLE_CRON="yes" and runs `setip update --force`!
	var writtenServerConf string
	var sawServerUpdate bool
	serverExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			script := decodeWrappedScript(cmd)
			if strings.Contains(script, "setip update --force") {
				sawServerUpdate = true
				writtenServerConf = decodeEmbeddedGeoipConf(script)
			}
			return []byte("OK\n"), nil
		},
	}
	serverCfg := localCfg
	serverCfg.Mode = models.SetipModeServer
	if _, err := ApplyConfigWithSources(context.Background(), serverExec, "sess-1", proxyCfg, cacheDir, serverCfg, keptCombos, sources2); err != nil {
		t.Fatalf("ApplyConfigWithSources (server) failed: %v", err)
	}
	if !sawServerUpdate || !strings.Contains(writtenServerConf, `ENABLE_CRON="yes"`) {
		t.Fatalf("expected server mode ENABLE_CRON=\"yes\" and setip update --force, got saw=%v conf:\n%s", sawServerUpdate, writtenServerConf)
	}
}

func TestV250SetipVersionParsingComparisonEnsureLatestAndPushListsMigration(t *testing.T) {
	// 1. Version parsing & normalization & semver comparison
	if got := ParseSetipScriptVersion([]byte("#!/usr/bin/env bash\n# comment\nSETIP_VERSION=\"2.1.0\"\n")); got != "2.1.0" {
		t.Fatalf("ParseSetipScriptVersion got %q, want 2.1.0", got)
	}
	if got := NormalizeSetipVersion("setip v2.1.0\n"); got != "2.1.0" {
		t.Fatalf("NormalizeSetipVersion got %q, want 2.1.0", got)
	}
	if !IsSetipVersionOutdated("", "2.1.0") || !IsSetipVersionOutdated("2.0.4", "2.1.0") || !IsSetipVersionOutdated("2.1.0-rc1", "2.1.0") {
		t.Fatal("expected outdated=true for '', 2.0.4, and 2.1.0-rc1 vs 2.1.0")
	}
	if IsSetipVersionOutdated("2.1.0", "2.1.0") || IsSetipVersionOutdated("2.2.0", "2.1.0") || IsSetipVersionOutdated("2.0.0", "") {
		t.Fatal("expected outdated=false for 2.1.0==2.1.0, 2.2.0>2.1.0, and empty targetVer")
	}

	// 2. Deterministic offline failure when custom source fails (must NOT fall back to external internet mirrors!)
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream down", http.StatusBadGateway)
	}))
	t.Cleanup(deadSrv.Close)
	customFailSrc := UpstreamSources{
		SetipScriptURL: deadSrv.URL + "/setip.sh",
		SetipSHA256URL: deadSrv.URL + "/setip.sh.sha256",
		IPListBaseURL:  deadSrv.URL + "/iplist",
	}
	if _, err := RefreshLocalListsWithSources(context.Background(), models.ProxyConfig{Type: models.ProxyNone}, setipTestTempDir(t), nil, nil, customFailSrc); err == nil {
		t.Fatal("expected custom failing source to fail immediately without internet mirror fallback")
	}

	// 3. EnsureLatestSetipScript upgrades 2.0.4 -> 2.1.0 -> 2.2.0 and PushLatestListsOnly migrates legacy metowolf BASE_URL + backs up .setip.prev
	cacheDir := setipTestTempDir(t)
	src204 := startMockSetipUpstreamVersion(t, "14.20.0.128/25", "2.0.4")
	st204, err := RefreshLocalListsWithSources(context.Background(), models.ProxyConfig{Type: models.ProxyNone}, cacheDir, nil, nil, src204)
	if err != nil || st204.ScriptVersion != "2.0.4" {
		t.Fatalf("seed 2.0.4 failed: st=%+v err=%v", st204, err)
	}

	// InspectRemote must enforce LatestKnownSetipVersion ("2.1.0") floor even if local cache still has 2.0.4!
	floorExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			return []byte("__GSSH_META__|1|2.0.4|0|38|" + st204.UpdatedAt + "\n"), nil
		},
	}
	floorRes, err := InspectRemote(context.Background(), floorExec, "sess-floor", models.SetipServerConfig{Mode: models.SetipModeLocal}, st204)
	if err != nil {
		t.Fatalf("InspectRemote floor check failed: %v", err)
	}
	if !floorRes.NeedsScriptUpgrade || !floorRes.NeedsListPush || floorRes.LocalScriptVersion != LatestKnownSetipVersion {
		t.Fatalf("expected LatestKnownSetipVersion floor to flag 2.0.4 server for upgrade, got %+v", floorRes)
	}

	src220 := startMockSetipUpstreamVersion(t, "14.20.0.128/25", "2.2.0")
	ver, sha, updated, err := EnsureLatestSetipScript(context.Background(), models.ProxyConfig{Type: models.ProxyNone}, cacheDir, src220)
	if err != nil || !updated || ver != "2.2.0" || len(sha) != 64 {
		t.Fatalf("EnsureLatestSetipScript failed: ver=%q sha=%q updated=%v err=%v", ver, sha, updated, err)
	}
	// Second call with identical SHA must be a no-op (updated=false)
	ver2, _, updated2, err := EnsureLatestSetipScript(context.Background(), models.ProxyConfig{Type: models.ProxyNone}, cacheDir, src220)
	if err != nil || updated2 || ver2 != "2.2.0" {
		t.Fatalf("expected second EnsureLatestSetipScript updated=false, got ver=%q updated=%v err=%v", ver2, updated2, err)
	}

	// PushLatestListsOnlyWithSources must backup /opt/geoip/.setip.prev, migrate metowolf BASE_URL, and record LastPushedScriptVersion="2.2.0"
	var sawPrevBackup, sawBaseURLMigration bool
	pushExec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.Contains(cmd, "cat /opt/geoip/geoip.conf") {
				return []byte("BASE_URL=\"https://metowolf.github.io/iplist/data\"\nENABLE_CRON=\"yes\"\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if strings.Contains(script, "/opt/geoip/.setip.prev") {
				sawPrevBackup = true
			}
			if strings.Contains(script, "https://raw.githubusercontent.com/yellowdking/setip/ip-data") && strings.Contains(script, "metowolf") {
				sawBaseURLMigration = true
			}
			return []byte("OK\n"), nil
		},
	}
	pushedCfg, err := PushLatestListsOnlyWithSources(
		context.Background(),
		pushExec,
		"sess-push",
		models.ProxyConfig{Type: models.ProxyNone},
		cacheDir,
		models.SetipServerConfig{ServerID: "srv-1", Mode: models.SetipModeLocal},
		nil,
		src220,
	)
	if err != nil {
		t.Fatalf("PushLatestListsOnlyWithSources failed: %v", err)
	}
	if !sawPrevBackup || !sawBaseURLMigration || pushedCfg.LastPushedScriptVersion != "2.2.0" {
		t.Fatalf("expected .setip.prev backup, BASE_URL migration, and LastPushedScriptVersion=2.2.0; got backup=%v mig=%v cfg=%+v",
			sawPrevBackup, sawBaseURLMigration, pushedCfg)
	}
}

func TestV254SetipV212DisjointListUpgradeHKLeakPurgeAndNPMToggleRoundtrip(t *testing.T) {
	if LatestKnownSetipVersion != "2.1.2" {
		t.Fatalf("expected LatestKnownSetipVersion == 2.1.2, got %q", LatestKnownSetipVersion)
	}
	if !IsSetipVersionOutdated("2.1.1", LatestKnownSetipVersion) || IsSetipVersionOutdated("2.1.2", LatestKnownSetipVersion) {
		t.Fatal("expected 2.1.1 outdated vs 2.1.2")
	}

	// 1. Seed a 2.1.1 cache containing leaked HK cloud CIDR (43.137.0.0/16) -> simulate EnsureLatestSetipScript
	// upgrading ONLY setip.sh to 2.1.2 -> verify CacheListsNeedUpgrade stays true AND ApplyConfig performs a full
	// 36-file + combo list refresh that purges 43.137.0.0/16 while preserving cellular 223.104.79.0/24!
	cacheDir := setipTestTempDir(t)
	combos := []models.SetipComboPreset{{ID: "c1", Name: "两广", Regions: []string{"gd", "gx"}, ComboKey: "gd_gx"}}
	src211 := startMockSetipUpstreamVersion(t, "43.137.0.0/16", "2.1.1")
	st211, err := RefreshLocalListsWithSources(context.Background(), models.ProxyConfig{Type: models.ProxyNone}, cacheDir, combos, nil, src211)
	if err != nil || st211.ScriptVersion != "2.1.1" {
		t.Fatalf("seed 2.1.1 failed: %+v err=%v", st211, err)
	}
	if !CacheListsNeedUpgrade(cacheDir) {
		t.Fatal("expected CacheListsNeedUpgrade=true for 2.1.1 lists so HK-leaked lists are refreshed")
	}

	src212 := startMockSetipUpstreamVersion(t, "223.104.79.0/24", "2.1.2")
	ver, _, updated, err := EnsureLatestSetipScript(context.Background(), models.ProxyConfig{Type: models.ProxyNone}, cacheDir, src212)
	if err != nil || !updated || ver != "2.1.2" {
		t.Fatalf("EnsureLatestSetipScript 2.1.1->2.1.2 failed: ver=%q updated=%v err=%v", ver, updated, err)
	}
	// Even though setip.sh is now 2.1.2, raw/*.txt are still from 2.1.1 so CacheListsNeedUpgrade MUST remain true!
	if !CacheListsNeedUpgrade(cacheDir) {
		t.Fatal("expected CacheListsNeedUpgrade=true after script-only upgrade to 2.1.2")
	}

	var pushedTar []byte
	var writtenConf string
	exec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.Contains(cmd, "cat /opt/geoip/geoip.conf") {
				return []byte("ENABLE_NPM=\"yes\"\nRULES=(\n    \"gd,gx|mobile_group|off\"\n)\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if len(stdin) > 0 && strings.Contains(script, "tar -xzf -") {
				pushedTar = stdin
			}
			if strings.Contains(script, "setip apply --cache --force") {
				writtenConf = decodeEmbeddedGeoipConf(script)
			}
			return []byte("OK\n"), nil
		},
	}

	// Verify parseGeoipConf + buildGeoipConfText preserve toggled-off NPM custom group ("|off") losslessly
	parsed := parseGeoipConf("ENABLE_NPM=\"yes\"\nRULES=(\n    \"gd,gx|mobile_group|off\"\n)\n")
	if len(parsed.npmGroups) != 1 || parsed.npmGroups[0] != "mobile_group|gd,gx|off" {
		t.Fatalf("expected toggled-off NPM group preserved as mobile_group|gd,gx|off, got %v", parsed.npmGroups)
	}

	cfg := models.SetipServerConfig{
		ServerID:  "srv-212",
		Mode:      models.SetipModeLocal,
		EnableNPM: true,
		NPMGroups: parsed.npmGroups,
	}
	applied, err := ApplyConfigWithSources(context.Background(), exec, "sess-212", models.ProxyConfig{Type: models.ProxyNone}, cacheDir, cfg, combos, src212)
	if err != nil {
		t.Fatalf("ApplyConfigWithSources 2.1.2 failed: %v", err)
	}
	if CacheListsNeedUpgrade(cacheDir) {
		t.Fatal("expected CacheListsNeedUpgrade=false after full 2.1.2 list refresh")
	}
	if applied.LastPushedScriptVersion != "2.1.2" {
		t.Fatalf("expected LastPushedScriptVersion=2.1.2, got %q", applied.LastPushedScriptVersion)
	}
	entries := readTarGzEntries(t, pushedTar)
	if !strings.Contains(entries["cache/combos/gd_gx.txt"], "223.104.79.0/24") || strings.Contains(entries["cache/combos/gd_gx.txt"], "43.137.0.0/16") {
		t.Fatalf("expected clean disjoint CIDR 223.104.79.0/24 without leaked HK 43.137.0.0/16 in gd_gx.txt, got %q", entries["cache/combos/gd_gx.txt"])
	}
	if !strings.Contains(writtenConf, `"gd,gx|mobile_group|off"`) {
		t.Fatalf("expected toggled-off NPM group in geoip.conf, got:\n%s", writtenConf)
	}
	if !IsTimestampNewer("2026-12-08T14:30:26Z", "2026-12-08T11:31:58Z") {
		t.Fatal("expected IsTimestampNewer true for v2.1.2 ip-data manifest timestamp over v2.1.1")
	}
}
