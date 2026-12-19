package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
)

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"1.1.3", "1.2.0", true},
		{"v1.1.3", "v1.1.4", true},
		{"V1.1.3", "V1.2.0", true},
		{"1.2.0", "1.2.0", false},
		{"1.2.1", "1.2.0", false},
		{"1.9.0", "1.10.0", true},
		// Major version 1.x -> 2.0.0 & multi-digit major transitions (pure numeric comparison)
		{"1.8.1", "2.0.0", true},
		{"v1.8.1", "v2.0.0", true},
		{"2.0.0", "2.0.0", false},
		{"2.0.0", "1.8.1", false},
		{"2.0.0", "1.99.99", false},
		{"2.0.0-rc.1", "2.0.0", true},
		{"2.0.0", "2.0.0-rc.1", false},
		{"2.0.0", "2.0.1", true},
		{"2.0.0", "2.1.0", true},
		{"2.0.0", "10.0.0", true},
		{"10.0.0", "2.0.0", false},
		{"1.2.0-beta", "1.2.1", true},
		{"1.2.0-beta", "1.2.0", true},
		{"1.2.0", "1.2.0-beta", false},
		{"1.2.0-alpha.2", "1.2.0-alpha.10", true},
		{"1.2.0-rc.1", "1.2.0-beta.2", false},
		// SemVer 2.0.0: "-1" in 1.4.0--1 is alphanumeric (contains '-'), so numeric "0" < "-1"
		{"1.4.0-0", "1.4.0--1", true},
		{"1.4.0--1", "1.4.0-1", false},
		{"1.4.0-+1", "1.4.0-1", false},
		// Empty or invalid latest must NEVER be considered newer
		{"0.0.0-alpha", "", false},
		{"0.0.0-alpha", "invalid-tag", false},
		{"1.4.0", "1.4.0-", false},
		{"1.4.0", "1.4.0-alpha..1", false},
	}
	for _, tc := range cases {
		if got := IsNewerVersion(tc.cur, tc.latest); got != tc.want {
			t.Errorf("IsNewerVersion(%q, %q) = %v, want %v", tc.cur, tc.latest, got, tc.want)
		}
	}
}

func TestCheckReleaseAtURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "V1.2.0",
			"html_url": "https://github.com/yellowdking/1001SSH/releases/tag/v1.2.0",
			"body": "Release notes",
			"published_at": "2026-11-24T00:00:00Z",
			"assets": [
				{"name": "1001SSH-v1.2.0-windows-amd64-portable.zip", "browser_download_url": "https://github.com/yellowdking/1001SSH/releases/download/v1.2.0/app.zip"},
				{"name": "1001SSH-v1.2.0-windows-amd64.exe", "browser_download_url": "https://github.com/yellowdking/1001SSH/releases/download/v1.2.0/app.exe"},
				{"name": "1001SSH-v1.2.0-linux-amd64.AppImage", "browser_download_url": "https://github.com/yellowdking/1001SSH/releases/download/v1.2.0/app.AppImage"},
				{"name": "1001SSH-v1.2.0-darwin-universal.dmg", "browser_download_url": "https://github.com/yellowdking/1001SSH/releases/download/v1.2.0/app.dmg"}
			]
		}`))
	}))
	defer srv.Close()

	res, err := checkReleaseAtURL(context.Background(), srv.URL, "1.1.3")
	if err != nil {
		t.Fatalf("checkReleaseAtURL failed: %v", err)
	}
	wantDL := "https://github.com/yellowdking/1001SSH/releases/tag/v1.2.0"
	switch runtime.GOOS {
	case "windows":
		wantDL = "https://github.com/yellowdking/1001SSH/releases/download/v1.2.0/app.exe"
	case "linux":
		wantDL = "https://github.com/yellowdking/1001SSH/releases/download/v1.2.0/app.AppImage"
	case "darwin":
		wantDL = "https://github.com/yellowdking/1001SSH/releases/download/v1.2.0/app.dmg"
	}
	if !res.HasUpdate || res.LatestVersion != "1.2.0" || res.DownloadURL != wantDL {
		t.Fatalf("unexpected update result: %+v", res)
	}
}

func TestCheckReleaseRejectsUntrustedURLs(t *testing.T) {
	// Untrusted asset URL falls back to trusted GitHub HTMLURL
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "v1.2.0",
			"html_url": "https://github.com/yellowdking/1001SSH/releases/tag/v1.2.0",
			"assets": [
				{"name": "evil.exe", "browser_download_url": "https://evil.example.com/evil.exe"}
			]
		}`))
	}))
	defer srv.Close()

	res, err := checkReleaseAtURL(context.Background(), srv.URL, "1.1.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.DownloadURL != res.ReleaseURL {
		t.Fatalf("expected fallback to ReleaseURL, got %q", res.DownloadURL)
	}

	// Untrusted HTMLURL is rejected outright
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name": "v1.2.0", "html_url": "http://evil.example.com/phish"}`))
	}))
	defer badSrv.Close()

	if _, err := checkReleaseAtURL(context.Background(), badSrv.URL, "1.1.0"); err == nil {
		t.Fatal("expected error for non-GitHub/non-HTTPS html_url")
	}
}

func TestIsTrustedGitHubURLStrict(t *testing.T) {
	valid := []string{
		"https://github.com/yellowdking/1001SSH/releases/tag/v1.4.1",
		"https://github.com/yellowdking/1001SSH/releases/download/v1.4.1/1001SSH-v1.4.1-windows-amd64.exe",
		"https://GITHUB.COM/yellowdking/1001SSH/releases/latest",
	}
	for _, u := range valid {
		if !isTrustedGitHubURL(u) {
			t.Errorf("expected trusted URL %q to be accepted", u)
		}
	}

	invalid := []string{
		"",
		"http://github.com/yellowdking/1001SSH/releases/tag/v1.4.1",
		"https://github.com/attacker/1001SSH/releases/download/v1.4.1/evil.exe",
		"https://github.com/yellowdking/OtherRepo/releases/tag/v1.0.0",
		"https://objects.githubusercontent.com/yellowdking/1001SSH/releases/download/v1.4.1/app.exe",
		"https://user:pass@github.com/yellowdking/1001SSH/releases/tag/v1.4.1",
		"https://github.com:443/yellowdking/1001SSH/releases/tag/v1.4.1",
		"https://github.com:/yellowdking/1001SSH/releases/tag/v1.4.1",
		"https://github.com/yellowdking/1001SSH/releases/../../attacker/repo/releases/download/v1/evil.exe",
		"https://github.com/yellowdking/1001SSH/releases/..%2f..%2fattacker/repo",
		"https://github.com/yellowdking/1001SSH/releases/",
	}
	for _, u := range invalid {
		if isTrustedGitHubURL(u) {
			t.Errorf("expected untrusted URL %q to be rejected", u)
		}
	}
}

func TestCheckReleaseRedirectAndEmptyFieldGuards(t *testing.T) {
	// Verify CheckRedirect policy directly.
	okReq, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repositories/12345/releases/latest", nil)
	if err := checkReleaseRedirect(okReq, []*http.Request{okReq}); err != nil {
		t.Fatalf("expected https://api.github.com redirect to be allowed, got %v", err)
	}
	for _, badURL := range []string{
		"http://api.github.com/repos/yellowdking/1001SSH/releases/latest",
		"https://evil.example.com/releases/latest",
		"https://github.com/yellowdking/1001SSH/releases/latest",
		"https://user@api.github.com/repos/yellowdking/1001SSH/releases/latest",
		"https://api.github.com:8443/repos/yellowdking/1001SSH/releases/latest",
	} {
		req, _ := http.NewRequest(http.MethodGet, badURL, nil)
		if err := checkReleaseRedirect(req, []*http.Request{okReq}); err == nil {
			t.Errorf("expected redirect to %q to be rejected", badURL)
		}
	}
	if err := checkReleaseRedirect(okReq, make([]*http.Request, 5)); err == nil {
		t.Fatal("expected redirect loop (>=5) to be rejected")
	}

	// End-to-end redirect to non-api.github.com must fail without touching target server.
	var targetHits int
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/yellowdking/1001SSH/releases/tag/v9.9.9"}`))
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()

	if _, err := checkReleaseAtURL(context.Background(), redirSrv.URL, "1.4.0"); err == nil {
		t.Fatal("expected redirect to non-api.github.com host to fail")
	}
	if targetHits != 0 {
		t.Fatalf("redirect target must never be contacted, got %d hits", targetHits)
	}

	// Empty html_url or tag_name must be rejected.
	for _, payload := range []string{
		`{"tag_name": "v1.4.1", "html_url": ""}`,
		`{"tag_name": "", "html_url": "https://github.com/yellowdking/1001SSH/releases/tag/v1.4.1"}`,
		`{"tag_name": "v1.4.1", "html_url": "https://github.com/attacker/1001SSH/releases/tag/v1.4.1"}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(payload))
		}))
		_, err := checkReleaseAtURL(context.Background(), srv.URL, "1.4.0")
		srv.Close()
		if err == nil {
			t.Fatalf("expected error for invalid payload %s", payload)
		}
	}
}

func TestSelectReleaseAssetURLByOSAndArch(t *testing.T) {
	fallback := "https://github.com/yellowdking/1001SSH/releases/tag/v1.5.0"
	assets := []ghAsset{
		{Name: "1001SSH-v1.5.0-windows-amd64.exe", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v1.5.0/1001SSH-v1.5.0-windows-amd64.exe"},
		{Name: "1001SSH-v1.5.0-windows-arm64.exe", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v1.5.0/1001SSH-v1.5.0-windows-arm64.exe"},
		{Name: "1001SSH-v1.5.0-darwin-arm64.dmg", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v1.5.0/1001SSH-v1.5.0-darwin-arm64.dmg"},
		{Name: "1001SSH-v1.5.0-darwin-amd64.dmg", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v1.5.0/1001SSH-v1.5.0-darwin-amd64.dmg"},
		{Name: "1001SSH-v1.5.0-linux-amd64.AppImage", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v1.5.0/1001SSH-v1.5.0-linux-amd64.AppImage"},
	}

	if got := selectReleaseAssetURL("windows", "amd64", assets, fallback); got != assets[0].BrowserDownloadURL {
		t.Fatalf("windows/amd64 got %q", got)
	}
	if got := selectReleaseAssetURL("windows", "arm64", assets, fallback); got != assets[1].BrowserDownloadURL {
		t.Fatalf("windows/arm64 got %q", got)
	}
	if got := selectReleaseAssetURL("darwin", "arm64", assets, fallback); got != assets[2].BrowserDownloadURL {
		t.Fatalf("darwin/arm64 got %q", got)
	}
	if got := selectReleaseAssetURL("darwin", "amd64", assets, fallback); got != assets[3].BrowserDownloadURL {
		t.Fatalf("darwin/amd64 got %q", got)
	}
	if got := selectReleaseAssetURL("linux", "amd64", assets, fallback); got != assets[4].BrowserDownloadURL {
		t.Fatalf("linux/amd64 got %q", got)
	}
	// macOS with Windows-only release assets must fall back to HTML release URL, NEVER .exe!
	winOnly := assets[:2]
	if got := selectReleaseAssetURL("darwin", "arm64", winOnly, fallback); got != fallback {
		t.Fatalf("expected darwin with win-only assets to use fallback %q, got %q", fallback, got)
	}
}

func TestMajorV2UpgradeFrom181AndUniversalAssets(t *testing.T) {
	var seenUserAgents []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUserAgents = append(seenUserAgents, r.Header.Get("User-Agent"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "v2.0.0",
			"html_url": "https://github.com/yellowdking/1001SSH/releases/tag/v2.0.0",
			"body": "Unified v2.0.0 release",
			"published_at": "2026-12-04T00:00:00Z",
			"assets": [
				{"name": "1001SSH-v2.0.0-windows-amd64-portable.zip", "browser_download_url": "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/1001SSH-v2.0.0-windows-amd64-portable.zip"},
				{"name": "1001SSH-v2.0.0-windows-amd64.exe", "browser_download_url": "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/1001SSH-v2.0.0-windows-amd64.exe"},
				{"name": "1001SSH-v2.0.0-darwin-universal.dmg", "browser_download_url": "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/1001SSH-v2.0.0-darwin-universal.dmg"},
				{"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/SHA256SUMS.txt"}
			]
		}`))
	}))
	defer srv.Close()

	// 1.8.1 -> 2.0.0 reports HasUpdate=true and selects platform-appropriate v2.0.0 asset.
	up, err := checkReleaseAtURL(context.Background(), srv.URL, "1.8.1")
	if err != nil {
		t.Fatalf("checkReleaseAtURL(1.8.1) failed: %v", err)
	}
	wantDL := "https://github.com/yellowdking/1001SSH/releases/tag/v2.0.0"
	switch runtime.GOOS {
	case "windows":
		wantDL = "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/1001SSH-v2.0.0-windows-amd64.exe"
	case "darwin":
		wantDL = "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/1001SSH-v2.0.0-darwin-universal.dmg"
	}
	if !up.HasUpdate || up.CurrentVersion != "1.8.1" || up.LatestVersion != "2.0.0" || up.DownloadURL != wantDL {
		t.Fatalf("unexpected 1.8.1 -> 2.0.0 update result: %+v", up)
	}

	// 2.0.0 -> 2.0.0 reports HasUpdate=false and sends 1001SSH/2.0.0 User-Agent.
	cur, err := checkReleaseAtURL(context.Background(), srv.URL, "2.0.0")
	if err != nil {
		t.Fatalf("checkReleaseAtURL(2.0.0) failed: %v", err)
	}
	if cur.HasUpdate || cur.CurrentVersion != "2.0.0" || cur.LatestVersion != "2.0.0" {
		t.Fatalf("expected HasUpdate=false at 2.0.0, got %+v", cur)
	}
	if len(seenUserAgents) != 2 || seenUserAgents[0] != "1001SSH/1.8.1" || seenUserAgents[1] != "1001SSH/2.0.0" {
		t.Fatalf("unexpected User-Agent headers: %v", seenUserAgents)
	}

	// Verify explicit v2.0.0 asset selection across Windows amd64 and macOS Universal (arm64 & amd64).
	v2Fallback := "https://github.com/yellowdking/1001SSH/releases/tag/v2.0.0"
	v2Assets := []ghAsset{
		{Name: "1001SSH-v2.0.0-windows-amd64-portable.zip", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/1001SSH-v2.0.0-windows-amd64-portable.zip"},
		{Name: "1001SSH-v2.0.0-windows-amd64.exe", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/1001SSH-v2.0.0-windows-amd64.exe"},
		{Name: "1001SSH-v2.0.0-darwin-universal.dmg", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/1001SSH-v2.0.0-darwin-universal.dmg"},
		{Name: "SHA256SUMS.txt", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v2.0.0/SHA256SUMS.txt"},
	}
	if got := selectReleaseAssetURL("windows", "amd64", v2Assets, v2Fallback); got != v2Assets[1].BrowserDownloadURL {
		t.Fatalf("windows/amd64 v2.0.0 asset got %q, want .exe", got)
	}
	if got := selectReleaseAssetURL("darwin", "arm64", v2Assets, v2Fallback); got != v2Assets[2].BrowserDownloadURL {
		t.Fatalf("darwin/arm64 v2.0.0 asset got %q, want universal .dmg", got)
	}
	if got := selectReleaseAssetURL("darwin", "amd64", v2Assets, v2Fallback); got != v2Assets[2].BrowserDownloadURL {
		t.Fatalf("darwin/amd64 v2.0.0 asset got %q, want universal .dmg", got)
	}

	setupAssets := []ghAsset{
		{Name: "1001SSH-v2.8.0-windows-amd64.exe", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v2.8.0/1001SSH-v2.8.0-windows-amd64.exe"},
		{Name: "1001SSH-v2.8.0-windows-amd64-setup.exe", BrowserDownloadURL: "https://github.com/yellowdking/1001SSH/releases/download/v2.8.0/1001SSH-v2.8.0-windows-amd64-setup.exe"},
	}
	if got := selectReleaseAssetURL("windows", "amd64", setupAssets, v2Fallback); got != setupAssets[1].BrowserDownloadURL {
		t.Fatalf("windows/amd64 setup asset got %q, want setup.exe", got)
	}
}
