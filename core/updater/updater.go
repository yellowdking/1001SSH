package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/netproxy"
)

const (
	latestReleaseAPI         = "https://api.github.com/repos/yellowdking/1001SSH/releases/latest"
	trustedReleasePathPrefix = "/yellowdking/1001SSH/releases/"
	maxReleaseResponseSize   = 4 << 20 // 4 MiB
)

func checkReleaseRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("更新接口重定向次数过多")
	}
	if req == nil || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("拒绝非 HTTPS 更新重定向")
	}
	if req.URL.User != nil || req.URL.Port() != "" || !strings.EqualFold(req.URL.Host, "api.github.com") {
		return errors.New("拒绝跳转到不受信任的更新主机")
	}
	return nil
}

var releaseHTTPClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ResponseHeaderTimeout: 10 * time.Second,
	},
	CheckRedirect: checkReleaseRedirect,
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	HTMLURL     string    `json:"html_url"`
	Body        string    `json:"body"`
	PublishedAt string    `json:"published_at"`
	Assets      []ghAsset `json:"assets"`
}

func defaultRepoSlugForGOOS(goos string) string {
	switch goos {
	case "ios":
		return "yellowdking/1001SSH-iOS"
	case "android":
		return "yellowdking/1001SSH-Android"
	default:
		return ""
	}
}

// CheckLatestRelease queries GitHub Releases API to see if a newer 1001SSH version exists.
func CheckLatestRelease(ctx context.Context, currentVersion string) (models.UpdateCheckResult, error) {
	return CheckLatestReleaseWithProxy(ctx, currentVersion, models.ProxyConfig{Type: models.ProxyNone})
}

// CheckLatestReleaseWithProxy queries GitHub Releases API using the configured App Proxy (if any).
func CheckLatestReleaseWithProxy(ctx context.Context, currentVersion string, proxyCfg models.ProxyConfig) (models.UpdateCheckResult, error) {
	return CheckLatestReleaseWithClient(ctx, currentVersion, releaseClientForProxy(proxyCfg))
}

// CheckLatestReleaseWithClient queries GitHub Releases API using an optional custom *http.Client.
func CheckLatestReleaseWithClient(ctx context.Context, currentVersion string, client *http.Client) (models.UpdateCheckResult, error) {
	if repo := defaultRepoSlugForGOOS(runtime.GOOS); repo != "" {
		return CheckLatestReleaseForRepoWithClient(ctx, repo, currentVersion, client)
	}
	return checkReleaseAtURLRepoWithClient(ctx, latestReleaseAPI, trustedReleasePathPrefix, currentVersion, client)
}

// CheckLatestReleaseForRepo checks the latest release of "owner/name" (e.g. the
// platform-specific repo that ships .apk / .ipa assets).
func CheckLatestReleaseForRepo(ctx context.Context, repoSlug, currentVersion string) (models.UpdateCheckResult, error) {
	return CheckLatestReleaseForRepoWithClient(ctx, repoSlug, currentVersion, nil)
}

// CheckLatestReleaseForRepoWithProxy checks the latest release of "owner/name" using the configured App Proxy.
func CheckLatestReleaseForRepoWithProxy(ctx context.Context, repoSlug, currentVersion string, proxyCfg models.ProxyConfig) (models.UpdateCheckResult, error) {
	return CheckLatestReleaseForRepoWithClient(ctx, repoSlug, currentVersion, releaseClientForProxy(proxyCfg))
}

// CheckLatestReleaseForRepoWithClient checks the latest release of "owner/name" using an optional custom *http.Client.
func CheckLatestReleaseForRepoWithClient(ctx context.Context, repoSlug, currentVersion string, client *http.Client) (models.UpdateCheckResult, error) {
	repoSlug = strings.Trim(strings.TrimSpace(repoSlug), "/")
	if repoSlug == "" {
		repoSlug = defaultRepoSlugForGOOS(runtime.GOOS)
	}
	if repoSlug == "" {
		return checkReleaseAtURLRepoWithClient(ctx, latestReleaseAPI, trustedReleasePathPrefix, currentVersion, client)
	}
	parts := strings.Split(repoSlug, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || strings.ContainsAny(repoSlug, " \\?#%") || strings.Contains(repoSlug, "..") {
		return models.UpdateCheckResult{}, errors.New("invalid repo slug")
	}
	return checkReleaseAtURLRepoWithClient(ctx, "https://api.github.com/repos/"+repoSlug+"/releases/latest", "/"+repoSlug+"/releases/", currentVersion, client)
}

func releaseClientForProxy(proxyCfg models.ProxyConfig) *http.Client {
	host := strings.TrimSpace(proxyCfg.Host)
	if proxyCfg.Type == "" || proxyCfg.Type == models.ProxyNone || host == "" || proxyCfg.Port <= 0 {
		return releaseHTTPClient
	}
	c := netproxy.NewHTTPClient(proxyCfg, 15*time.Second)
	c.CheckRedirect = checkReleaseRedirect
	return c
}

func isTrustedGitHubURL(raw string) bool {
	return isTrustedRepoURL(raw, trustedReleasePathPrefix)
}

func isTrustedRepoURL(raw, pathPrefix string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "\\") {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" {
		return false
	}
	if u.User != nil || u.Port() != "" || !strings.EqualFold(u.Host, "github.com") {
		return false
	}
	lowerRawPath := strings.ToLower(u.RawPath)
	if strings.Contains(lowerRawPath, "%2f") || strings.Contains(lowerRawPath, "%5c") || strings.Contains(lowerRawPath, "%2e") {
		return false
	}
	if !strings.HasPrefix(u.Path, pathPrefix) || len(u.Path) <= len(pathPrefix) {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func stripVersionPrefix(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		return v[1:]
	}
	return v
}

func checkReleaseAtURL(ctx context.Context, apiURL, currentVersion string) (models.UpdateCheckResult, error) {
	return checkReleaseAtURLRepoWithClient(ctx, apiURL, trustedReleasePathPrefix, currentVersion, nil)
}

func checkReleaseAtURLRepo(ctx context.Context, apiURL, pathPrefix, currentVersion string) (models.UpdateCheckResult, error) {
	return checkReleaseAtURLRepoWithClient(ctx, apiURL, pathPrefix, currentVersion, nil)
}

func checkReleaseAtURLRepoWithClient(ctx context.Context, apiURL, pathPrefix, currentVersion string, client *http.Client) (models.UpdateCheckResult, error) {
	if client == nil {
		client = releaseHTTPClient
	} else if client.CheckRedirect == nil {
		cp := *client
		cp.CheckRedirect = checkReleaseRedirect
		client = &cp
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	cur := stripVersionPrefix(currentVersion)

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, apiURL, nil)
	if err != nil {
		return models.UpdateCheckResult{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "1001SSH/"+cur)

	resp, err := client.Do(req)
	if err != nil {
		return models.UpdateCheckResult{}, fmt.Errorf("检查更新失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return models.UpdateCheckResult{}, fmt.Errorf("GitHub API 返回状态 %d", resp.StatusCode)
	}

	var rel ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReleaseResponseSize)).Decode(&rel); err != nil {
		return models.UpdateCheckResult{}, fmt.Errorf("解析版本信息失败: %w", err)
	}

	releaseURL := strings.TrimSpace(rel.HTMLURL)
	if !isTrustedRepoURL(releaseURL, pathPrefix) {
		return models.UpdateCheckResult{}, errors.New("更新接口返回了不受信任的发布页地址")
	}

	latest := stripVersionPrefix(rel.TagName)
	if _, ok := parseSemver(latest); !ok {
		return models.UpdateCheckResult{}, errors.New("更新接口返回了无效的版本号")
	}

	downloadURL := selectReleaseAssetURLFor(runtime.GOOS, runtime.GOARCH, rel.Assets, releaseURL, pathPrefix)

	return models.UpdateCheckResult{
		CurrentVersion: cur,
		LatestVersion:  latest,
		HasUpdate:      IsNewerVersion(cur, latest),
		ReleaseURL:     releaseURL,
		DownloadURL:    downloadURL,
		ReleaseNotes:   strings.TrimSpace(rel.Body),
		PublishedAt:    rel.PublishedAt,
	}, nil
}

type semver struct {
	nums [3]int
	pre  []string
}

// IsNewerVersion compares two semantic versions (e.g. "1.1.3" vs "1.2.0", "1.2.0-beta" vs "1.2.0").
func IsNewerVersion(current, latest string) bool {
	l, lok := parseSemver(latest)
	if !lok {
		return false
	}
	c, cok := parseSemver(current)
	if !cok {
		return false
	}
	for i := 0; i < 3; i++ {
		if l.nums[i] != c.nums[i] {
			return l.nums[i] > c.nums[i]
		}
	}
	// Per SemVer 2.0.0: a version with pre-release identifiers has lower precedence than a normal version.
	if len(c.pre) == 0 && len(l.pre) == 0 {
		return false
	}
	if len(c.pre) > 0 && len(l.pre) == 0 {
		return true
	}
	if len(c.pre) == 0 && len(l.pre) > 0 {
		return false
	}
	for i := 0; i < len(c.pre) && i < len(l.pre); i++ {
		if c.pre[i] == l.pre[i] {
			continue
		}
		cn, cnum := parseASCIIDigits(c.pre[i])
		ln, lnum := parseASCIIDigits(l.pre[i])
		switch {
		case cnum && lnum:
			return ln > cn
		case cnum && !lnum:
			return true // numeric < alphanumeric
		case !cnum && lnum:
			return false
		default:
			return l.pre[i] > c.pre[i]
		}
	}
	return len(l.pre) > len(c.pre)
}

func parseASCIIDigits(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseSemver(v string) (semver, bool) {
	v = stripVersionPrefix(v)
	if v == "" {
		return semver{}, false
	}
	if idx := strings.IndexByte(v, '+'); idx >= 0 {
		v = v[:idx]
	}
	core, preStr, hasPre := strings.Cut(v, "-")
	if core == "" {
		return semver{}, false
	}
	parts := strings.Split(core, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return semver{}, false
	}
	var out semver
	for i := 0; i < len(parts); i++ {
		n, ok := parseASCIIDigits(parts[i])
		if !ok || n > uint64(^uint(0)>>1) {
			return semver{}, false
		}
		out.nums[i] = int(n)
	}
	if hasPre {
		if preStr == "" {
			return semver{}, false
		}
		preParts := strings.Split(preStr, ".")
		for _, p := range preParts {
			if p == "" {
				return semver{}, false
			}
		}
		out.pre = preParts
	}
	return out, true
}

func archMatchesAsset(goarch, lowerName string) bool {
	switch goarch {
	case "arm64":
		return strings.Contains(lowerName, "arm64") || strings.Contains(lowerName, "aarch64") || strings.Contains(lowerName, "universal")
	case "amd64":
		return strings.Contains(lowerName, "amd64") || strings.Contains(lowerName, "x86_64") || strings.Contains(lowerName, "x64") || strings.Contains(lowerName, "universal")
	default:
		return strings.Contains(lowerName, goarch)
	}
}

func selectReleaseAssetURL(goos, goarch string, assets []ghAsset, fallbackURL string) string {
	return selectReleaseAssetURLFor(goos, goarch, assets, fallbackURL, trustedReleasePathPrefix)
}

func selectReleaseAssetURLFor(goos, goarch string, assets []ghAsset, fallbackURL, pathPrefix string) string {
	var osFallback string
	var winArchExe string
	if goos == "ios" || goos == "android" {
		if u := selectMobileAsset(goos, assets, pathPrefix); u != "" {
			return u
		}
		return fallbackURL
	}
	for _, asset := range assets {
		dl := strings.TrimSpace(asset.BrowserDownloadURL)
		if !isTrustedRepoURL(dl, pathPrefix) {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(asset.Name))
		switch goos {
		case "windows":
			if !strings.HasSuffix(name, ".exe") {
				continue
			}
			if archMatchesAsset(goarch, name) {
				if strings.Contains(name, "setup") {
					return dl
				}
				if winArchExe == "" {
					winArchExe = dl
				}
				continue
			}
			if osFallback == "" {
				osFallback = dl
			}
		case "darwin":
			isMacAsset := strings.HasSuffix(name, ".dmg") || strings.HasSuffix(name, ".pkg") ||
				((strings.Contains(name, "darwin") || strings.Contains(name, "macos")) && (strings.HasSuffix(name, ".zip") || strings.HasSuffix(name, ".tar.gz")))
			if !isMacAsset {
				continue
			}
			if archMatchesAsset(goarch, name) {
				return dl
			}
			if osFallback == "" {
				osFallback = dl
			}
		case "linux":
			isLinuxAsset := strings.HasSuffix(name, ".appimage") || strings.HasSuffix(name, ".deb") || strings.HasSuffix(name, ".rpm") ||
				(strings.Contains(name, "linux") && (strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz") || strings.HasSuffix(name, ".zip")))
			if !isLinuxAsset {
				continue
			}
			if archMatchesAsset(goarch, name) {
				return dl
			}
			if osFallback == "" {
				osFallback = dl
			}
		}
	}
	if winArchExe != "" {
		return winArchExe
	}
	if osFallback != "" {
		return osFallback
	}
	return fallbackURL
}
