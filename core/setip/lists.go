package setip

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/netproxy"
)

const (
	DefaultSetipScriptURL  = "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh"
	DefaultSetipSHA256URL  = "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh.sha256"
	DefaultIPListBaseURL   = "https://raw.githubusercontent.com/yellowdking/setip/ip-data"
	LegacyMetowolfBaseURL  = "https://metowolf.github.io/iplist/data"
	DefaultCFIPv4URL        = "https://www.cloudflare.com/ips-v4"
	DefaultCFIPv6URL        = "https://www.cloudflare.com/ips-v6"
	LatestKnownSetipVersion = "2.1.2"

	maxDownloadBytes = 8 << 20 // 8 MiB per list / script
	downloadWorkers  = 8
)

// SetipScriptMirror pairs a setip.sh URL with its corresponding .sha256 verification URL.
type SetipScriptMirror struct {
	ScriptURL string
	SHA256URL string
}

// DefaultIPListMirrorURLs matches setip v2.1.2 primary + jsDelivr + legacy metowolf fallbacks.
var DefaultIPListMirrorURLs = []string{
	"https://raw.githubusercontent.com/yellowdking/setip/ip-data",
	"https://cdn.jsdelivr.net/gh/yellowdking/setip@ip-data",
	"https://fastly.jsdelivr.net/gh/yellowdking/setip@ip-data",
	"https://metowolf.github.io/iplist/data",
	"https://cdn.jsdelivr.net/gh/metowolf/iplist@master/data",
	"https://fastly.jsdelivr.net/gh/metowolf/iplist@master/data",
	"https://raw.githubusercontent.com/metowolf/iplist/master/data",
}

// DefaultSetipScriptMirrors provides ordered mirror fallbacks for setip.sh + setip.sh.sha256.
var DefaultSetipScriptMirrors = []SetipScriptMirror{
	{
		ScriptURL: "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh",
		SHA256URL: "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh.sha256",
	},
	{
		ScriptURL: "https://cdn.jsdelivr.net/gh/yellowdking/setip@main/setip.sh",
		SHA256URL: "https://cdn.jsdelivr.net/gh/yellowdking/setip@main/setip.sh.sha256",
	},
	{
		ScriptURL: "https://fastly.jsdelivr.net/gh/yellowdking/setip@main/setip.sh",
		SHA256URL: "https://fastly.jsdelivr.net/gh/yellowdking/setip@main/setip.sh.sha256",
	},
}

var (
	setipScriptVerRe = regexp.MustCompile(`(?m)^[[:space:]]*(?:export[[:space:]]+)?(?:SETIP_VERSION|VERSION)[[:space:]]*=[[:space:]]*["']?([^"'\r\n#]+)["']?`)
	semverTokenRe    = regexp.MustCompile(`([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.-]+)?)`)
)

// UpstreamSources allows overriding remote URLs in unit tests while defaulting to production URLs.
type UpstreamSources struct {
	SetipScriptURL string
	SetipSHA256URL string
	IPListBaseURL  string
	CFIPv4URL      string
	CFIPv6URL      string
}

func defaultUpstreamSources() UpstreamSources {
	return UpstreamSources{
		SetipScriptURL: DefaultSetipScriptURL,
		SetipSHA256URL: DefaultSetipSHA256URL,
		IPListBaseURL:  DefaultIPListBaseURL,
		CFIPv4URL:      DefaultCFIPv4URL,
		CFIPv6URL:      DefaultCFIPv6URL,
	}
}

type cacheMeta struct {
	UpdatedAt         string `json:"updatedAt"`
	ListScriptVersion string `json:"listScriptVersion,omitempty"`
	ManifestAt        string `json:"manifestAt,omitempty"`
	ScriptVersion     string `json:"scriptVersion,omitempty"`
	ScriptSHA256      string `json:"scriptSha256,omitempty"`
}

type ipDataManifest struct {
	GeneratedAt string `json:"generated_at"`
}

// NormalizeSetipVersion strips leading "setip " / "v" / whitespace and extracts clean semver (e.g. "2.1.0").
func NormalizeSetipVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "setip") {
		s = strings.TrimSpace(s[5:])
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	s = strings.TrimSpace(s)
	if m := semverTokenRe.FindString(s); m != "" {
		return m
	}
	return s
}

// ParseSetipScriptVersion extracts SETIP_VERSION="2.1.0" (or VERSION="...") from setip.sh contents.
func ParseSetipScriptVersion(scriptBytes []byte) string {
	if len(scriptBytes) == 0 {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(scriptBytes))
	linesRead := 0
	for sc.Scan() && linesRead < 200 {
		linesRead++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := setipScriptVerRe.FindStringSubmatch(line); len(m) == 2 {
			if v := NormalizeSetipVersion(m[1]); v != "" {
				return v
			}
		}
	}
	if m := setipScriptVerRe.FindSubmatch(scriptBytes); len(m) == 2 {
		return NormalizeSetipVersion(string(m[1]))
	}
	return ""
}

func parseSemverParts(ver string) ([]int, string, bool) {
	clean := NormalizeSetipVersion(ver)
	if clean == "" {
		return nil, "", false
	}
	core, pre, _ := strings.Cut(clean, "-")
	segs := strings.Split(core, ".")
	if len(segs) < 2 {
		return nil, "", false
	}
	nums := make([]int, 0, len(segs))
	for _, seg := range segs {
		if seg == "" {
			return nil, "", false
		}
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 {
			return nil, "", false
		}
		nums = append(nums, n)
	}
	for len(nums) < 3 {
		nums = append(nums, 0)
	}
	return nums, pre, true
}

// IsSetipVersionOutdated reports whether serverVer is older than targetVer.
// If targetVer is empty, returns false. If serverVer is empty while targetVer is non-empty, returns true.
func IsSetipVersionOutdated(serverVer, targetVer string) bool {
	tClean := NormalizeSetipVersion(targetVer)
	if tClean == "" {
		return false
	}
	sClean := NormalizeSetipVersion(serverVer)
	if sClean == "" {
		return true
	}
	if sClean == tClean {
		return false
	}
	sNums, sPre, sOK := parseSemverParts(sClean)
	tNums, tPre, tOK := parseSemverParts(tClean)
	if sOK && tOK {
		maxLen := len(sNums)
		if len(tNums) > maxLen {
			maxLen = len(tNums)
		}
		for i := 0; i < maxLen; i++ {
			var sv, tv int
			if i < len(sNums) {
				sv = sNums[i]
			}
			if i < len(tNums) {
				tv = tNums[i]
			}
			if sv != tv {
				return sv < tv
			}
		}
		// Equal numeric core: pre-release < final release
		if sPre != "" && tPre == "" {
			return true
		}
		if sPre == "" && tPre != "" {
			return false
		}
		return sPre < tPre
	}
	return sClean != tClean
}

func resolveScriptMirrors(sources UpstreamSources) []SetipScriptMirror {
	sURL := strings.TrimSpace(sources.SetipScriptURL)
	hURL := strings.TrimSpace(sources.SetipSHA256URL)
	isDefaultScript := sURL == "" || sURL == DefaultSetipScriptURL
	isDefaultSHA := hURL == "" || hURL == DefaultSetipSHA256URL
	if isDefaultScript && isDefaultSHA {
		out := make([]SetipScriptMirror, len(DefaultSetipScriptMirrors))
		copy(out, DefaultSetipScriptMirrors)
		return out
	}
	if sURL == "" {
		sURL = DefaultSetipScriptURL
	}
	if hURL == "" {
		if !isDefaultScript {
			hURL = sURL + ".sha256"
		} else {
			hURL = DefaultSetipSHA256URL
		}
	}
	// Explicit custom override: deterministic single source without falling back to internet mirrors.
	return []SetipScriptMirror{{ScriptURL: sURL, SHA256URL: hURL}}
}

func resolveIPListBaseMirrors(sources UpstreamSources) []string {
	bURL := strings.TrimRight(strings.TrimSpace(sources.IPListBaseURL), "/")
	defURL := strings.TrimRight(DefaultIPListBaseURL, "/")
	if bURL == "" || bURL == defURL {
		out := make([]string, len(DefaultIPListMirrorURLs))
		copy(out, DefaultIPListMirrorURLs)
		return out
	}
	// Explicit custom override: deterministic single source without falling back to internet mirrors.
	return []string{bURL}
}

func requiredBaseListFiles() []string {
	files := make([]string, 0, 36)
	files = append(files, "china.txt", "cn.txt")
	for _, p := range provinceCatalog {
		files = append(files, p.Code+".txt")
	}
	return files
}

func listURLForFile(baseURL, fileName string) string {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	switch fileName {
	case "china.txt":
		return baseURL + "/special/china.txt"
	case "cn.txt":
		return baseURL + "/country/CN.txt"
	default:
		return baseURL + "/cncity/" + fileName
	}
}

func fetchBytes(ctx context.Context, client *http.Client, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "GravitySSH/2.5.4")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d (%s)", resp.StatusCode, targetURL)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("下载内容为空 (%s)", targetURL)
	}
	return raw, nil
}

func extractSHA256Hex(raw []byte) (string, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return "", errors.New("SHA-256 校验文件为空")
	}
	firstLine, _, _ := strings.Cut(text, "\n")
	fields := strings.Fields(firstLine)
	if len(fields) == 0 {
		return "", errors.New("SHA-256 校验格式无效")
	}
	cand := strings.ToLower(strings.TrimSpace(fields[0]))
	if len(cand) != 64 {
		return "", fmt.Errorf("SHA-256 长度无效: %d", len(cand))
	}
	if _, err := hex.DecodeString(cand); err != nil {
		return "", fmt.Errorf("SHA-256 包含非十六进制字符: %w", err)
	}
	return cand, nil
}

func downloadVerifiedSetipScript(ctx context.Context, client *http.Client, mirrors []SetipScriptMirror) (scriptBytes []byte, version string, actualSHA string, err error) {
	var lastErr error
	for _, m := range mirrors {
		if ctx.Err() != nil {
			return nil, "", "", ctx.Err()
		}
		sb, sErr := fetchBytes(ctx, client, m.ScriptURL)
		if sErr != nil {
			lastErr = fmt.Errorf("下载 setip.sh 失败: %w", sErr)
			continue
		}
		hb, hErr := fetchBytes(ctx, client, m.SHA256URL)
		if hErr != nil {
			lastErr = fmt.Errorf("下载 setip.sh.sha256 失败: %w", hErr)
			continue
		}
		expectedSHA, pErr := extractSHA256Hex(hb)
		if pErr != nil {
			lastErr = pErr
			continue
		}
		sum := sha256.Sum256(sb)
		shaHex := hex.EncodeToString(sum[:])
		if shaHex != expectedSHA {
			lastErr = fmt.Errorf("setip.sh SHA-256 校验失败 (预期 %s, 实际 %s)", expectedSHA, shaHex)
			continue
		}
		if !strings.HasPrefix(string(sb), "#!/") {
			lastErr = errors.New("setip.sh 脚本头无效")
			continue
		}
		ver := ParseSetipScriptVersion(sb)
		return sb, ver, shaHex, nil
	}
	if lastErr == nil {
		lastErr = errors.New("下载 setip.sh 失败")
	}
	return nil, "", "", lastErr
}

func fetchUpstreamScriptSHA(ctx context.Context, client *http.Client, mirrors []SetipScriptMirror) (string, SetipScriptMirror, error) {
	var lastErr error
	for _, m := range mirrors {
		if ctx.Err() != nil {
			return "", SetipScriptMirror{}, ctx.Err()
		}
		hb, hErr := fetchBytes(ctx, client, m.SHA256URL)
		if hErr != nil {
			lastErr = hErr
			continue
		}
		shaHex, pErr := extractSHA256Hex(hb)
		if pErr != nil {
			lastErr = pErr
			continue
		}
		return shaHex, m, nil
	}
	if lastErr == nil {
		lastErr = errors.New("获取 setip.sh.sha256 失败")
	}
	return "", SetipScriptMirror{}, lastErr
}

func readCachedScriptInfo(cacheDir string) (version string, shaHex string, modTime time.Time, ok bool) {
	if strings.TrimSpace(cacheDir) == "" {
		return "", "", time.Time{}, false
	}
	scriptPath := filepath.Join(cacheDir, "setip.sh")
	fi, err := os.Stat(scriptPath)
	if err != nil || fi.Size() <= 0 {
		return "", "", time.Time{}, false
	}
	raw, err := os.ReadFile(scriptPath)
	if err != nil || len(raw) == 0 {
		return "", "", time.Time{}, false
	}
	sum := sha256.Sum256(raw)
	return ParseSetipScriptVersion(raw), hex.EncodeToString(sum[:]), fi.ModTime(), true
}

// EnsureLatestSetipScript checks setip.sh.sha256 upstream (8s fast timeout) and, if local <cacheDir>/setip.sh
// is missing, outdated (< LatestKnownSetipVersion), or has a different SHA-256 than upstream, downloads and verifies
// the latest setip.sh, atomically updating <cacheDir>/setip.sh and meta.json.
func EnsureLatestSetipScript(
	ctx context.Context,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	sources UpstreamSources,
) (version string, sha string, updated bool, err error) {
	if strings.TrimSpace(cacheDir) == "" {
		return "", "", false, errors.New("缓存目录不能为空")
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return "", "", false, err
	}

	localVer, localSHA, _, hasLocal := readCachedScriptInfo(cacheDir)
	mirrors := resolveScriptMirrors(sources)

	checkCtx, cancelCheck := context.WithTimeout(ctx, 8*time.Second)
	fastClient := netproxy.NewHTTPClient(proxyCfg, 8*time.Second)
	remoteSHA, hitMirror, shaErr := fetchUpstreamScriptSHA(checkCtx, fastClient, mirrors)
	cancelCheck()

	if shaErr == nil && hasLocal && localSHA == remoteSHA && !IsSetipVersionOutdated(localVer, LatestKnownSetipVersion) {
		// Ensure meta.json has ScriptVersion & ScriptSHA256 persisted if missing
		updateMetaScriptFields(cacheDir, localVer, localSHA)
		return localVer, localSHA, false, nil
	}

	if shaErr != nil && !hasLocal {
		return "", "", false, fmt.Errorf("检查上游 setip.sh.sha256 失败: %w", shaErr)
	}
	if shaErr != nil && hasLocal {
		return localVer, localSHA, false, shaErr
	}

	// Build prioritized mirror list starting with hitMirror
	dlMirrors := make([]SetipScriptMirror, 0, len(mirrors))
	if hitMirror.ScriptURL != "" {
		dlMirrors = append(dlMirrors, hitMirror)
	}
	for _, m := range mirrors {
		if m.ScriptURL != hitMirror.ScriptURL {
			dlMirrors = append(dlMirrors, m)
		}
	}

	dlCtx, cancelDL := context.WithTimeout(ctx, 20*time.Second)
	defer cancelDL()
	dlClient := netproxy.NewHTTPClient(proxyCfg, 20*time.Second)
	scriptBytes, newVer, newSHA, dlErr := downloadVerifiedSetipScript(dlCtx, dlClient, dlMirrors)
	if dlErr != nil {
		return localVer, localSHA, false, dlErr
	}
	if err := writeFileAtomic(filepath.Join(cacheDir, "setip.sh"), scriptBytes, 0o755); err != nil {
		return localVer, localSHA, false, err
	}
	updateMetaScriptFields(cacheDir, newVer, newSHA)
	return newVer, newSHA, true, nil
}

func updateMetaScriptFields(cacheDir, scriptVer, scriptSHA string) {
	metaPath := filepath.Join(cacheDir, "meta.json")
	var m cacheMeta
	if raw, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(raw, &m)
	}
	changed := false
	if scriptVer != "" && m.ScriptVersion != scriptVer {
		m.ScriptVersion = scriptVer
		changed = true
	}
	if scriptSHA != "" && m.ScriptSHA256 != scriptSHA {
		m.ScriptSHA256 = scriptSHA
		changed = true
	}
	if changed && m.UpdatedAt != "" {
		if metaBytes, err := json.Marshal(m); err == nil {
			_ = writeFileAtomic(metaPath, metaBytes, 0o644)
		}
	}
}

func downloadListFileWithMirrors(ctx context.Context, client *http.Client, baseMirrors []string, fileName string) ([]byte, error) {
	var lastErr error
	for _, baseURL := range baseMirrors {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		u := listURLForFile(baseURL, fileName)
		body, fErr := fetchBytes(ctx, client, u)
		if fErr != nil {
			lastErr = fErr
			continue
		}
		pfxs, pErr := ParseCIDRsFromBytes(body)
		if pErr != nil {
			lastErr = fmt.Errorf("%s: %w", fileName, pErr)
			continue
		}
		if len(pfxs) == 0 {
			lastErr = fmt.Errorf("IP 名单 %s 为空", fileName)
			continue
		}
		collapsed := CollapseCIDRs(pfxs)
		return formatPrefixesText(collapsed), nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("下载 %s 失败", fileName)
	}
	return nil, lastErr
}

// RefreshLocalLists downloads setip.sh (+ SHA-256 verification), china.txt, cn.txt, all 34 province lists,
// and Cloudflare IPv4/IPv6 lists concurrently via App Proxy, validates every IP list CIDR, and immediately
// calls RebuildAllComboFiles so all saved and active combination lists are regenerated in lockstep.
func RefreshLocalLists(
	ctx context.Context,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	combos []models.SetipComboPreset,
	activeRuleRegions []string,
) (models.SetipListCacheStatus, error) {
	return RefreshLocalListsFromSources(ctx, proxyCfg, cacheDir, combos, activeRuleRegions, defaultUpstreamSources())
}

// RefreshLocalListsWithSources is an alias for RefreshLocalListsFromSources against configurable UpstreamSources.
func RefreshLocalListsWithSources(
	ctx context.Context,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	combos []models.SetipComboPreset,
	activeRuleRegions []string,
	sources UpstreamSources,
) (models.SetipListCacheStatus, error) {
	return RefreshLocalListsFromSources(ctx, proxyCfg, cacheDir, combos, activeRuleRegions, sources)
}

// RefreshLocalListsFromSources performs RefreshLocalLists against configurable UpstreamSources.
// When custom sources.IPListBaseURL or sources.SetipScriptURL are provided, ONLY those explicit URLs
// are used without falling back to external internet mirrors so unit tests stay 100% deterministic & offline.
func RefreshLocalListsFromSources(
	ctx context.Context,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	combos []models.SetipComboPreset,
	activeRuleRegions []string,
	sources UpstreamSources,
) (models.SetipListCacheStatus, error) {
	if strings.TrimSpace(cacheDir) == "" {
		return models.SetipListCacheStatus{}, errors.New("缓存目录不能为空")
	}
	def := defaultUpstreamSources()
	isCustomSource := (strings.TrimSpace(sources.IPListBaseURL) != "" && strings.TrimRight(strings.TrimSpace(sources.IPListBaseURL), "/") != strings.TrimRight(def.IPListBaseURL, "/")) ||
		(strings.TrimSpace(sources.SetipScriptURL) != "" && strings.TrimSpace(sources.SetipScriptURL) != def.SetipScriptURL)

	cfV4URL := strings.TrimSpace(sources.CFIPv4URL)
	cfV6URL := strings.TrimSpace(sources.CFIPv6URL)
	if cfV4URL == "" && !isCustomSource {
		cfV4URL = def.CFIPv4URL
	}
	if cfV6URL == "" && !isCustomSource {
		cfV6URL = def.CFIPv6URL
	}

	rawDir := filepath.Join(cacheDir, "raw")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		return models.SetipListCacheStatus{}, err
	}

	client := netproxy.NewHTTPClient(proxyCfg, 30*time.Second)

	// 1. Download & verify setip.sh against setip.sh.sha256 (with mirror fallback only when default URLs are used)
	scriptMirrors := resolveScriptMirrors(sources)
	scriptBytes, scriptVer, actualSHA, err := downloadVerifiedSetipScript(ctx, client, scriptMirrors)
	if err != nil {
		return models.SetipListCacheStatus{}, err
	}

	// 2. Concurrent download of 36 core IP lists (bounded 8 workers, with mirror fallback only when default URLs are used)
	baseMirrors := resolveIPListBaseMirrors(sources)
	baseFiles := requiredBaseListFiles()
	type dlResult struct {
		fileName string
		content  []byte
		err      error
	}

	jobs := make(chan string, len(baseFiles))
	for _, f := range baseFiles {
		jobs <- f
	}
	close(jobs)

	results := make(chan dlResult, len(baseFiles))
	dlCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	workers := downloadWorkers
	if len(baseFiles) < workers {
		workers = len(baseFiles)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for fname := range jobs {
				if dlCtx.Err() != nil {
					return
				}
				content, fErr := downloadListFileWithMirrors(dlCtx, client, baseMirrors, fname)
				if fErr != nil {
					results <- dlResult{fileName: fname, err: fErr}
					cancel()
					return
				}
				results <- dlResult{
					fileName: fname,
					content:  content,
				}
			}
		}()
	}
	wg.Wait()
	close(results)

	downloaded := make(map[string][]byte, len(baseFiles))
	for r := range results {
		if r.err != nil {
			return models.SetipListCacheStatus{}, fmt.Errorf("下载 IP 库失败: %w", r.err)
		}
		downloaded[r.fileName] = r.content
	}
	if len(downloaded) != len(baseFiles) {
		return models.SetipListCacheStatus{}, errors.New("IP 库下载不完整")
	}

	// Optional non-fatal Cloudflare IPv4 & IPv6 lists
	for _, cfItem := range []struct {
		url  string
		name string
	}{
		{url: cfV4URL, name: "cf-ips-v4.txt"},
		{url: cfV6URL, name: "cf-ips-v6.txt"},
	} {
		if cfItem.url == "" {
			continue
		}
		if cfBytes, cfErr := fetchBytes(ctx, client, cfItem.url); cfErr == nil {
			if pfxs, pErr := ParseCIDRsFromBytes(cfBytes); pErr == nil && len(pfxs) > 0 {
				_ = writeFileAtomic(filepath.Join(rawDir, cfItem.name), formatPrefixesText(CollapseCIDRs(pfxs)), 0o644)
			}
		}
	}

	// 3. Atomically write setip.sh and all 36 base lists
	if err := writeFileAtomic(filepath.Join(cacheDir, "setip.sh"), scriptBytes, 0o755); err != nil {
		return models.SetipListCacheStatus{}, err
	}
	for _, fname := range baseFiles {
		if err := writeFileAtomic(filepath.Join(rawDir, fname), downloaded[fname], 0o644); err != nil {
			return models.SetipListCacheStatus{}, err
		}
	}

	// 4. Rebuild all combination lists immediately in lockstep
	if _, err := RebuildAllComboFiles(cacheDir, combos, activeRuleRegions); err != nil {
		return models.SetipListCacheStatus{}, fmt.Errorf("生成组合地区名单失败: %w", err)
	}

	var manifestAt string
	mfCtx, mfCancel := context.WithTimeout(ctx, 5*time.Second)
	manifestAt, _ = fetchManifestAtFromMirrors(mfCtx, client, baseMirrors)
	mfCancel()

	nowStr := time.Now().UTC().Format(time.RFC3339)
	metaBytes, _ := json.Marshal(cacheMeta{
		UpdatedAt:         nowStr,
		ListScriptVersion: scriptVer,
		ManifestAt:        manifestAt,
		ScriptVersion:     scriptVer,
		ScriptSHA256:      actualSHA,
	})
	if err := writeFileAtomic(filepath.Join(cacheDir, "meta.json"), metaBytes, 0o644); err != nil {
		return models.SetipListCacheStatus{}, err
	}

	return GetCacheStatus(cacheDir, combos), nil
}

// CheckUpstreamSetipVersion checks whether upstream setip.sh.sha256 differs from local cache or if local script
// is outdated, updating local <cacheDir>/setip.sh if needed and returning the effective target script version.
func CheckUpstreamSetipVersion(
	ctx context.Context,
	proxyCfg models.ProxyConfig,
	cacheDir string,
) (string, bool, error) {
	ver, _, updated, err := EnsureLatestSetipScript(ctx, proxyCfg, cacheDir, defaultUpstreamSources())
	if IsSetipVersionOutdated(ver, LatestKnownSetipVersion) {
		ver = LatestKnownSetipVersion
	}
	return ver, updated, err
}

func fetchManifestAtFromMirrors(ctx context.Context, client *http.Client, baseMirrors []string) (string, error) {
	var lastErr error
	for _, baseURL := range baseMirrors {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
		if trimmed == "" || strings.Contains(trimmed, "metowolf") {
			continue
		}
		body, err := fetchBytes(ctx, client, trimmed+"/manifest.json")
		if err != nil {
			lastErr = err
			continue
		}
		var mf ipDataManifest
		if err := json.Unmarshal(body, &mf); err != nil {
			lastErr = err
			continue
		}
		ts := strings.TrimSpace(mf.GeneratedAt)
		if ts == "" {
			lastErr = errors.New("manifest.json 缺少 generated_at")
			continue
		}
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			lastErr = err
			continue
		}
		return ts, nil
	}
	if lastErr == nil {
		lastErr = errors.New("未获取到 ip-data manifest.json")
	}
	return "", lastErr
}

// FetchUpstreamIPDataManifestAt fetches generated_at from yellowdking/setip@ip-data/manifest.json
// so GravitySSH detects upstream GeoIP list refreshes (such as fused metowolf+ip2region+mayaxcn updates).
func FetchUpstreamIPDataManifestAt(ctx context.Context, proxyCfg models.ProxyConfig) (string, error) {
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client := netproxy.NewHTTPClient(proxyCfg, 5*time.Second)
	return fetchManifestAtFromMirrors(checkCtx, client, resolveIPListBaseMirrors(defaultUpstreamSources()))
}

// CacheListsNeedUpgrade reports whether <cacheDir>'s 36 base IP lists were downloaded before
// LatestKnownSetipVersion (e.g. before v2.1.1's fused metowolf+ip2region+mayaxcn provincial lists),
// even if CheckUpstreamSetipVersion already updated setip.sh in isolation.
func CacheListsNeedUpgrade(cacheDir string) bool {
	if strings.TrimSpace(cacheDir) == "" {
		return true
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, "meta.json"))
	if err != nil {
		return true
	}
	var m cacheMeta
	if json.Unmarshal(raw, &m) != nil || strings.TrimSpace(m.UpdatedAt) == "" {
		return true
	}
	return IsSetipVersionOutdated(m.ListScriptVersion, LatestKnownSetipVersion)
}

// GetCacheStatus inspects <cacheDir> and returns current readiness, script version/hash, file counts, total bytes, combos, and 34 provinces.
func GetCacheStatus(cacheDir string, combos []models.SetipComboPreset) models.SetipListCacheStatus {
	out := models.SetipListCacheStatus{
		Combos:    combos,
		Provinces: Provinces(),
	}
	if out.Combos == nil {
		out.Combos = []models.SetipComboPreset{}
	}
	if strings.TrimSpace(cacheDir) == "" {
		return out
	}

	var totalBytes int64
	scriptPath := filepath.Join(cacheDir, "setip.sh")
	scriptInfo, scriptErr := os.Stat(scriptPath)
	hasScript := scriptErr == nil && scriptInfo.Size() > 0
	if hasScript {
		totalBytes += scriptInfo.Size()
	}

	rawDir := filepath.Join(cacheDir, "raw")
	baseReadyCount := 0
	for _, fname := range requiredBaseListFiles() {
		if fi, err := os.Stat(filepath.Join(rawDir, fname)); err == nil && fi.Size() > 0 {
			baseReadyCount++
		}
	}

	rawFileCount := 0
	if ents, err := os.ReadDir(rawDir); err == nil {
		for _, ent := range ents {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".txt") {
				continue
			}
			if fi, fErr := ent.Info(); fErr == nil && fi.Size() > 0 {
				rawFileCount++
				totalBytes += fi.Size()
			}
		}
	}

	comboCount := 0
	combosDir := filepath.Join(cacheDir, "combos")
	if ents, err := os.ReadDir(combosDir); err == nil {
		for _, ent := range ents {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".txt") {
				continue
			}
			if fi, fErr := ent.Info(); fErr == nil && fi.Size() > 0 {
				comboCount++
				totalBytes += fi.Size()
			}
		}
	}

	if metaRaw, err := os.ReadFile(filepath.Join(cacheDir, "meta.json")); err == nil {
		var m cacheMeta
		if json.Unmarshal(metaRaw, &m) == nil {
			out.UpdatedAt = strings.TrimSpace(m.UpdatedAt)
			out.ScriptVersion = NormalizeSetipVersion(m.ScriptVersion)
			out.ScriptSHA256 = strings.ToLower(strings.TrimSpace(m.ScriptSHA256))
		}
	}

	if hasScript && (out.ScriptVersion == "" || out.ScriptSHA256 == "") {
		if rawScript, err := os.ReadFile(scriptPath); err == nil && len(rawScript) > 0 {
			if out.ScriptVersion == "" {
				out.ScriptVersion = ParseSetipScriptVersion(rawScript)
			}
			if out.ScriptSHA256 == "" {
				sum := sha256.Sum256(rawScript)
				out.ScriptSHA256 = hex.EncodeToString(sum[:])
			}
		}
	}

	out.FileCount = rawFileCount
	out.ComboCount = comboCount
	out.TotalBytes = totalBytes
	out.Ready = hasScript && baseReadyCount >= 36 && out.UpdatedAt != ""
	return out
}
