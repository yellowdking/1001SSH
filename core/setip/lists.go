package setip

import (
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
	DefaultSetipReleaseBaseURL   = "https://github.com/yellowdking/setip/releases/latest/download"
	DefaultSetipLatestURL        = "https://github.com/yellowdking/setip/releases/latest"
	DefaultSetipInstallScriptURL = "https://raw.githubusercontent.com/yellowdking/setip/main/install.sh"
	DefaultSetipScriptURL        = DefaultSetipReleaseBaseURL + "/setip-linux-amd64"
	DefaultSetipSHA256URL        = DefaultSetipReleaseBaseURL + "/checksums.txt"
	DefaultIPListBaseURL         = "https://raw.githubusercontent.com/yellowdking/setip/ip-data"
	LegacyMetowolfBaseURL        = "https://metowolf.github.io/iplist/data"
	LatestKnownSetipVersion      = "3.0.1"

	maxDownloadBytes = 32 << 20 // 32 MiB per binary / list
	downloadWorkers  = 8
)

// DefaultIPListMirrorURLs uses strictly signed yellowdking/setip@ip-data mirrors.
var DefaultIPListMirrorURLs = []string{
	"https://raw.githubusercontent.com/yellowdking/setip/ip-data",
	"https://cdn.jsdelivr.net/gh/yellowdking/setip@ip-data",
	"https://fastly.jsdelivr.net/gh/yellowdking/setip@ip-data",
}

var (
	setipScriptVerRe = regexp.MustCompile(`(?m)^[[:space:]]*(?:export[[:space:]]+)?(?:SETIP_VERSION|VERSION)[[:space:]]*=[[:space:]]*["']?([^"'\r\n#]+)["']?`)
	semverTokenRe    = regexp.MustCompile(`([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.-]+)?)`)
)

// UpstreamSources allows overriding remote URLs in unit tests while defaulting to production URLs.
type UpstreamSources struct {
	ReleaseBaseURL   string
	LatestReleaseURL string
	InstallScriptURL string
	SetipScriptURL   string
	SetipSHA256URL   string
	IPListBaseURL    string
	CFIPv4URL        string
	CFIPv6URL        string
}

func defaultUpstreamSources() UpstreamSources {
	return UpstreamSources{
		ReleaseBaseURL:   DefaultSetipReleaseBaseURL,
		LatestReleaseURL: DefaultSetipLatestURL,
		InstallScriptURL: DefaultSetipInstallScriptURL,
		IPListBaseURL:    DefaultIPListBaseURL,
	}
}

type cacheMeta struct {
	UpdatedAt         string            `json:"updatedAt"`
	ListScriptVersion string            `json:"listScriptVersion,omitempty"`
	ManifestAt        string            `json:"manifestAt,omitempty"`
	ScriptVersion     string            `json:"scriptVersion,omitempty"`
	ScriptSHA256      string            `json:"scriptSha256,omitempty"`
	BinSHA256         map[string]string `json:"binSha256,omitempty"`
}

type ipDataManifestFile struct {
	CIDRs  int    `json:"cidrs"`
	IPs    uint64 `json:"ips"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type ipDataManifest struct {
	SchemaVersion int                           `json:"schema_version"`
	GeneratedAt   string                        `json:"generated_at"`
	TotalFiles    int                           `json:"total_files"`
	Files         map[string]ipDataManifestFile `json:"files"`
}

// NormalizeLinuxArch maps Linux uname -m output ("x86_64", "amd64", "aarch64", "arm64") to Go release arch.
func NormalizeLinuxArch(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("不支持的目标架构: %q（仅支持 amd64/arm64）", raw)
	}
}

// NormalizeSetipVersion strips leading "setip " / "v" / whitespace and extracts clean semver (e.g. "3.0.1").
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

// ParseSetipScriptVersion extracts SETIP_VERSION / VERSION from legacy scripts (used when inspecting old servers).
func ParseSetipScriptVersion(scriptBytes []byte) string {
	if len(scriptBytes) == 0 {
		return ""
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

func resolveIPListBaseMirrors(sources UpstreamSources) []string {
	bURL := strings.TrimRight(strings.TrimSpace(sources.IPListBaseURL), "/")
	defURL := strings.TrimRight(DefaultIPListBaseURL, "/")
	if bURL == "" || bURL == defURL {
		out := make([]string, len(DefaultIPListMirrorURLs))
		copy(out, DefaultIPListMirrorURLs)
		return out
	}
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

func manifestRelKeyForFile(fileName string) string {
	switch fileName {
	case "china.txt":
		return "special/china.txt"
	case "cn.txt":
		return "country/CN.txt"
	default:
		return "cncity/" + fileName
	}
}

func fetchBytes(ctx context.Context, client *http.Client, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "GravitySSH/2.6.0")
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

func parseChecksumsMap(raw []byte) (map[string]string, error) {
	out := make(map[string]string)
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(strings.TrimSpace(fields[0]))
		if len(sum) != 64 {
			continue
		}
		if _, err := hex.DecodeString(sum); err != nil {
			continue
		}
		name := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		out[filepath.Base(name)] = sum
	}
	if len(out) == 0 {
		return nil, errors.New("checksums.txt 未包含有效 SHA-256 记录")
	}
	return out, nil
}

func resolveReleaseBaseAndVersion(ctx context.Context, client *http.Client, sources UpstreamSources) (baseURL, version string) {
	customBase := strings.TrimRight(strings.TrimSpace(sources.ReleaseBaseURL), "/")
	if customBase != "" && customBase != DefaultSetipReleaseBaseURL {
		return customBase, LatestKnownSetipVersion
	}
	latestURL := strings.TrimSpace(sources.LatestReleaseURL)
	if latestURL == "" {
		latestURL = DefaultSetipLatestURL
	}

	probeClient := *client
	probeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, latestURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", "GravitySSH/2.6.0")
		if resp, rErr := probeClient.Do(req); rErr == nil {
			loc := resp.Header.Get("Location")
			_ = resp.Body.Close()
			if idx := strings.LastIndex(loc, "/releases/tag/"); idx >= 0 {
				tag := strings.Trim(loc[idx+len("/releases/tag/"):], "/")
				if ver := NormalizeSetipVersion(tag); ver != "" && !IsSetipVersionOutdated(ver, LatestKnownSetipVersion) {
					return "https://github.com/yellowdking/setip/releases/download/v" + ver, ver
				}
			}
		}
	}
	return DefaultSetipReleaseBaseURL, LatestKnownSetipVersion
}

func cachedBinaryPath(cacheDir, arch string) string {
	return filepath.Join(cacheDir, "bin", "setip-linux-"+arch)
}

func readCachedBinaryInfo(cacheDir, arch string) (version, shaHex string, ok bool) {
	if strings.TrimSpace(cacheDir) == "" {
		return "", "", false
	}
	binPath := cachedBinaryPath(cacheDir, arch)
	fi, err := os.Stat(binPath)
	if err != nil || fi.Size() < 1024 {
		return "", "", false
	}
	raw, err := os.ReadFile(binPath)
	if err != nil || !bytes.HasPrefix(raw, []byte{0x7f, 'E', 'L', 'F'}) {
		return "", "", false
	}
	sum := sha256.Sum256(raw)
	shaHex = hex.EncodeToString(sum[:])

	if metaRaw, mErr := os.ReadFile(filepath.Join(cacheDir, "meta.json")); mErr == nil {
		var m cacheMeta
		if json.Unmarshal(metaRaw, &m) == nil {
			version = NormalizeSetipVersion(m.ScriptVersion)
		}
	}
	if version == "" {
		version = LatestKnownSetipVersion
	}
	return version, shaHex, true
}

func updateMetaBinaryFields(cacheDir, ver, arch, binSHA string) {
	metaPath := filepath.Join(cacheDir, "meta.json")
	var m cacheMeta
	if raw, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(raw, &m)
	}
	if m.BinSHA256 == nil {
		m.BinSHA256 = map[string]string{}
	}
	changed := false
	if ver != "" && m.ScriptVersion != ver {
		m.ScriptVersion = ver
		changed = true
	}
	if arch != "" && binSHA != "" {
		if m.BinSHA256[arch] != binSHA {
			m.BinSHA256[arch] = binSHA
			changed = true
		}
		if arch == "amd64" && m.ScriptSHA256 != binSHA {
			m.ScriptSHA256 = binSHA
			changed = true
		}
	}
	if changed {
		if metaBytes, err := json.Marshal(m); err == nil {
			_ = writeFileAtomic(metaPath, metaBytes, 0o644)
		}
	}
}

// EnsureLatestSetipBinary checks upstream checksums.txt and caches the verified setip-linux-<arch> ELF binary.
func EnsureLatestSetipBinary(
	ctx context.Context,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	arch string,
	sources UpstreamSources,
) (version string, sha string, updated bool, err error) {
	if strings.TrimSpace(cacheDir) == "" {
		return "", "", false, errors.New("缓存目录不能为空")
	}
	normArch, aErr := NormalizeLinuxArch(arch)
	if aErr != nil {
		return "", "", false, aErr
	}
	if err := os.MkdirAll(filepath.Join(cacheDir, "bin"), 0o755); err != nil {
		return "", "", false, err
	}

	localVer, localSHA, hasLocal := readCachedBinaryInfo(cacheDir, normArch)

	checkCtx, cancelCheck := context.WithTimeout(ctx, 12*time.Second)
	fastClient := netproxy.NewHTTPClient(proxyCfg, 12*time.Second)
	relBase, remoteVer := resolveReleaseBaseAndVersion(checkCtx, fastClient, sources)

	var checksumURL string
	if strings.TrimSpace(sources.SetipSHA256URL) != "" && strings.TrimSpace(sources.ReleaseBaseURL) == "" {
		checksumURL = strings.TrimSpace(sources.SetipSHA256URL)
	} else {
		checksumURL = strings.TrimRight(relBase, "/") + "/checksums.txt"
	}
	csBytes, csErr := fetchBytes(checkCtx, fastClient, checksumURL)
	cancelCheck()
	if csErr != nil {
		if hasLocal {
			return localVer, localSHA, false, csErr
		}
		return "", "", false, fmt.Errorf("检查 setip %s 校验文件失败: %w", normArch, csErr)
	}
	csMap, pErr := parseChecksumsMap(csBytes)
	if pErr != nil {
		if hasLocal {
			return localVer, localSHA, false, pErr
		}
		return "", "", false, pErr
	}
	assetName := "setip-linux-" + normArch
	expectedSHA, ok := csMap[assetName]
	if !ok {
		return localVer, localSHA, false, fmt.Errorf("checksums.txt 中未找到 %s", assetName)
	}

	if hasLocal && localSHA == expectedSHA && !IsSetipVersionOutdated(localVer, LatestKnownSetipVersion) {
		updateMetaBinaryFields(cacheDir, remoteVer, normArch, localSHA)
		return remoteVer, localSHA, false, nil
	}

	assetURL := strings.TrimRight(relBase, "/") + "/" + assetName
	if strings.TrimSpace(sources.SetipScriptURL) != "" && normArch == "amd64" && strings.TrimSpace(sources.ReleaseBaseURL) == "" {
		assetURL = strings.TrimSpace(sources.SetipScriptURL)
	}
	dlCtx, cancelDL := context.WithTimeout(ctx, 45*time.Second)
	defer cancelDL()
	dlClient := netproxy.NewHTTPClient(proxyCfg, 45*time.Second)
	binBytes, dlErr := fetchBytes(dlCtx, dlClient, assetURL)
	if dlErr != nil {
		return localVer, localSHA, false, fmt.Errorf("下载 %s 失败: %w", assetName, dlErr)
	}
	if !bytes.HasPrefix(binBytes, []byte{0x7f, 'E', 'L', 'F'}) {
		return localVer, localSHA, false, fmt.Errorf("%s 不是有效的 Linux ELF 可执行文件", assetName)
	}
	sum := sha256.Sum256(binBytes)
	actualSHA := hex.EncodeToString(sum[:])
	if actualSHA != expectedSHA {
		return localVer, localSHA, false, fmt.Errorf("%s SHA-256 校验失败 (预期 %s, 实际 %s)", assetName, expectedSHA, actualSHA)
	}

	if err := writeFileAtomic(cachedBinaryPath(cacheDir, normArch), binBytes, 0o755); err != nil {
		return localVer, localSHA, false, err
	}
	updateMetaBinaryFields(cacheDir, remoteVer, normArch, actualSHA)
	return remoteVer, actualSHA, true, nil
}

// EnsureLatestSetipScript keeps compatibility with callers targeting amd64 by default.
func EnsureLatestSetipScript(
	ctx context.Context,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	sources UpstreamSources,
) (version string, sha string, updated bool, err error) {
	return EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, "amd64", sources)
}

// CheckUpstreamSetipVersion checks whether upstream setip v3 release differs from local cache.
func CheckUpstreamSetipVersion(
	ctx context.Context,
	proxyCfg models.ProxyConfig,
	cacheDir string,
) (string, bool, error) {
	ver, _, updated, err := EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, "amd64", defaultUpstreamSources())
	if IsSetipVersionOutdated(ver, LatestKnownSetipVersion) {
		ver = LatestKnownSetipVersion
	}
	return ver, updated, err
}

func downloadSignedDatasetFromMirror(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	baseFiles []string,
) (mfBytes, sigBytes []byte, mf ipDataManifest, files map[string][]byte, err error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	mfBytes, err = fetchBytes(ctx, client, trimmed+"/manifest.json")
	if err != nil {
		return nil, nil, mf, nil, fmt.Errorf("下载 manifest.json 失败: %w", err)
	}
	sigBytes, err = fetchBytes(ctx, client, trimmed+"/manifest.json.sig")
	if err != nil {
		return nil, nil, mf, nil, fmt.Errorf("下载 manifest.json.sig 失败: %w", err)
	}
	if uErr := json.Unmarshal(mfBytes, &mf); uErr != nil {
		return nil, nil, mf, nil, fmt.Errorf("manifest.json 解析失败: %w", uErr)
	}
	if mf.SchemaVersion != 2 || len(mf.Files) == 0 || strings.TrimSpace(mf.GeneratedAt) == "" {
		return nil, nil, mf, nil, errors.New("manifest.json 格式或 schema_version 无效")
	}

	type dlRes struct {
		name string
		raw  []byte
		err  error
	}
	jobs := make(chan string, len(baseFiles))
	for _, fn := range baseFiles {
		jobs <- fn
	}
	close(jobs)

	results := make(chan dlRes, len(baseFiles))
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
				raw, fErr := fetchBytes(dlCtx, client, listURLForFile(trimmed, fname))
				if fErr != nil {
					results <- dlRes{name: fname, err: fErr}
					cancel()
					return
				}
				pfxs, pErr := ParseCIDRsFromBytes(raw)
				if pErr != nil || len(pfxs) == 0 {
					if pErr == nil {
						pErr = fmt.Errorf("IP 名单 %s 为空", fname)
					}
					results <- dlRes{name: fname, err: pErr}
					cancel()
					return
				}
				relKey := manifestRelKeyForFile(fname)
				entry, ok := mf.Files[relKey]
				if !ok {
					results <- dlRes{name: fname, err: fmt.Errorf("manifest.json 缺少 %s 条目", relKey)}
					cancel()
					return
				}
				sum := sha256.Sum256(raw)
				if hex.EncodeToString(sum[:]) != strings.ToLower(strings.TrimSpace(entry.SHA256)) {
					results <- dlRes{name: fname, err: fmt.Errorf("%s SHA-256 与 manifest.json 不一致", fname)}
					cancel()
					return
				}
				if entry.Bytes > 0 && int64(len(raw)) != entry.Bytes {
					results <- dlRes{name: fname, err: fmt.Errorf("%s 字节数与 manifest.json 不一致", fname)}
					cancel()
					return
				}
				results <- dlRes{name: fname, raw: raw}
			}
		}()
	}
	wg.Wait()
	close(results)

	files = make(map[string][]byte, len(baseFiles))
	for r := range results {
		if r.err != nil {
			return nil, nil, mf, nil, r.err
		}
		files[r.name] = r.raw
	}
	if len(files) != len(baseFiles) {
		return nil, nil, mf, nil, errors.New("IP 库下载不完整")
	}
	return mfBytes, sigBytes, mf, files, nil
}

// RefreshLocalLists downloads the verified setip v3 amd64 binary, signed manifest.json + manifest.json.sig,
// and exact raw 36 GeoIP CIDR files from a single consistent mirror.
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
	rawDir := filepath.Join(cacheDir, "raw")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		return models.SetipListCacheStatus{}, err
	}

	// 1. Ensure verified setip v3 amd64 binary is cached
	ver, actualSHA, _, err := EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, "amd64", sources)
	if err != nil {
		return models.SetipListCacheStatus{}, err
	}

	// 2. Download consistent signed dataset (manifest + sig + exact raw 36 files) from one mirror
	baseMirrors := resolveIPListBaseMirrors(sources)
	baseFiles := requiredBaseListFiles()
	client := netproxy.NewHTTPClient(proxyCfg, 30*time.Second)

	var (
		mfBytes  []byte
		sigBytes []byte
		mf       ipDataManifest
		files    map[string][]byte
		lastErr  error
	)
	for _, mirror := range baseMirrors {
		if ctx.Err() != nil {
			return models.SetipListCacheStatus{}, ctx.Err()
		}
		mfBytes, sigBytes, mf, files, lastErr = downloadSignedDatasetFromMirror(ctx, client, mirror, baseFiles)
		if lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		return models.SetipListCacheStatus{}, fmt.Errorf("下载已签名 IP 库失败: %w", lastErr)
	}

	// 3. Write EXACT raw bytes so setip v3 SHA-256 & Ed25519 verification passes verbatim
	for _, fname := range baseFiles {
		if err := writeFileAtomic(filepath.Join(rawDir, fname), files[fname], 0o644); err != nil {
			return models.SetipListCacheStatus{}, err
		}
	}
	if err := writeFileAtomic(filepath.Join(rawDir, "manifest.json"), mfBytes, 0o644); err != nil {
		return models.SetipListCacheStatus{}, err
	}
	if err := writeFileAtomic(filepath.Join(rawDir, "manifest.json.sig"), sigBytes, 0o644); err != nil {
		return models.SetipListCacheStatus{}, err
	}

	// 4. Rebuild local combination previews (never packed into v3 cache bundle)
	if _, err := RebuildAllComboFiles(cacheDir, combos, activeRuleRegions); err != nil {
		return models.SetipListCacheStatus{}, fmt.Errorf("生成组合地区名单失败: %w", err)
	}

	var prevMeta cacheMeta
	if rawMeta, rErr := os.ReadFile(filepath.Join(cacheDir, "meta.json")); rErr == nil {
		_ = json.Unmarshal(rawMeta, &prevMeta)
	}
	if prevMeta.BinSHA256 == nil {
		prevMeta.BinSHA256 = map[string]string{}
	}
	prevMeta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	prevMeta.ListScriptVersion = ver
	prevMeta.ManifestAt = strings.TrimSpace(mf.GeneratedAt)
	prevMeta.ScriptVersion = ver
	prevMeta.ScriptSHA256 = actualSHA
	prevMeta.BinSHA256["amd64"] = actualSHA

	metaBytes, _ := json.Marshal(prevMeta)
	if err := writeFileAtomic(filepath.Join(cacheDir, "meta.json"), metaBytes, 0o644); err != nil {
		return models.SetipListCacheStatus{}, err
	}

	return GetCacheStatus(cacheDir, combos), nil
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

// FetchUpstreamIPDataManifestAt fetches generated_at from yellowdking/setip@ip-data/manifest.json.
func FetchUpstreamIPDataManifestAt(ctx context.Context, proxyCfg models.ProxyConfig) (string, error) {
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client := netproxy.NewHTTPClient(proxyCfg, 5*time.Second)
	return fetchManifestAtFromMirrors(checkCtx, client, resolveIPListBaseMirrors(defaultUpstreamSources()))
}

// CacheListsNeedUpgrade reports whether <cacheDir>'s lists or signature files predate setip v3.
func CacheListsNeedUpgrade(cacheDir string) bool {
	if strings.TrimSpace(cacheDir) == "" {
		return true
	}
	rawDir := filepath.Join(cacheDir, "raw")
	if fi, err := os.Stat(filepath.Join(rawDir, "manifest.json")); err != nil || fi.Size() == 0 {
		return true
	}
	if fi, err := os.Stat(filepath.Join(rawDir, "manifest.json.sig")); err != nil || fi.Size() == 0 {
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

// GetCacheStatus inspects <cacheDir> and returns readiness, binary version/hash, file counts, combos, and 34 provinces.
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
	hasBinary := false
	var primarySHA string
	for _, arch := range []string{"amd64", "arm64"} {
		if fi, err := os.Stat(cachedBinaryPath(cacheDir, arch)); err == nil && fi.Size() > 1024 {
			hasBinary = true
			totalBytes += fi.Size()
			if primarySHA == "" {
				if raw, rErr := os.ReadFile(cachedBinaryPath(cacheDir, arch)); rErr == nil {
					sum := sha256.Sum256(raw)
					primarySHA = hex.EncodeToString(sum[:])
				}
			}
		}
	}

	rawDir := filepath.Join(cacheDir, "raw")
	baseReadyCount := 0
	for _, fname := range requiredBaseListFiles() {
		if fi, err := os.Stat(filepath.Join(rawDir, fname)); err == nil && fi.Size() > 0 {
			baseReadyCount++
		}
	}
	hasManifest := false
	if mfInfo, err := os.Stat(filepath.Join(rawDir, "manifest.json")); err == nil && mfInfo.Size() > 0 {
		if sigInfo, sErr := os.Stat(filepath.Join(rawDir, "manifest.json.sig")); sErr == nil && sigInfo.Size() > 0 {
			hasManifest = true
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

	if hasBinary && out.ScriptSHA256 == "" {
		out.ScriptSHA256 = primarySHA
	}
	if hasBinary && out.ScriptVersion == "" {
		out.ScriptVersion = LatestKnownSetipVersion
	}

	out.FileCount = rawFileCount
	out.ComboCount = comboCount
	out.TotalBytes = totalBytes
	out.Ready = hasBinary && hasManifest && baseReadyCount >= 36 && out.UpdatedAt != ""
	return out
}
