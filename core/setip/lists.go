package setip

import (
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
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/netproxy"
)

const (
	DefaultSetipScriptURL = "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh"
	DefaultSetipSHA256URL = "https://raw.githubusercontent.com/yellowdking/setip/main/setip.sh.sha256"
	DefaultIPListBaseURL  = "https://metowolf.github.io/iplist/data"
	DefaultCFIPv4URL      = "https://www.cloudflare.com/ips-v4"
	DefaultCFIPv6URL      = "https://www.cloudflare.com/ips-v6"

	maxDownloadBytes = 8 << 20 // 8 MiB per list / script
	downloadWorkers  = 8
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
	UpdatedAt string `json:"updatedAt"`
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
	req.Header.Set("User-Agent", "GravitySSH/2.3.0")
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
	def := defaultUpstreamSources()
	if strings.TrimSpace(sources.SetipScriptURL) == "" {
		sources.SetipScriptURL = def.SetipScriptURL
	}
	if strings.TrimSpace(sources.SetipSHA256URL) == "" {
		sources.SetipSHA256URL = def.SetipSHA256URL
	}
	if strings.TrimSpace(sources.IPListBaseURL) == "" {
		sources.IPListBaseURL = def.IPListBaseURL
	}
	if strings.TrimSpace(sources.CFIPv4URL) == "" {
		sources.CFIPv4URL = def.CFIPv4URL
	}
	if strings.TrimSpace(sources.CFIPv6URL) == "" {
		sources.CFIPv6URL = def.CFIPv6URL
	}

	rawDir := filepath.Join(cacheDir, "raw")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		return models.SetipListCacheStatus{}, err
	}

	client := netproxy.NewHTTPClient(proxyCfg, 30*time.Second)

	// 1. Download & verify setip.sh against setip.sh.sha256
	scriptBytes, err := fetchBytes(ctx, client, sources.SetipScriptURL)
	if err != nil {
		return models.SetipListCacheStatus{}, fmt.Errorf("下载 setip.sh 失败: %w", err)
	}
	shaBytes, err := fetchBytes(ctx, client, sources.SetipSHA256URL)
	if err != nil {
		return models.SetipListCacheStatus{}, fmt.Errorf("下载 setip.sh.sha256 失败: %w", err)
	}
	expectedSHA, err := extractSHA256Hex(shaBytes)
	if err != nil {
		return models.SetipListCacheStatus{}, err
	}
	sum := sha256.Sum256(scriptBytes)
	actualSHA := hex.EncodeToString(sum[:])
	if actualSHA != expectedSHA {
		return models.SetipListCacheStatus{}, fmt.Errorf("setip.sh SHA-256 校验失败 (预期 %s, 实际 %s)", expectedSHA, actualSHA)
	}
	// Normalize CRLF -> LF if needed before saving setip.sh? Keep exact verified bytes so hash matches 100%!
	if !strings.HasPrefix(string(scriptBytes), "#!/") {
		return models.SetipListCacheStatus{}, errors.New("setip.sh 脚本头无效")
	}

	// 2. Concurrent download of 36 core IP lists (bounded 8 workers)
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
				u := listURLForFile(sources.IPListBaseURL, fname)
				body, fErr := fetchBytes(dlCtx, client, u)
				if fErr != nil {
					results <- dlResult{fileName: fname, err: fErr}
					cancel()
					return
				}
				pfxs, pErr := ParseCIDRsFromBytes(body)
				if pErr != nil {
					results <- dlResult{fileName: fname, err: fmt.Errorf("%s: %w", fname, pErr)}
					cancel()
					return
				}
				if len(pfxs) == 0 {
					results <- dlResult{fileName: fname, err: fmt.Errorf("IP 名单 %s 为空", fname)}
					cancel()
					return
				}
				collapsed := CollapseCIDRs(pfxs)
				results <- dlResult{
					fileName: fname,
					content:  formatPrefixesText(collapsed),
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
		{url: sources.CFIPv4URL, name: "cf-ips-v4.txt"},
		{url: sources.CFIPv6URL, name: "cf-ips-v6.txt"},
	} {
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

	nowStr := time.Now().UTC().Format(time.RFC3339)
	metaBytes, _ := json.Marshal(cacheMeta{UpdatedAt: nowStr})
	if err := writeFileAtomic(filepath.Join(cacheDir, "meta.json"), metaBytes, 0o644); err != nil {
		return models.SetipListCacheStatus{}, err
	}

	return GetCacheStatus(cacheDir, combos), nil
}

// GetCacheStatus inspects <cacheDir> and returns current readiness, file counts, total bytes, combos, and 34 provinces.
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
	scriptInfo, scriptErr := os.Stat(filepath.Join(cacheDir, "setip.sh"))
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
		}
	}

	out.FileCount = rawFileCount
	out.ComboCount = comboCount
	out.TotalBytes = totalBytes
	out.Ready = hasScript && baseReadyCount >= 36 && out.UpdatedAt != ""
	return out
}
