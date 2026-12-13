package dockerproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

const (
	mediaTypeOCIImageIndex      = "application/vnd.oci.image.index.v1+json"
	mediaTypeOCIManifest        = "application/vnd.oci.image.manifest.v1+json"
	mediaTypeDockerManifestList = "application/vnd.docker.distribution.manifest.list.v2+json"
	mediaTypeDockerManifestV2   = "application/vnd.docker.distribution.manifest.v2+json"
	mediaTypeDockerManifestV1   = "application/vnd.docker.distribution.manifest.v1+json"

	maxManifestBytes = 16 << 20 // 16 MiB
)

var acceptManifestHeader = strings.Join([]string{
	mediaTypeOCIImageIndex,
	mediaTypeDockerManifestList,
	mediaTypeOCIManifest,
	mediaTypeDockerManifestV2,
}, ", ")

// OCIDescriptor describes an OCI / Docker V2 blob or nested manifest.
type OCIDescriptor struct {
	MediaType string       `json:"mediaType"`
	Size      int64        `json:"size"`
	Digest    string       `json:"digest"`
	Platform  *OCIPlatform `json:"platform,omitempty"`
}

// OCIPlatform describes the OS/architecture/variant of a multi-arch manifest descriptor.
type OCIPlatform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

type ociManifestOrIndex struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Manifests     []OCIDescriptor `json:"manifests,omitempty"`
	Config        OCIDescriptor   `json:"config,omitempty"`
	Layers        []OCIDescriptor `json:"layers,omitempty"`
}

// ResolvedImage holds the resolved digests and layer descriptors for a target platform.
type ResolvedImage struct {
	Registry       string
	Repo           string
	Reference      string
	CanonicalTag   string
	Scheme         string
	IndexDigest    string
	PlatformDigest string
	ConfigDigest   string
	ConfigSize     int64
	ConfigCreated  string
	RootFSDiffIDs  []string
	Layers         []OCIDescriptor
}

// RegistryClient speaks Docker Distribution V2 / OCI Distribution API with automatic Bearer / Basic auth token exchange.
type RegistryClient struct {
	HTTPClient   *http.Client
	SchemeByHost map[string]string // optional override for local http:// unit-test registries

	mu     sync.Mutex
	tokens map[string]string
}

// NewRegistryClient creates a RegistryClient backed by client (e.g. netproxy.NewHTTPClient).
func NewRegistryClient(client *http.Client) *RegistryClient {
	if client == nil {
		client = http.DefaultClient
	}
	return &RegistryClient{
		HTTPClient: client,
		tokens:     make(map[string]string),
	}
}

func (rc *RegistryClient) schemeFor(registry string) string {
	if rc.SchemeByHost != nil {
		if sc, ok := rc.SchemeByHost[registry]; ok && sc != "" {
			return sc
		}
	}
	low := strings.ToLower(registry)
	if strings.HasPrefix(low, "127.0.0.1:") || strings.HasPrefix(low, "localhost:") || strings.HasPrefix(low, "[::1]:") {
		return "http"
	}
	return "https"
}

func (rc *RegistryClient) getCachedToken(key string) string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.tokens[key]
}

func (rc *RegistryClient) setCachedToken(key, tok string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.tokens == nil {
		rc.tokens = make(map[string]string)
	}
	rc.tokens[key] = tok
}

func (rc *RegistryClient) doRegistryGET(ctx context.Context, registry, repo, targetURL, accept string) (*http.Response, error) {
	tokenKey := registry + "|" + repo
	tok := rc.getCachedToken(tokenKey)

	send := func(bearer string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "1001SSH/2.7.5")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		return rc.HTTPClient.Do(req)
	}

	resp, err := send(tok)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}

	wwwAuth := resp.Header.Get("WWW-Authenticate")
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	newTok, authErr := rc.exchangeBearerToken(ctx, wwwAuth, repo)
	if authErr != nil {
		return nil, authErr
	}
	rc.setCachedToken(tokenKey, newTok)
	return send(newTok)
}

func (rc *RegistryClient) exchangeBearerToken(ctx context.Context, wwwAuth, repo string) (string, error) {
	trimmed := strings.TrimSpace(wwwAuth)
	if trimmed == "" || !strings.HasPrefix(strings.ToLower(trimmed), "bearer ") {
		return "", errors.New("镜像仓库需要认证且不支持匿名访问")
	}
	params := parseAuthParams(trimmed[len("bearer "):])
	realm := strings.TrimSpace(params["realm"])
	if realm == "" {
		return "", errors.New("镜像仓库认证缺少 realm")
	}
	u, err := url.Parse(realm)
	if err != nil {
		return "", fmt.Errorf("解析认证地址失败: %w", err)
	}
	q := u.Query()
	if svc := strings.TrimSpace(params["service"]); svc != "" {
		q.Set("service", svc)
	}
	scope := strings.TrimSpace(params["scope"])
	if scope == "" && repo != "" {
		scope = "repository:" + repo + ":pull"
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "1001SSH/2.7.5")
	req.Header.Set("Accept", "application/json")

	resp, err := rc.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("请求镜像仓库令牌失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("镜像仓库令牌服务返回状态 %d", resp.StatusCode)
	}

	var payload struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return "", fmt.Errorf("解析镜像仓库令牌失败: %w", err)
	}
	tok := strings.TrimSpace(payload.Token)
	if tok == "" {
		tok = strings.TrimSpace(payload.AccessToken)
	}
	if tok == "" {
		return "", errors.New("镜像仓库返回了空令牌")
	}
	return tok, nil
}

func parseAuthParams(raw string) map[string]string {
	out := make(map[string]string)
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == ',') {
			i++
		}
		keyStart := i
		for i < n && raw[i] != '=' && raw[i] != ',' && raw[i] != ' ' {
			i++
		}
		key := strings.ToLower(strings.TrimSpace(raw[keyStart:i]))
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= n || raw[i] != '=' {
			for i < n && raw[i] != ',' {
				i++
			}
			continue
		}
		i++ // skip '='
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		var val string
		if i < n && raw[i] == '"' {
			i++
			var sb strings.Builder
			for i < n {
				if raw[i] == '\\' && i+1 < n {
					i++
					sb.WriteByte(raw[i])
					i++
					continue
				}
				if raw[i] == '"' {
					i++
					break
				}
				sb.WriteByte(raw[i])
				i++
			}
			val = sb.String()
		} else {
			valStart := i
			for i < n && raw[i] != ',' {
				i++
			}
			val = strings.TrimSpace(raw[valStart:i])
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// OpenBlob opens a streaming HTTP response for reading a blob by digest (config JSON or compressed layer).
func (rc *RegistryClient) OpenBlob(ctx context.Context, registry, repo, digest string) (io.ReadCloser, int64, error) {
	scheme := rc.schemeFor(registry)
	blobURL := fmt.Sprintf("%s://%s/v2/%s/blobs/%s", scheme, registry, repo, digest)
	resp, err := rc.doRegistryGET(ctx, registry, repo, blobURL, "*/*")
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, 0, fmt.Errorf("拉取镜像层 %s 失败: HTTP %d", digest, resp.StatusCode)
	}
	return resp.Body, resp.ContentLength, nil
}

// ResolveRemoteImage resolves an image reference against its upstream V2 / OCI registry,
// automatically selecting the matching (targetOS, targetArch, targetVariant) manifest when multi-arch.
func ResolveRemoteImage(
	ctx context.Context,
	client *http.Client,
	imageRef string,
	targetOS string,
	targetArch string,
	targetVariant string,
) (*ResolvedImage, error) {
	return NewRegistryClient(client).ResolveImage(ctx, imageRef, targetOS, targetArch, targetVariant)
}

// ResolveImage resolves an image reference using the RegistryClient (reusing cached Bearer tokens across calls).
func (rc *RegistryClient) ResolveImage(
	ctx context.Context,
	imageRef string,
	targetOS string,
	targetArch string,
	targetVariant string,
) (*ResolvedImage, error) {
	registry, repo, tag, explicitDigest, canonicalTag := NormalizeImageRef(imageRef)
	if registry == "" || repo == "" {
		return nil, fmt.Errorf("无效的镜像名称: %s", imageRef)
	}
	ref := tag
	if explicitDigest != "" {
		ref = explicitDigest
	}
	if ref == "" {
		ref = "latest"
	}

	targetOS, targetArch, targetVariant = normalizePlatform(targetOS, targetArch, targetVariant)

	scheme := rc.schemeFor(registry)
	manifestURL := fmt.Sprintf("%s://%s/v2/%s/manifests/%s", scheme, registry, repo, ref)
	body, contentType, topDigest, err := rc.fetchManifestBytes(ctx, registry, repo, manifestURL)
	if err != nil {
		return nil, err
	}

	var parsed ociManifestOrIndex
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("解析镜像清单失败 (%s): %w", imageRef, err)
	}

	mt := strings.ToLower(strings.TrimSpace(parsed.MediaType))
	if mt == "" {
		ct, _, _ := strings.Cut(strings.ToLower(contentType), ";")
		mt = strings.TrimSpace(ct)
	}

	isIndex := len(parsed.Manifests) > 0 || mt == mediaTypeOCIImageIndex || mt == mediaTypeDockerManifestList
	if !isIndex {
		if parsed.Config.Digest == "" {
			return nil, fmt.Errorf("镜像清单缺少 config digest (%s)", imageRef)
		}
		return &ResolvedImage{
			Registry:       registry,
			Repo:           repo,
			Reference:      ref,
			CanonicalTag:   canonicalTag,
			Scheme:         scheme,
			IndexDigest:    topDigest,
			PlatformDigest: topDigest,
			ConfigDigest:   parsed.Config.Digest,
			ConfigSize:     parsed.Config.Size,
			Layers:         parsed.Layers,
		}, nil
	}

	selected, ok := selectPlatformDescriptor(parsed.Manifests, targetOS, targetArch, targetVariant)
	if !ok {
		return nil, fmt.Errorf("镜像 %s 未找到匹配架构 %s/%s 的构建产物", imageRef, targetOS, targetArch)
	}

	platURL := fmt.Sprintf("%s://%s/v2/%s/manifests/%s", scheme, registry, repo, selected.Digest)
	platBody, _, platDigest, err := rc.fetchManifestBytes(ctx, registry, repo, platURL)
	if err != nil {
		return nil, err
	}
	if selected.Digest != "" {
		platDigest = selected.Digest
	}

	var platParsed ociManifestOrIndex
	if err := json.Unmarshal(platBody, &platParsed); err != nil {
		return nil, fmt.Errorf("解析平台镜像清单失败 (%s): %w", imageRef, err)
	}
	if platParsed.Config.Digest == "" {
		return nil, fmt.Errorf("平台镜像清单缺少 config digest (%s)", imageRef)
	}

	return &ResolvedImage{
		Registry:       registry,
		Repo:           repo,
		Reference:      ref,
		CanonicalTag:   canonicalTag,
		Scheme:         scheme,
		IndexDigest:    topDigest,
		PlatformDigest: platDigest,
		ConfigDigest:   platParsed.Config.Digest,
		ConfigSize:     platParsed.Config.Size,
		Layers:         platParsed.Layers,
	}, nil
}

// FetchImageConfigMeta downloads the OCI image config blob (bounded to 1 MiB) once and
// extracts its build timestamp ("created" or last non-empty history[].created) and rootfs.diff_ids.
func (rc *RegistryClient) FetchImageConfigMeta(ctx context.Context, resolved *ResolvedImage) (string, []string, error) {
	if resolved == nil || resolved.ConfigDigest == "" {
		return "", nil, nil
	}
	if resolved.ConfigCreated != "" || len(resolved.RootFSDiffIDs) > 0 {
		return resolved.ConfigCreated, resolved.RootFSDiffIDs, nil
	}
	scheme := resolved.Scheme
	if scheme == "" {
		scheme = rc.schemeFor(resolved.Registry)
	}
	cfgURL := fmt.Sprintf("%s://%s/v2/%s/blobs/%s", scheme, resolved.Registry, resolved.Repo, resolved.ConfigDigest)
	resp, err := rc.doRegistryGET(ctx, resolved.Registry, resolved.Repo, cfgURL, "application/vnd.oci.image.config.v1+json, application/json")
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", nil, fmt.Errorf("获取镜像配置失败: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", nil, err
	}
	var cfg struct {
		Created string `json:"created"`
		History []struct {
			Created string `json:"created"`
		} `json:"history"`
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "", nil, err
	}
	created := strings.TrimSpace(cfg.Created)
	if created == "" {
		for i := len(cfg.History) - 1; i >= 0; i-- {
			if c := strings.TrimSpace(cfg.History[i].Created); c != "" {
				created = c
				break
			}
		}
	}
	var diffIDs []string
	for _, d := range cfg.RootFS.DiffIDs {
		if t := strings.TrimSpace(d); t != "" {
			diffIDs = append(diffIDs, t)
		}
	}
	resolved.ConfigCreated = created
	resolved.RootFSDiffIDs = diffIDs
	return created, diffIDs, nil
}

// FetchImageCreated downloads the OCI image config blob (bounded to 1 MiB) and
// extracts its build timestamp ("created" or last non-empty history[].created).
func (rc *RegistryClient) FetchImageCreated(ctx context.Context, resolved *ResolvedImage) (string, error) {
	created, _, err := rc.FetchImageConfigMeta(ctx, resolved)
	return created, err
}

func (rc *RegistryClient) fetchManifestBytes(ctx context.Context, registry, repo, manifestURL string) ([]byte, string, string, error) {
	resp, err := rc.doRegistryGET(ctx, registry, repo, manifestURL, acceptManifestHeader)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, "", "", fmt.Errorf("获取镜像清单失败: HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes))
	if err != nil {
		return nil, "", "", err
	}
	sum := sha256.Sum256(raw)
	computedDigest := "sha256:" + hex.EncodeToString(sum[:])

	hdrDigest := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest"))
	if strings.HasPrefix(hdrDigest, "sha256:") && len(hdrDigest) == 71 {
		return raw, resp.Header.Get("Content-Type"), hdrDigest, nil
	}
	return raw, resp.Header.Get("Content-Type"), computedDigest, nil
}

func normalizePlatform(osName, arch, variant string) (string, string, string) {
	osName = strings.ToLower(strings.TrimSpace(osName))
	if osName == "" {
		osName = "linux"
	}
	arch = strings.ToLower(strings.TrimSpace(arch))
	variant = strings.ToLower(strings.TrimSpace(variant))

	switch arch {
	case "", "x86_64", "amd64":
		arch = "amd64"
	case "aarch64", "arm64":
		arch = "arm64"
		if variant == "v8" {
			variant = ""
		}
	case "armv7l", "armhf":
		arch = "arm"
		if variant == "" {
			variant = "v7"
		}
	case "armv6l":
		arch = "arm"
		if variant == "" {
			variant = "v6"
		}
	case "i386", "i686":
		arch = "386"
	}
	return osName, arch, variant
}

func selectPlatformDescriptor(manifests []OCIDescriptor, wantOS, wantArch, wantVariant string) (OCIDescriptor, bool) {
	var fallbackArchMatch *OCIDescriptor
	for i := range manifests {
		m := manifests[i]
		if m.Digest == "" || m.Platform == nil {
			continue
		}
		mOS := strings.ToLower(strings.TrimSpace(m.Platform.OS))
		mArch := strings.ToLower(strings.TrimSpace(m.Platform.Architecture))
		mVar := strings.ToLower(strings.TrimSpace(m.Platform.Variant))
		if mOS == "unknown" || mArch == "unknown" {
			// Skip buildx attestation manifests!
			continue
		}
		if mOS != wantOS || mArch != wantArch {
			continue
		}
		if wantVariant == "" {
			if mVar == "" || (wantArch == "arm64" && mVar == "v8") {
				return m, true
			}
			if fallbackArchMatch == nil {
				cp := m
				fallbackArchMatch = &cp
			}
		} else {
			if mVar == wantVariant {
				return m, true
			}
			if fallbackArchMatch == nil {
				cp := m
				fallbackArchMatch = &cp
			}
		}
	}
	if fallbackArchMatch != nil {
		return *fallbackArchMatch, true
	}
	return OCIDescriptor{}, false
}
