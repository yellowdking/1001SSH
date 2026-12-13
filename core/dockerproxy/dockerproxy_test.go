package dockerproxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestNormalizeImageRef(t *testing.T) {
	cases := []struct {
		raw          string
		wantRegistry string
		wantRepo     string
		wantTag      string
		wantDigest   string
		wantCanon    string
	}{
		{
			raw:          "nginx",
			wantRegistry: "registry-1.docker.io",
			wantRepo:     "library/nginx",
			wantTag:      "latest",
			wantCanon:    "nginx:latest",
		},
		{
			raw:          "jc21/nginx-proxy-manager:latest",
			wantRegistry: "registry-1.docker.io",
			wantRepo:     "jc21/nginx-proxy-manager",
			wantTag:      "latest",
			wantCanon:    "jc21/nginx-proxy-manager:latest",
		},
		{
			raw:          "ghcr.io/owner/app:v1",
			wantRegistry: "ghcr.io",
			wantRepo:     "owner/app",
			wantTag:      "v1",
			wantCanon:    "ghcr.io/owner/app:v1",
		},
		{
			raw:          "lscr.io/linuxserver/emby:latest",
			wantRegistry: "lscr.io",
			wantRepo:     "linuxserver/emby",
			wantTag:      "latest",
			wantCanon:    "lscr.io/linuxserver/emby:latest",
		},
		{
			raw:          "127.0.0.1:5000/team/svc:2.1@sha256:abcdef",
			wantRegistry: "127.0.0.1:5000",
			wantRepo:     "team/svc",
			wantTag:      "2.1",
			wantDigest:   "sha256:abcdef",
			wantCanon:    "127.0.0.1:5000/team/svc:2.1",
		},
	}

	for _, tc := range cases {
		reg, repo, tag, dig, canon := NormalizeImageRef(tc.raw)
		if reg != tc.wantRegistry || repo != tc.wantRepo || tag != tc.wantTag || dig != tc.wantDigest || canon != tc.wantCanon {
			t.Errorf("NormalizeImageRef(%q) = (%q, %q, %q, %q, %q), want (%q, %q, %q, %q, %q)",
				tc.raw, reg, repo, tag, dig, canon,
				tc.wantRegistry, tc.wantRepo, tc.wantTag, tc.wantDigest, tc.wantCanon)
		}
	}
}

func TestParseComposeServicesAndDotEnv(t *testing.T) {
	dotEnv := `
# comment
APP_TAG="v2.3.0"
export REGISTRY_HOST=ghcr.io
EMPTY_VAR=
`
	yamlRaw := `
version: "3.9"

services:
  npm:
    container_name: npm
    image: 'jc21/nginx-proxy-manager:latest' # reverse proxy
    restart: always

  backend:
    image: "${REGISTRY_HOST}/yellowdking/api:${APP_TAG}"
    environment:
      - FOO=bar

  cache:
    image: redis:${EMPTY_VAR:-7-alpine}

  builder_only:
    build:
      context: .

volumes:
  data: {}
`
	env := ParseDotEnv(dotEnv)
	svcs := ParseComposeServices(yamlRaw, env)
	if len(svcs) != 3 {
		t.Fatalf("expected 3 services with images, got %d: %+v", len(svcs), svcs)
	}
	if svcs[0].Service != "npm" || svcs[0].Image != "jc21/nginx-proxy-manager:latest" {
		t.Fatalf("unexpected svc[0]: %+v", svcs[0])
	}
	if svcs[1].Service != "backend" || svcs[1].Image != "ghcr.io/yellowdking/api:v2.3.0" {
		t.Fatalf("unexpected svc[1]: %+v", svcs[1])
	}
	if svcs[2].Service != "cache" || svcs[2].Image != "redis:7-alpine" {
		t.Fatalf("unexpected svc[2]: %+v", svcs[2])
	}
}

type mockOCIRegistryArtifacts struct {
	registryHost   string
	indexDigest    string
	amd64Digest    string
	arm64Digest    string
	arm64CfgDigest string
	layer0RawTar   []byte
	layer1RawTar   []byte
}

func makeInnerTarBytes(t *testing.T, fileName, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	data := []byte(content)
	if err := tw.WriteHeader(&tar.Header{
		Name: fileName,
		Mode: 0o644,
		Size: int64(len(data)),
	}); err != nil {
		t.Fatalf("write inner tar header: %v", err)
	}
	_, _ = tw.Write(data)
	_ = tw.Close()
	return buf.Bytes()
}

func gzipCompressBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	_ = gz.Close()
	return buf.Bytes()
}

func sha256Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func startMockOCIV2RegistryWithBearerAuth(t *testing.T) mockOCIRegistryArtifacts {
	t.Helper()

	layer0Tar := makeInnerTarBytes(t, "app/bin/server", "binary-v230-arm64")
	layer1Tar := makeInnerTarBytes(t, "etc/app.conf", "mode=prod\n")
	layer0Gz := gzipCompressBytes(t, layer0Tar)
	layer1Gz := gzipCompressBytes(t, layer1Tar)

	layer0Digest := sha256Digest(layer0Gz)
	layer1Digest := sha256Digest(layer1Gz)

	arm64Config := []byte(`{"architecture":"arm64","os":"linux","rootfs":{"type":"layers","diff_ids":["` + sha256Digest(layer0Tar) + `","` + sha256Digest(layer1Tar) + `"]}}`)
	arm64CfgDigest := sha256Digest(arm64Config)

	amd64Config := []byte(`{"architecture":"amd64","os":"linux"}`)
	amd64CfgDigest := sha256Digest(amd64Config)

	arm64ManifestObj := ociManifestOrIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config: OCIDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Size:      int64(len(arm64Config)),
			Digest:    arm64CfgDigest,
		},
		Layers: []OCIDescriptor{
			{
				MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
				Size:      int64(len(layer0Gz)),
				Digest:    layer0Digest,
			},
			{
				MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
				Size:      int64(len(layer1Gz)),
				Digest:    layer1Digest,
			},
		},
	}
	arm64ManifestBytes, _ := json.Marshal(arm64ManifestObj)
	arm64Digest := sha256Digest(arm64ManifestBytes)

	amd64ManifestObj := ociManifestOrIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config: OCIDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Size:      int64(len(amd64Config)),
			Digest:    amd64CfgDigest,
		},
		Layers: []OCIDescriptor{
			{
				MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
				Size:      int64(len(layer0Gz)),
				Digest:    layer0Digest,
			},
		},
	}
	amd64ManifestBytes, _ := json.Marshal(amd64ManifestObj)
	amd64Digest := sha256Digest(amd64ManifestBytes)

	indexObj := ociManifestOrIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIImageIndex,
		Manifests: []OCIDescriptor{
			{
				MediaType: mediaTypeOCIManifest,
				Size:      int64(len(amd64ManifestBytes)),
				Digest:    amd64Digest,
				Platform:  &OCIPlatform{OS: "linux", Architecture: "amd64"},
			},
			{
				MediaType: mediaTypeOCIManifest,
				Size:      int64(len(arm64ManifestBytes)),
				Digest:    arm64Digest,
				Platform:  &OCIPlatform{OS: "linux", Architecture: "arm64", Variant: "v8"},
			},
		},
	}
	indexBytes, _ := json.Marshal(indexObj)
	indexDigest := sha256Digest(indexBytes)

	blobs := map[string][]byte{
		arm64CfgDigest: arm64Config,
		amd64CfgDigest: amd64Config,
		layer0Digest:   layer0Gz,
		layer1Digest:   layer1Gz,
	}
	manifests := map[string]struct {
		mt   string
		body []byte
		dig  string
	}{
		"latest":    {mt: mediaTypeOCIImageIndex, body: indexBytes, dig: indexDigest},
		indexDigest: {mt: mediaTypeOCIImageIndex, body: indexBytes, dig: indexDigest},
		arm64Digest: {mt: mediaTypeOCIManifest, body: arm64ManifestBytes, dig: arm64Digest},
		amd64Digest: {mt: mediaTypeOCIManifest, body: amd64ManifestBytes, dig: amd64Digest},
	}

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			scope := r.URL.Query().Get("scope")
			if !strings.Contains(scope, "repository:owner/app:pull") {
				http.Error(w, "bad scope: "+scope, http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"valid-bearer-token-123"}`))
			return
		}

		// Require Bearer token on all /v2/* endpoints!
		if r.Header.Get("Authorization") != "Bearer valid-bearer-token-123" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="mock-reg",scope="repository:owner/app:pull"`, srvURL))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/v2/owner/app/manifests/") {
			ref := strings.TrimPrefix(r.URL.Path, "/v2/owner/app/manifests/")
			m, ok := manifests[ref]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", m.mt)
			w.Header().Set("Docker-Content-Digest", m.dig)
			_, _ = w.Write(m.body)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/v2/owner/app/blobs/") {
			dig := strings.TrimPrefix(r.URL.Path, "/v2/owner/app/blobs/")
			b, ok := blobs[dig]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			_, _ = w.Write(b)
			return
		}

		http.NotFound(w, r)
	}))
	srvURL = srv.URL
	t.Cleanup(srv.Close)

	return mockOCIRegistryArtifacts{
		registryHost:   strings.TrimPrefix(srv.URL, "http://"),
		indexDigest:    indexDigest,
		amd64Digest:    amd64Digest,
		arm64Digest:    arm64Digest,
		arm64CfgDigest: arm64CfgDigest,
		layer0RawTar:   layer0Tar,
		layer1RawTar:   layer1Tar,
	}
}

func startForwardProxy(t *testing.T) (models.ProxyConfig, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for k, vv := range r.Header {
			for _, v := range vv {
				outReq.Header.Add(k, v)
			}
		}
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxySrv.Close)

	h, pStr, _ := net.SplitHostPort(strings.TrimPrefix(proxySrv.URL, "http://"))
	p, _ := strconv.Atoi(pStr)
	return models.ProxyConfig{
		Type: models.ProxyHTTP,
		Host: h,
		Port: p,
	}, &hits
}

type mockDockerSSH struct {
	mu           sync.Mutex
	composeYAML  string
	dotEnv       string
	platformLine string
	localDigests map[string]string // image -> "sha256:cfg|[\"repo@sha256:...\"]"
	loadedTar    []byte
	commands     []string
}

func (m *mockDockerSSH) ExecOnSession(ctx context.Context, sessionID, cmd string, stdin io.Reader, timeout time.Duration) ([]byte, error) {
	var inBytes []byte
	if stdin != nil {
		var err error
		inBytes, err = io.ReadAll(stdin)
		if err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.commands = append(m.commands, cmd)

	if strings.Contains(cmd, "__GSSH_COMPOSE_NAME_START__") {
		out := "__GSSH_COMPOSE_NAME_START__\ndocker-compose.yml\n__GSSH_COMPOSE_NAME_END__\n" +
			"__GSSH_DOCKER_INFO_START__\n" + m.platformLine + "\n__GSSH_DOCKER_INFO_END__\n" +
			"__GSSH_COMPOSE_YAML_START__\n" + m.composeYAML + "\n__GSSH_COMPOSE_YAML_END__\n" +
			"__GSSH_COMPOSE_ENV_START__\n" + m.dotEnv + "\n__GSSH_COMPOSE_ENV_END__\n"
		return []byte(out), nil
	}

	if strings.Contains(cmd, "__GSSH_IMG_") {
		var sb strings.Builder
		var idx int
		for img, val := range m.localDigests {
			if strings.Contains(cmd, img) {
				// Find exact index line in cmd
				for i := 0; i < 10; i++ {
					marker := fmt.Sprintf("__GSSH_IMG_%d__", i)
					if strings.Contains(cmd, marker) {
						// Match order in uniqueImages
						_ = idx
					}
				}
			}
			_ = val
		}
		// Parse command lines to match __GSSH_IMG_N__ to the preceding inspect line
		lines := strings.Split(cmd, "\n")
		curVal := ""
		for _, ln := range lines {
			if strings.Contains(ln, "image inspect") {
				curVal = ""
				for img, v := range m.localDigests {
					if strings.Contains(ln, "'"+img+"'") {
						curVal = v
						break
					}
				}
			} else if strings.Contains(ln, "__GSSH_IMG_") {
				start := strings.Index(ln, "__GSSH_IMG_")
				end := strings.Index(ln[start:], "|")
				if start >= 0 && end > 0 {
					tag := ln[start : start+end]
					sb.WriteString(tag + "|" + curVal + "\n")
				}
			}
		}
		return []byte(sb.String()), nil
	}

	if strings.Contains(cmd, "docker load") {
		m.loadedTar = inBytes
		return []byte("Loaded image\n"), nil
	}

	if strings.Contains(cmd, "docker info") {
		return []byte(m.platformLine + "\n"), nil
	}

	return []byte("OK\n"), nil
}

func TestComposeWatchDigestDetectionAndProxyStreamedDockerLoad(t *testing.T) {
	reg := startMockOCIV2RegistryWithBearerAuth(t)
	proxyCfg, proxyHits := startForwardProxy(t)

	imageRef := reg.registryHost + "/owner/app:latest"
	entries := []models.SFTPFileEntry{
		{Name: "docker-compose.yml", Path: "/opt/myapp/docker-compose.yml", IsDir: false},
	}

	sshMock := &mockDockerSSH{
		composeYAML:  "services:\n  web:\n    image: ${REG_HOST}/owner/app:latest\n",
		dotEnv:       "REG_HOST=" + reg.registryHost + "\n",
		platformLine: "linux|aarch64|",
		localDigests: map[string]string{
			imageRef: fmt.Sprintf(`sha256:oldconfig111|["%s/owner/app@sha256:oldindex222"]`, reg.registryHost),
		},
	}

	// 1. CheckComposeDirUpdates must detect the update through App Proxy + Bearer token exchange!
	prompt, err := CheckComposeDirUpdates(context.Background(), sshMock, "sess-arm", "srv-arm", "/opt/myapp", entries, proxyCfg)
	if err != nil {
		t.Fatalf("CheckComposeDirUpdates failed: %v", err)
	}
	if prompt == nil || len(prompt.Images) != 1 || !prompt.Images[0].HasUpdate {
		t.Fatalf("expected 1 updatable image, got %+v", prompt)
	}
	if prompt.Images[0].Service != "web" || prompt.Images[0].RemoteDigest != reg.indexDigest {
		t.Fatalf("unexpected update item: %+v", prompt.Images[0])
	}
	if proxyHits.Load() == 0 {
		t.Fatal("expected registry traffic to traverse App Proxy")
	}

	// 2. When local RepoDigest matches IndexDigest (or PlatformDigest or ConfigDigest), CheckComposeDirUpdates returns nil!
	sshMock.localDigests[imageRef] = fmt.Sprintf(`%s|["%s/owner/app@%s"]`, reg.arm64CfgDigest, reg.registryHost, reg.arm64Digest)
	upToDate, err := CheckComposeDirUpdates(context.Background(), sshMock, "sess-arm", "srv-arm", "/opt/myapp", entries, proxyCfg)
	if err != nil {
		t.Fatalf("CheckComposeDirUpdates (up-to-date) failed: %v", err)
	}
	if upToDate != nil {
		t.Fatalf("expected nil prompt when platform/config digest already matches, got %+v", upToDate)
	}

	// 3. RunComposeUpdate in "proxy" mode: pulls arm64 image over App Proxy, decompresses gzip layers on disk,
	// streams universal `docker load` tar archive over SSH stdin, and runs `docker compose up -d`!
	var events []models.ComposeUpdateProgressEvent
	err = RunComposeUpdate(
		context.Background(),
		sshMock,
		"sess-arm",
		"/opt/myapp",
		"proxy",
		[]string{imageRef},
		proxyCfg,
		func(ev models.ComposeUpdateProgressEvent) {
			events = append(events, ev)
		},
	)
	if err != nil {
		t.Fatalf("RunComposeUpdate(proxy) failed: %v", err)
	}
	if len(events) == 0 || !events[len(events)-1].Done || events[len(events)-1].Percent != 100 || events[len(events)-1].Message != "更新完成" {
		t.Fatalf("unexpected progress events: %+v", events)
	}

	// Verify streamed `docker load` tar archive contents byte-for-byte!
	if len(sshMock.loadedTar) == 0 {
		t.Fatal("expected non-empty tar streamed into docker load")
	}
	tr := tar.NewReader(bytes.NewReader(sshMock.loadedTar))
	tarFiles := make(map[string][]byte)
	for {
		hdr, rErr := tr.Next()
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			t.Fatalf("read streamed docker load tar failed: %v", rErr)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		b, _ := io.ReadAll(tr)
		tarFiles[hdr.Name] = b
	}

	manifestRaw, ok := tarFiles["manifest.json"]
	if !ok {
		t.Fatal("streamed tar missing manifest.json")
	}
	var parsedManifest []dockerSaveManifestItem
	if err := json.Unmarshal(manifestRaw, &parsedManifest); err != nil || len(parsedManifest) != 1 {
		t.Fatalf("invalid manifest.json: %v (%s)", err, string(manifestRaw))
	}

	wantConfigName := strings.TrimPrefix(reg.arm64CfgDigest, "sha256:") + ".json"
	if parsedManifest[0].Config != wantConfigName {
		t.Fatalf("manifest Config = %q, want %q", parsedManifest[0].Config, wantConfigName)
	}
	if len(parsedManifest[0].RepoTags) != 1 || parsedManifest[0].RepoTags[0] != imageRef {
		t.Fatalf("unexpected RepoTags: %v", parsedManifest[0].RepoTags)
	}
	if strings.Join(parsedManifest[0].Layers, ",") != "0/layer.tar,1/layer.tar" {
		t.Fatalf("unexpected Layers: %v", parsedManifest[0].Layers)
	}
	if _, ok := tarFiles[wantConfigName]; !ok {
		t.Fatalf("missing config json %s in tar", wantConfigName)
	}
	if !bytes.Equal(tarFiles["0/layer.tar"], reg.layer0RawTar) {
		t.Fatal("0/layer.tar decompressed bytes mismatch")
	}
	if !bytes.Equal(tarFiles["1/layer.tar"], reg.layer1RawTar) {
		t.Fatal("1/layer.tar decompressed bytes mismatch")
	}

	// Verify compose command recreated containers with --pull never / --no-build!
	foundComposeUp := false
	for _, cmd := range sshMock.commands {
		if strings.Contains(cmd, "up -d --pull never") {
			foundComposeUp = true
			break
		}
	}
	if !foundComposeUp {
		t.Fatalf("expected compose up -d --pull never after docker load, got commands: %v", sshMock.commands)
	}

	// 4. Also verify "direct" mode!
	var directEvents []models.ComposeUpdateProgressEvent
	if err := RunComposeUpdate(context.Background(), sshMock, "sess-arm", "/opt/myapp", "direct", nil, proxyCfg, func(ev models.ComposeUpdateProgressEvent) {
		directEvents = append(directEvents, ev)
	}); err != nil {
		t.Fatalf("RunComposeUpdate(direct) failed: %v", err)
	}
	if len(directEvents) < 2 || directEvents[0].Message != "正在拉取更新..." || !directEvents[len(directEvents)-1].Done || directEvents[len(directEvents)-1].Message != "更新完成" {
		t.Fatalf("unexpected direct progress events: %+v", directEvents)
	}
}

type multiServiceComposeMockSSH struct {
	mu           sync.Mutex
	composeYAML  string
	localInspect map[string]string
	loadedTags   []string
	commands     []string
}

func (m *multiServiceComposeMockSSH) ExecOnSession(_ context.Context, _ string, cmd string, stdin io.Reader, _ time.Duration) ([]byte, error) {
	var inBytes []byte
	if stdin != nil {
		var err error
		inBytes, err = io.ReadAll(stdin)
		if err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.commands = append(m.commands, cmd)

	if strings.Contains(cmd, "__GSSH_COMPOSE_NAME_START__") {
		out := "__GSSH_COMPOSE_NAME_START__\ndocker-compose.yml\n__GSSH_COMPOSE_NAME_END__\n" +
			"__GSSH_DOCKER_INFO_START__\nlinux|amd64|\n__GSSH_DOCKER_INFO_END__\n" +
			"__GSSH_COMPOSE_YAML_START__\n" + m.composeYAML + "\n__GSSH_COMPOSE_YAML_END__\n" +
			"__GSSH_COMPOSE_ENV_START__\n\n__GSSH_COMPOSE_ENV_END__\n"
		return []byte(out), nil
	}

	if strings.Contains(cmd, "__GSSH_IMG_") {
		var sb strings.Builder
		curVal := ""
		for _, ln := range strings.Split(cmd, "\n") {
			if strings.Contains(ln, "image inspect") {
				curVal = ""
				for img, v := range m.localInspect {
					if strings.Contains(ln, "'"+img+"'") {
						curVal = v
						break
					}
				}
			} else if strings.Contains(ln, "__GSSH_IMG_") {
				if idx := strings.Index(ln, "__GSSH_IMG_"); idx >= 0 {
					if end := strings.Index(ln[idx:], "|"); end > 0 {
						sb.WriteString(ln[idx:idx+end] + "|" + curVal + "\n")
					}
				}
			}
		}
		return []byte(sb.String()), nil
	}

	if strings.Contains(cmd, "docker load") {
		tr := tar.NewReader(bytes.NewReader(inBytes))
		for {
			hdr, rErr := tr.Next()
			if rErr != nil {
				break
			}
			if hdr.Name == "manifest.json" {
				raw, _ := io.ReadAll(tr)
				var items []dockerSaveManifestItem
				if json.Unmarshal(raw, &items) == nil && len(items) > 0 {
					m.loadedTags = append(m.loadedTags, items[0].RepoTags...)
				}
			}
		}
		return []byte("Loaded\n"), nil
	}

	if strings.Contains(cmd, "docker info") && !strings.Contains(cmd, "compose") {
		return []byte("linux|amd64|\n"), nil
	}

	return []byte("OK\n"), nil
}

func TestRunComposeUpdateMultiServiceStack(t *testing.T) {
	appTar := makeInnerTarBytes(t, "app/bin", "app-new")
	appGz := gzipCompressBytes(t, appTar)
	appCfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["` + sha256Digest(appTar) + `"]}}`)
	appCfgDig := sha256Digest(appCfg)
	appManBytes, _ := json.Marshal(ociManifestOrIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config:        OCIDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Size: int64(len(appCfg)), Digest: appCfgDig},
		Layers:        []OCIDescriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Size: int64(len(appGz)), Digest: sha256Digest(appGz)}},
	})
	appManDig := sha256Digest(appManBytes)

	dbTar := makeInnerTarBytes(t, "db/bin", "db-new")
	dbGz := gzipCompressBytes(t, dbTar)
	dbCfg := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["` + sha256Digest(dbTar) + `"]}}`)
	dbCfgDig := sha256Digest(dbCfg)
	dbManBytes, _ := json.Marshal(ociManifestOrIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config:        OCIDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Size: int64(len(dbCfg)), Digest: dbCfgDig},
		Layers:        []OCIDescriptor{{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Size: int64(len(dbGz)), Digest: sha256Digest(dbGz)}},
	})
	dbManDig := sha256Digest(dbManBytes)

	blobs := map[string][]byte{
		appCfgDig:           appCfg,
		sha256Digest(appGz): appGz,
		dbCfgDig:            dbCfg,
		sha256Digest(dbGz):  dbGz,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v2/owner/app/manifests/"):
			w.Header().Set("Content-Type", mediaTypeOCIManifest)
			w.Header().Set("Docker-Content-Digest", appManDig)
			_, _ = w.Write(appManBytes)
		case strings.HasPrefix(r.URL.Path, "/v2/owner/db/manifests/"):
			w.Header().Set("Content-Type", mediaTypeOCIManifest)
			w.Header().Set("Docker-Content-Digest", dbManDig)
			_, _ = w.Write(dbManBytes)
		case strings.Contains(r.URL.Path, "/blobs/"):
			parts := strings.Split(r.URL.Path, "/blobs/")
			if b, ok := blobs[parts[len(parts)-1]]; ok {
				_, _ = w.Write(b)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	regHost := strings.TrimPrefix(srv.URL, "http://")
	appImg := regHost + "/owner/app:latest"
	dbImg := regHost + "/owner/db:15-alpine"
	yamlBody := "services:\n  metatube:\n    image: " + appImg + "\n  postgres:\n    image: " + dbImg + "\n"
	noProxy := models.ProxyConfig{Type: models.ProxyNone}

	// Case 1: app outdated, db already matches via RootFS.Layers -> proxy auto-discovery skips db pull, only loads app
	ssh1 := &multiServiceComposeMockSSH{
		composeYAML: yamlBody,
		localInspect: map[string]string{
			appImg: `sha256:oldapp|2026-03-23T00:00:00Z|[]|["sha256:oldapplayer"]`,
			dbImg:  `sha256:syntheticdb|2026-12-08T00:00:00Z|[]|["` + sha256Digest(dbTar) + `"]`,
		},
	}
	if err := RunComposeUpdate(context.Background(), ssh1, "s1", "/opt/metatube", "proxy", nil, noProxy, nil); err != nil {
		t.Fatalf("Case 1 RunComposeUpdate(proxy) failed: %v", err)
	}
	if len(ssh1.loadedTags) != 1 || ssh1.loadedTags[0] != appImg {
		t.Fatalf("expected only %s to be loaded, got %v", appImg, ssh1.loadedTags)
	}

	// Case 2: both app & db outdated -> BOTH are pulled and loaded, then compose up -d --pull never runs once
	ssh2 := &multiServiceComposeMockSSH{
		composeYAML: yamlBody,
		localInspect: map[string]string{
			appImg: `sha256:oldapp|2026-03-23T00:00:00Z|[]|["sha256:oldapplayer"]`,
			dbImg:  `sha256:olddb|2026-09-17T00:00:00Z|[]|["sha256:olddblayer"]`,
		},
	}
	if err := RunComposeUpdate(context.Background(), ssh2, "s1", "/opt/metatube", "proxy", nil, noProxy, nil); err != nil {
		t.Fatalf("Case 2 RunComposeUpdate(proxy) failed: %v", err)
	}
	if len(ssh2.loadedTags) != 2 || ssh2.loadedTags[0] != appImg || ssh2.loadedTags[1] != dbImg {
		t.Fatalf("expected both [%s %s] loaded, got %v", appImg, dbImg, ssh2.loadedTags)
	}

	// Case 3: direct mode uses --ignore-buildable and proper sudo sh -c quoting
	ssh3 := &multiServiceComposeMockSSH{composeYAML: yamlBody}
	if err := RunComposeUpdate(context.Background(), ssh3, "s1", "/opt/metatube", "direct", nil, noProxy, nil); err != nil {
		t.Fatalf("Case 3 RunComposeUpdate(direct) failed: %v", err)
	}
	foundPull := false
	for _, c := range ssh3.commands {
		if strings.Contains(c, "docker compose pull --ignore-buildable") && strings.Contains(c, "docker compose up -d") {
			foundPull = true
			if strings.Contains(c, "'cd '/opt/metatube'") {
				t.Fatalf("broken nested single-quote in sudo sh -c command: %s", c)
			}
			break
		}
	}
	if !foundPull {
		t.Fatalf("expected direct compose pull --ignore-buildable command, got %v", ssh3.commands)
	}
}
