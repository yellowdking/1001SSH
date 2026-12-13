package dockerproxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

type mockDockerStateSSH struct {
	mu       sync.Mutex
	stateRaw string
	stateErr error
	commands []string
}

func (m *mockDockerStateSSH) ExecOnSession(ctx context.Context, sessionID, cmd string, stdin io.Reader, timeout time.Duration) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.commands = append(m.commands, cmd)
	if strings.Contains(cmd, "__DK_AVAIL=") {
		return []byte(m.stateRaw), m.stateErr
	}
	return []byte("OK\n"), nil
}

func startMockTimestampRegistry(t *testing.T, createdAt string) (registryHost, indexDigest, configDigest string) {
	t.Helper()
	cfgBody := []byte(`{"architecture":"amd64","os":"linux","created":"` + createdAt + `"}`)
	cfgDigest := sha256Digest(cfgBody)
	manifestObj := ociManifestOrIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config: OCIDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Size:      int64(len(cfgBody)),
			Digest:    cfgDigest,
		},
	}
	manifestBytes, _ := json.Marshal(manifestObj)
	mDigest := sha256Digest(manifestBytes)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/latest") || strings.HasSuffix(r.URL.Path, "/manifests/"+mDigest):
			w.Header().Set("Content-Type", mediaTypeOCIManifest)
			w.Header().Set("Docker-Content-Digest", mDigest)
			_, _ = w.Write(manifestBytes)
		case strings.HasSuffix(r.URL.Path, "/blobs/"+cfgDigest):
			w.Header().Set("Content-Type", "application/vnd.oci.image.config.v1+json")
			_, _ = w.Write(cfgBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), mDigest, cfgDigest
}

func TestFetchImageCreatedCheckServerUpdatesAndRecreateSiblings(t *testing.T) {
	regHost, remoteDigest, remoteCfgDigest := startMockTimestampRegistry(t, "2026-12-10T08:30:00Z")
	imgRef := regHost + "/owner/npm:latest"
	redisRef := regHost + "/owner/redis:7"

	// 1. Verify CheckServerDockerUpdates detects both remote update and localTagNewer sibling container.
	stateOut := strings.Join([]string{
		"__DK_AVAIL=1__",
		"__DK_INFO__\tlinux|x86_64|",
		"__DK_PS__\t111111111111\tnpm-main\tsha256:old111\trunning",
		"__DK_PS__\t222222222222\tnpm-edge\t" + imgRef + "\trunning",
		"__DK_PS__\t333333333333\tcache\t" + redisRef + "\trunning",
		"__DK_META__\t111111111111\t" + imgRef + "\tsha256:old111\t/opt/npm-a\tnpm",
		"__DK_META__\t222222222222\t" + imgRef + "\tsha256:mid222\t/opt/npm-b\tnpm",
		"__DK_META__\t333333333333\t" + redisRef + "\t" + remoteCfgDigest + "\t/opt/cache\tredis",
		`__DK_IMG__	sha256:old111	2026-10-15T01:00:00Z	["` + regHost + `/owner/npm@sha256:olddigest"]`,
		`__DK_IMG__	sha256:mid222	2026-11-20T01:00:00Z	["` + regHost + `/owner/npm@sha256:middigest"]`,
		`__DK_IMG__	` + remoteCfgDigest + `	2026-12-10T08:30:00Z	["` + regHost + `/owner/redis@` + remoteDigest + `"]`,
		"__DK_TAG__\t" + imgRef + "\tsha256:mid222\t2026-11-20T01:00:00Z",
		"__DK_TAG__\t" + redisRef + "\t" + remoteCfgDigest + "\t2026-12-10T08:30:00Z",
	}, "\n")

	sshMock := &mockDockerStateSSH{stateRaw: stateOut}
	sum, err := CheckServerDockerUpdates(context.Background(), sshMock, "s1", "srv1", models.ProxyConfig{Type: models.ProxyNone})
	if err != nil {
		t.Fatalf("CheckServerDockerUpdates failed: %v", err)
	}
	if !sum.DockerAvailable || sum.TotalChecked != 3 || sum.UpdatableCount != 2 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if sum.Items[0].Image != imgRef || !sum.Items[0].HasUpdate || !sum.Items[0].LocalTagNewer || sum.Items[0].LocalCreated != "2026-10-15T01:00:00Z" || sum.Items[0].RemoteCreated != "2026-12-10T08:30:00Z" {
		t.Fatalf("unexpected item[0]: %+v", sum.Items[0])
	}
	if !sum.Items[1].HasUpdate || sum.Items[1].LocalTagNewer {
		t.Fatalf("unexpected item[1]: %+v", sum.Items[1])
	}
	if sum.Items[2].HasUpdate {
		t.Fatalf("expected item[2] up-to-date, got %+v", sum.Items[2])
	}

	// 2. Verify RecreateContainersForImages recreates /opt/npm-a and reports standalone container when composeDir empty.
	standaloneState := strings.Join([]string{
		"__DK_AVAIL=1__",
		"__DK_INFO__\tlinux|x86_64|",
		"__DK_PS__\t111111111111\tnpm-main\tsha256:old111\trunning",
		"__DK_PS__\t444444444444\tnpm-solo\tsha256:old111\trunning",
		"__DK_META__\t111111111111\t" + imgRef + "\tsha256:old111\t/opt/npm-a\tnpm",
		"__DK_META__\t444444444444\t" + imgRef + "\tsha256:old111\t\t",
		"__DK_TAG__\t" + imgRef + "\tsha256:mid222\t2026-11-20T01:00:00Z",
	}, "\n")
	recMock := &mockDockerStateSSH{stateRaw: standaloneState}
	recreated, skipped, err := RecreateContainersForImages(context.Background(), recMock, "s1", []string{imgRef}, "")
	if err != nil {
		t.Fatalf("RecreateContainersForImages failed: %v", err)
	}
	if recreated != 1 || len(skipped) != 1 || skipped[0] != "npm-solo" {
		t.Fatalf("recreated=%d skipped=%v", recreated, skipped)
	}
	foundComposeUp := false
	for _, cmd := range recMock.commands {
		if strings.Contains(cmd, "cd '/opt/npm-a'") && strings.Contains(cmd, "docker compose up -d --pull never 'npm'") {
			foundComposeUp = true
			break
		}
	}
	if !foundComposeUp {
		t.Fatalf("expected targeted compose up for /opt/npm-a, commands: %v", recMock.commands)
	}
}

func TestInspectServerDockerStateScriptSafetyAndPartialExit(t *testing.T) {
	partialSSH := &mockDockerStateSSH{
		stateRaw: strings.Join([]string{
			"__DK_AVAIL=1__",
			"__DK_INFO__\tlinux|x86_64|",
			"__DK_PS__\taaa111222333\tnpm\tnginx:alpine\trunning",
		}, "\n"),
		stateErr: errors.New("Process exited with status 1"),
	}
	st, err := inspectServerDockerState(context.Background(), partialSSH, "s1")
	if err != nil {
		t.Fatalf("expected valid __DK_AVAIL= output to parse cleanly despite non-zero exit, got err=%v", err)
	}
	if !st.available || len(st.containers) != 1 || st.containers[0].name != "npm" {
		t.Fatalf("unexpected parsed state: %+v", st)
	}
	script := partialSSH.commands[0]
	for _, want := range []string{
		"xargs -n 50",
		"while IFS= read -r",
		"{{with .Config.Labels}}",
		"printf '__DK_META__|%s\\n'",
		"printf '__DK_IMG__|%s\\n'",
		"printf '__DK_TAG__|%s\\n'",
		"\nexit 0",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected inspect script to contain %q, got:\n%s", want, script)
		}
	}

	// Verify pipe-delimited RepoTags/RepoDigests fallback and CheckError on unresolved raw sha256 image
	pipeRaw := strings.Join([]string{
		"__DK_AVAIL=1__",
		"__DK_INFO__|linux|x86_64|",
		"__DK_PS__|aaa111222333|solo-raw|sha256:999999999999|running",
		"__DK_META__|aaa111222333|sha256:999999999999|sha256:999999999999||",
		`__DK_IMG__|sha256:999999999999|2026-11-01T00:00:00Z|[]|[]`,
	}, "\n")
	rawSSH := &mockDockerStateSSH{stateRaw: pipeRaw}
	sum, err := CheckServerDockerUpdates(context.Background(), rawSSH, "s1", "srv1", models.ProxyConfig{Type: models.ProxyNone})
	if err != nil {
		t.Fatalf("CheckServerDockerUpdates failed: %v", err)
	}
	if sum.TotalChecked != 1 || sum.Items[0].CheckError == "" || sum.Items[0].HasUpdate {
		t.Fatalf("expected CheckError for unresolvable raw sha256 image, got %+v", sum.Items[0])
	}
}

func startMockDiffIDRegistry(t *testing.T, createdAt string, diffIDs []string) string {
	t.Helper()
	diffBytes, _ := json.Marshal(diffIDs)
	cfgBody := []byte(`{"architecture":"amd64","os":"linux","created":"` + createdAt + `","rootfs":{"type":"layers","diff_ids":` + string(diffBytes) + `}}`)
	cfgDigest := sha256Digest(cfgBody)
	manifestObj := ociManifestOrIndex{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config: OCIDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Size:      int64(len(cfgBody)),
			Digest:    cfgDigest,
		},
	}
	manifestBytes, _ := json.Marshal(manifestObj)
	mDigest := sha256Digest(manifestBytes)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/latest") || strings.HasSuffix(r.URL.Path, "/manifests/"+mDigest):
			w.Header().Set("Content-Type", mediaTypeOCIManifest)
			w.Header().Set("Docker-Content-Digest", mDigest)
			_, _ = w.Write(manifestBytes)
		case strings.HasSuffix(r.URL.Path, "/blobs/"+cfgDigest):
			w.Header().Set("Content-Type", "application/vnd.oci.image.config.v1+json")
			_, _ = w.Write(cfgBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestContainerdDockerLoadRootFSLayerMatchingMissingInspectAndDirectUpdate(t *testing.T) {
	layers := []string{"sha256:layerdiff0001", "sha256:layerdiff0002"}
	regHost := startMockDiffIDRegistry(t, "2026-11-29T07:45:26Z", layers)
	upToDateRef := regHost + "/deluan/navidrome:latest"
	outdatedRef := regHost + "/marseventh/cloudflare-imgbed:latest"

	// 1. Containerd docker-load image: empty RepoDigests, synthetic ImageID, matching RootFS.Layers -> MUST be up-to-date!
	//    Second container has missing local image inspect -> CheckError set, HasUpdate MUST be false!
	//    Third container has mismatched RootFS.Layers -> HasUpdate MUST be true!
	stateOut := strings.Join([]string{
		"__DK_AVAIL=1__",
		"__DK_INFO__|linux|x86_64|",
		"__DK_PS__|111111111111|navidrome|" + upToDateRef + "|running",
		"__DK_PS__|222222222222|missing-img|" + outdatedRef + "|running",
		"__DK_PS__|333333333333|imgbed|" + outdatedRef + "|running",
		"__DK_META__|111111111111|" + upToDateRef + "|sha256:syntheticcontainerdload111|/opt/navidrome|navidrome",
		"__DK_META__|222222222222|" + outdatedRef + "||/opt/missing|app",
		"__DK_META__|333333333333|" + outdatedRef + "|sha256:oldimage333|/opt/imgbed|imgbed",
		`__DK_IMG__|sha256:syntheticcontainerdload111|2026-11-29T07:45:26Z|[]|["` + upToDateRef + `"]|["sha256:layerdiff0001","sha256:layerdiff0002"]`,
		`__DK_IMG__|sha256:oldimage333|2026-10-01T00:00:00Z|[]|["` + outdatedRef + `"]|["sha256:oldlayer"]`,
		`__DK_TAG__|sha256:syntheticcontainerdload111|2026-11-29T07:45:26Z|["` + upToDateRef + `"]|["sha256:layerdiff0001","sha256:layerdiff0002"]`,
		`__DK_TAG__|sha256:oldimage333|2026-10-01T00:00:00Z|["` + outdatedRef + `"]|["sha256:oldlayer"]`,
	}, "\n")

	sshMock := &mockDockerStateSSH{stateRaw: stateOut}
	sum, err := CheckServerDockerUpdates(context.Background(), sshMock, "s1", "srv1", models.ProxyConfig{Type: models.ProxyNone})
	if err != nil {
		t.Fatalf("CheckServerDockerUpdates failed: %v", err)
	}
	if sum.TotalChecked != 3 || sum.UpdatableCount != 1 {
		t.Fatalf("expected TotalChecked=3 UpdatableCount=1, got %+v", sum)
	}
	if sum.Items[0].HasUpdate || sum.Items[0].LocalTagNewer || sum.Items[0].CheckError != "" {
		t.Fatalf("expected containerd docker-loaded container to match via RootFS.Layers, got %+v", sum.Items[0])
	}
	if sum.Items[1].HasUpdate || sum.Items[1].CheckError == "" {
		t.Fatalf("expected missing local image inspect to report CheckError without false update, got %+v", sum.Items[1])
	}
	if !sum.Items[2].HasUpdate {
		t.Fatalf("expected outdated RootFS.Layers container to be updatable, got %+v", sum.Items[2])
	}

	// 2. Direct update pulls on server and recreates outdated Compose siblings
	directState := strings.Join([]string{
		"__DK_AVAIL=1__",
		"__DK_INFO__|linux|x86_64|",
		"__DK_PS__|444444444444|web-a|" + outdatedRef + "|running",
		"__DK_PS__|555555555555|web-solo|" + outdatedRef + "|running",
		"__DK_META__|444444444444|" + outdatedRef + "|sha256:old444|/opt/web-a|web",
		"__DK_META__|555555555555|" + outdatedRef + "|sha256:old444||",
		`__DK_TAG__|sha256:new555|2026-11-29T07:45:26Z|["` + outdatedRef + `"]|["sha256:layerdiff0001","sha256:layerdiff0002"]`,
	}, "\n")
	directSSH := &mockDockerStateSSH{stateRaw: directState}
	res, dErr := UpdateImageAndContainersDirect(context.Background(), directSSH, "s1", outdatedRef, nil)
	if dErr != nil {
		t.Fatalf("UpdateImageAndContainersDirect failed: %v", dErr)
	}
	if res.RecreatedCount != 1 || len(res.StandaloneSkipped) != 1 || res.StandaloneSkipped[0] != "web-solo" {
		t.Fatalf("unexpected direct update result: %+v", res)
	}
	sawPull := false
	sawUp := false
	for _, cmd := range directSSH.commands {
		if strings.Contains(cmd, "docker pull '"+outdatedRef+"'") {
			sawPull = true
		}
		if strings.Contains(cmd, "cd '/opt/web-a'") && strings.Contains(cmd, "docker compose up -d --pull never 'web'") {
			sawUp = true
		}
	}
	if !sawPull || !sawUp {
		t.Fatalf("expected docker pull and targeted compose up, commands: %v", directSSH.commands)
	}
}
