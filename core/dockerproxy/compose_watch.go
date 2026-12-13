package dockerproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/netproxy"
)

// SessionExecutor executes a shell command on an established SSH session, optionally streaming stdin.
type SessionExecutor interface {
	ExecOnSession(ctx context.Context, sessionID, cmd string, stdin io.Reader, timeout time.Duration) ([]byte, error)
}

var composeFileCandidates = []string{
	"docker-compose.yml",
	"docker-compose.yaml",
	"compose.yml",
	"compose.yaml",
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func findComposeFileInEntries(entries []models.SFTPFileEntry) string {
	byName := make(map[string]models.SFTPFileEntry, len(entries))
	for _, e := range entries {
		if !e.IsDir {
			byName[e.Name] = e
		}
	}
	for _, cand := range composeFileCandidates {
		if _, ok := byName[cand]; ok {
			return cand
		}
	}
	return ""
}

type localDockerImageInspect struct {
	exists       bool
	imageID      string
	created      string
	repoDigests  []string
	rootFSLayers []string
}

func sameRootFSLayers(a, b []string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.TrimSpace(a[i]) == "" || strings.TrimSpace(a[i]) != strings.TrimSpace(b[i]) {
			return false
		}
	}
	return true
}

func extractDigestPart(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.LastIndexByte(s, '@'); idx >= 0 {
		return strings.TrimSpace(s[idx+1:])
	}
	return s
}

func localMatchesRemote(loc localDockerImageInspect, rem *ResolvedImage) (matched bool, localSummary string) {
	if !loc.exists || rem == nil {
		return false, ""
	}
	var candidates []string
	for _, rd := range loc.repoDigests {
		d := extractDigestPart(rd)
		if strings.HasPrefix(d, "sha256:") {
			candidates = append(candidates, d)
		}
	}
	if strings.HasPrefix(loc.imageID, "sha256:") {
		candidates = append(candidates, loc.imageID)
	}
	if len(candidates) > 0 {
		localSummary = candidates[0]
	}

	for _, c := range candidates {
		if c == "" {
			continue
		}
		if c == rem.IndexDigest || c == rem.PlatformDigest || c == rem.ConfigDigest {
			return true, c
		}
	}
	if sameRootFSLayers(loc.rootFSLayers, rem.RootFSDiffIDs) {
		if localSummary == "" && len(loc.rootFSLayers) > 0 {
			localSummary = loc.rootFSLayers[0]
		}
		return true, localSummary
	}
	return false, localSummary
}

// CheckComposeDirUpdates inspects dir for a Docker Compose file, queries the remote Docker daemon in a single SSH command
// for compose/.env content, server platform, and local image digests, resolves upstream image digests via App Proxy,
// and returns a *models.ComposeUpdatePrompt containing only the updatable images (or nil if none / up-to-date).
func CheckComposeDirUpdates(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	serverID string,
	dir string,
	entries []models.SFTPFileEntry,
	proxyCfg models.ProxyConfig,
) (*models.ComposeUpdatePrompt, error) {
	if exec == nil {
		return nil, nil
	}
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, nil
	}
	cleanDir = path.Clean(strings.ReplaceAll(cleanDir, "\\", "/"))

	composeName := findComposeFileInEntries(entries)

	// Step 1: If entries wasn't provided, probe compose file + read compose & .env + docker info in one SSH roundtrip;
	// if entries was provided and had no compose file, return nil immediately with zero SSH overhead!
	if len(entries) > 0 && composeName == "" {
		return nil, nil
	}

	readScript := buildReadComposeAndPlatformScript(cleanDir, composeName)
	rawOut, err := exec.ExecOnSession(ctx, sessionID, readScript, nil, 15*time.Second)
	if err != nil {
		return nil, err
	}
	outText := strings.ReplaceAll(string(rawOut), "\r\n", "\n")

	foundFile := strings.TrimSpace(extractSection(outText, "__GSSH_COMPOSE_NAME_START__", "__GSSH_COMPOSE_NAME_END__"))
	if foundFile == "" {
		return nil, nil
	}
	yamlBody := extractSection(outText, "__GSSH_COMPOSE_YAML_START__", "__GSSH_COMPOSE_YAML_END__")
	if strings.TrimSpace(yamlBody) == "" {
		return nil, nil
	}
	envBody := extractSection(outText, "__GSSH_COMPOSE_ENV_START__", "__GSSH_COMPOSE_ENV_END__")
	platLine := strings.TrimSpace(extractSection(outText, "__GSSH_DOCKER_INFO_START__", "__GSSH_DOCKER_INFO_END__"))
	if platLine == "" || platLine == "NO_DOCKER" {
		return nil, nil
	}

	targetOS, targetArch, targetVariant := parseDockerInfoLine(platLine)

	envMap := ParseDotEnv(envBody)
	svcImages := ParseComposeServices(yamlBody, envMap)
	if len(svcImages) == 0 {
		return nil, nil
	}

	// Step 2: Query `docker image inspect` for all service images in ONE single SSH command!
	uniqueImages := make([]string, 0, len(svcImages))
	seenImg := make(map[string]bool, len(svcImages))
	for _, si := range svcImages {
		if !seenImg[si.Image] {
			seenImg[si.Image] = true
			uniqueImages = append(uniqueImages, si.Image)
		}
	}

	localMap, err := inspectRemoteImagesBatch(ctx, exec, sessionID, uniqueImages)
	if err != nil {
		return nil, err
	}

	// Filter to images that actually exist locally on the server (unpulled brand-new images are not "updates").
	hasAnyLocal := false
	for _, loc := range localMap {
		if loc.exists {
			hasAnyLocal = true
			break
		}
	}
	if !hasAnyLocal {
		return nil, nil
	}

	// Step 3: Resolve upstream digests via RegistryClient (using App Proxy!).
	httpClient := netproxy.NewHTTPClient(proxyCfg, 15*time.Second)
	regClient := NewRegistryClient(httpClient)

	resolvedCache := make(map[string]*ResolvedImage, len(uniqueImages))
	for _, img := range uniqueImages {
		loc := localMap[img]
		if !loc.exists {
			continue
		}
		// Skip images pinned strictly by immutable @sha256:... if local already matches that exact digest
		_, _, _, explicitDigest, _ := NormalizeImageRef(img)
		if explicitDigest != "" {
			for _, rd := range loc.repoDigests {
				if extractDigestPart(rd) == explicitDigest {
					continue
				}
			}
		}
		rem, rErr := regClient.ResolveImage(ctx, img, targetOS, targetArch, targetVariant)
		if rErr != nil {
			continue
		}
		resolvedCache[img] = rem
	}

	runningBySvc := inspectComposeRunningContainers(ctx, exec, sessionID, cleanDir)

	var updatable []models.ComposeImageUpdateItem
	for _, si := range svcImages {
		loc := localMap[si.Image]
		rem := resolvedCache[si.Image]
		if !loc.exists {
			continue
		}
		var remoteDigest, remoteCreated string
		matched := true
		if rem != nil {
			remoteDigest = rem.IndexDigest
			if remoteDigest == "" {
				remoteDigest = rem.PlatformDigest
			}
			remoteCreated, _, _ = regClient.FetchImageConfigMeta(ctx, rem)
			matched, _ = localMatchesRemote(loc, rem)
		}

		localCreated := loc.created
		staleContainer := false
		if rc, ok := runningBySvc[si.Service]; ok && rc.imageID != "" && loc.imageID != "" && rc.imageID != loc.imageID {
			staleContainer = true
			matched = false
			if rc.created != "" {
				localCreated = rc.created
			}
			if remoteCreated == "" {
				remoteCreated = loc.created
			}
		}

		if rem == nil && !staleContainer {
			continue
		}
		if matched {
			continue
		}
		_, localDigest := localMatchesRemote(loc, rem)
		updatable = append(updatable, models.ComposeImageUpdateItem{
			Service:       si.Service,
			Image:         si.Image,
			LocalDigest:   localDigest,
			RemoteDigest:  remoteDigest,
			LocalCreated:  localCreated,
			RemoteCreated: remoteCreated,
			HasUpdate:     true,
		})
	}

	if len(updatable) == 0 {
		return nil, nil
	}

	return &models.ComposeUpdatePrompt{
		SessionID:   sessionID,
		ServerID:    serverID,
		Dir:         cleanDir,
		ComposeFile: foundFile,
		Images:      updatable,
		CheckedAt:   time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func buildReadComposeAndPlatformScript(dir, knownComposeFile string) string {
	qDir := shellQuote(dir)
	var findSnippet string
	if knownComposeFile != "" {
		qFile := shellQuote(knownComposeFile)
		findSnippet = fmt.Sprintf(`if [ -f "$DIR"/%s ]; then CFILE=%s; fi`, qFile, qFile)
	} else {
		findSnippet = `for f in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do
  if [ -f "$DIR/$f" ]; then CFILE="$f"; break; fi
done`
	}

	return fmt.Sprintf(`
DIR=%s
CFILE=""
%s
printf '__GSSH_COMPOSE_NAME_START__\n%%s\n__GSSH_COMPOSE_NAME_END__\n' "$CFILE"
if [ -z "$CFILE" ]; then exit 0; fi
run_dk() {
  if docker "$@" 2>/dev/null; then return 0; fi
  if command -v sudo >/dev/null 2>&1; then sudo -n docker "$@" 2>/dev/null && return 0; fi
  return 1
}
printf '__GSSH_DOCKER_INFO_START__\n'
run_dk info --format '{{.OSType}}|{{.Architecture}}|{{.Variant}}' || run_dk info --format '{{.OSType}}|{{.Architecture}}' || printf 'NO_DOCKER'
printf '\n__GSSH_DOCKER_INFO_END__\n'
printf '__GSSH_COMPOSE_YAML_START__\n'
head -c 524288 "$DIR/$CFILE" 2>/dev/null || true
printf '\n__GSSH_COMPOSE_YAML_END__\n'
printf '__GSSH_COMPOSE_ENV_START__\n'
if [ -f "$DIR/.env" ]; then head -c 131072 "$DIR/.env" 2>/dev/null || true; fi
printf '\n__GSSH_COMPOSE_ENV_END__\n'
`, qDir, findSnippet)
}

func parseDockerInfoLine(line string) (osName, arch, variant string) {
	parts := strings.Split(strings.TrimSpace(line), "|")
	if len(parts) >= 1 {
		osName = parts[0]
	}
	if len(parts) >= 2 {
		arch = parts[1]
	}
	if len(parts) >= 3 {
		variant = parts[2]
	}
	return normalizePlatform(osName, arch, variant)
}

func inspectRemoteImagesBatch(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	images []string,
) (map[string]localDockerImageInspect, error) {
	out := make(map[string]localDockerImageInspect, len(images))
	if len(images) == 0 {
		return out, nil
	}

	var sb strings.Builder
	sb.WriteString(`run_dk() {
  if docker "$@" 2>/dev/null; then return 0; fi
  if command -v sudo >/dev/null 2>&1; then sudo -n docker "$@" 2>/dev/null && return 0; fi
  return 1
}
`)
	for i, img := range images {
		_, _, _, _, canonicalTag := NormalizeImageRef(img)
		qRaw := shellQuote(img)
		qCanon := shellQuote(canonicalTag)
		sb.WriteString(fmt.Sprintf(
			`OUT="$(run_dk image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoDigests}}|{{json .RootFS.Layers}}' %s || run_dk image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoDigests}}|{{json .RootFS.Layers}}' %s || true)"`+"\n",
			qRaw, qCanon,
		))
		sb.WriteString(fmt.Sprintf(`printf '__GSSH_IMG_%d__|%%s\n' "$OUT"`+"\n", i))
	}

	raw, err := exec.ExecOnSession(ctx, sessionID, sb.String(), nil, 20*time.Second)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "__GSSH_IMG_") {
			continue
		}
		prefix, payload, ok := strings.Cut(line, "|")
		if !ok {
			continue
		}
		idxStr := strings.TrimSuffix(strings.TrimPrefix(prefix, "__GSSH_IMG_"), "__")
		var idx int
		if _, sErr := fmt.Sscanf(idxStr, "%d", &idx); sErr != nil || idx < 0 || idx >= len(images) {
			continue
		}
		payload = strings.TrimSpace(payload)
		if payload == "" {
			continue
		}
		idPart, rest, hasSep := strings.Cut(payload, "|")
		idPart = strings.TrimSpace(idPart)
		if idPart == "" {
			continue
		}
		var created string
		var repoDigests []string
		var rootFSLayers []string
		if hasSep {
			restTrim := strings.TrimSpace(rest)
			if strings.HasPrefix(restTrim, "[") || restTrim == "null" {
				// 2-part legacy/mock format: id|[digests]
				if restTrim != "null" {
					_ = json.Unmarshal([]byte(restTrim), &repoDigests)
				}
			} else if cPart, tail, hasThird := strings.Cut(restTrim, "|"); hasThird {
				created = strings.TrimSpace(cPart)
				dPart, lPart, hasFourth := strings.Cut(tail, "|")
				dTrim := strings.TrimSpace(dPart)
				if dTrim != "" && dTrim != "null" {
					_ = json.Unmarshal([]byte(dTrim), &repoDigests)
				}
				if hasFourth {
					lTrim := strings.TrimSpace(lPart)
					if lTrim != "" && lTrim != "null" {
						_ = json.Unmarshal([]byte(lTrim), &rootFSLayers)
					}
				}
			}
		}
		out[images[idx]] = localDockerImageInspect{
			exists:       true,
			imageID:      idPart,
			created:      created,
			repoDigests:  repoDigests,
			rootFSLayers: rootFSLayers,
		}
	}
	return out, nil
}

type composeRunningContainer struct {
	imageID string
	created string
}

func inspectComposeRunningContainers(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	cleanDir string,
) map[string]composeRunningContainer {
	bySvc := make(map[string]composeRunningContainer)
	if exec == nil || strings.TrimSpace(cleanDir) == "" {
		return bySvc
	}
	cmd := fmt.Sprintf(`_dk() { if docker "$@" 2>/dev/null; then return 0; fi; if command -v sudo >/dev/null 2>&1; then sudo -n docker "$@" 2>/dev/null && return 0; fi; return 1; }
DIR=%s
_cids=$(_dk ps -aq --filter "label=com.docker.compose.project.working_dir=$DIR" || true)
if [ -z "$_cids" ]; then
  exit 0
fi
_meta=$(printf '%%s\n' "$_cids" | while IFS= read -r _cid; do
  [ -z "$_cid" ] && continue
  _dk inspect --format '{{with .Config.Labels}}{{with (index . "com.docker.compose.service")}}{{.}}{{end}}{{end}}|{{.Image}}|{{.Config.Image}}' "$_cid" || true
done)
if [ -z "$_meta" ]; then
  exit 0
fi
printf '%%s\n' "$_meta" | while IFS= read -r _mline; do
  [ -n "$_mline" ] && printf '__GSSH_CRUN__|%%s\n' "$_mline"
done
_iids=$(printf '%%s\n' "$_meta" | cut -d'|' -f2 | grep -v '^$' | sort -u || true)
if [ -n "$_iids" ]; then
  printf '%%s\n' "$_iids" | while IFS= read -r _iid; do
    [ -z "$_iid" ] && continue
    _ival=$(_dk image inspect --format '{{.Id}}|{{.Created}}' "$_iid" || true)
    if [ -n "$_ival" ]; then
      printf '__GSSH_CIMG__|%%s\n' "$_ival"
    fi
  done
fi
exit 0`, shellQuote(cleanDir))

	raw, err := exec.ExecOnSession(ctx, sessionID, cmd, nil, 10*time.Second)
	if err != nil {
		return bySvc
	}
	imgCreated := make(map[string]string)
	type crunRow struct {
		svc string
		iid string
	}
	var rows []crunRow
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimRight(line, "\r")
		if fields, ok := splitStateFields(t, "__GSSH_CIMG__"); ok {
			if len(fields) >= 2 {
				imgCreated[cleanStateField(fields[0])] = cleanStateField(fields[1])
			}
		} else if fields, ok := splitStateFields(t, "__GSSH_CRUN__"); ok {
			if len(fields) >= 2 {
				svc := cleanStateField(fields[0])
				iid := cleanStateField(fields[1])
				if svc != "" && iid != "" {
					rows = append(rows, crunRow{svc: svc, iid: iid})
				}
			}
		}
	}
	for _, r := range rows {
		bySvc[r.svc] = composeRunningContainer{
			imageID: r.iid,
			created: imgCreated[r.iid],
		}
	}
	return bySvc
}

func extractSection(text, startMarker, endMarker string) string {
	s := strings.Index(text, startMarker)
	if s < 0 {
		return ""
	}
	rest := text[s+len(startMarker):]
	e := strings.Index(rest, endMarker)
	if e < 0 {
		return strings.TrimSpace(rest)
	}
	return strings.TrimSpace(rest[:e])
}
