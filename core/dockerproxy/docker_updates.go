package dockerproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/netproxy"
)

type serverContainerState struct {
	id             string
	name           string
	configImage    string
	imageID        string
	running        bool
	composeDir     string
	composeService string
	imageCreated   string
	repoDigests    []string
	rootFSLayers   []string
}

type localTagState struct {
	imageID      string
	created      string
	rootFSLayers []string
}

type serverDockerState struct {
	available  bool
	osName     string
	arch       string
	variant    string
	containers []serverContainerState
	tagsByRef  map[string]localTagState
}

func isRawImageRef(ref string) bool {
	s := strings.TrimSpace(ref)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "sha256:") {
		return true
	}
	if len(s) >= 12 && len(s) <= 64 && !strings.ContainsAny(s, ":/") {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	return false
}

func canonicalImageKey(ref string) string {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || isRawImageRef(trimmed) {
		return trimmed
	}
	_, _, _, _, canon := NormalizeImageRef(trimmed)
	if canon != "" {
		return canon
	}
	return trimmed
}

func inspectServerDockerState(ctx context.Context, exec SessionExecutor, sessionID string) (serverDockerState, error) {
	st := serverDockerState{
		osName:    "linux",
		arch:      "amd64",
		tagsByRef: make(map[string]localTagState),
	}
	if exec == nil {
		return st, errors.New("SSH 会话执行器未就绪")
	}

	cmd := `_SUDO=0
_dk() { if [ "$_SUDO" -eq 1 ]; then sudo -n docker "$@" 2>/dev/null; return $?; fi; docker "$@" 2>/dev/null; }
_info=$(docker info --format '{{.OSType}}|{{.Architecture}}|{{.Variant}}' 2>/dev/null || docker info --format '{{.OSType}}|{{.Architecture}}' 2>/dev/null || true)
if [ -z "$_info" ] && command -v sudo >/dev/null 2>&1; then
  _SUDO=1
  _info=$(sudo -n docker info --format '{{.OSType}}|{{.Architecture}}|{{.Variant}}' 2>/dev/null || sudo -n docker info --format '{{.OSType}}|{{.Architecture}}' 2>/dev/null || true)
fi
if [ -z "$_info" ]; then
  echo '__DK_AVAIL=0__'
  exit 0
fi
echo '__DK_AVAIL=1__'
printf '__DK_INFO__|%s\n' "$_info"
_ps=$(_dk ps -a --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}' || true)
if [ -n "$_ps" ]; then
  printf '%s\n' "$_ps" | while IFS= read -r _pline; do
    [ -n "$_pline" ] && printf '__DK_PS__|%s\n' "$_pline"
  done
  _cids=$(printf '%s\n' "$_ps" | cut -d'|' -f1)
  if [ "$_SUDO" -eq 1 ]; then
    _meta=$(printf '%s\n' "$_cids" | xargs -n 50 sudo -n docker inspect --format '{{.Id}}|{{.Config.Image}}|{{.Image}}|{{with .Config.Labels}}{{with (index . "com.docker.compose.project.working_dir")}}{{.}}{{end}}{{end}}|{{with .Config.Labels}}{{with (index . "com.docker.compose.service")}}{{.}}{{end}}{{end}}' 2>/dev/null || true)
  else
    _meta=$(printf '%s\n' "$_cids" | xargs -n 50 docker inspect --format '{{.Id}}|{{.Config.Image}}|{{.Image}}|{{with .Config.Labels}}{{with (index . "com.docker.compose.project.working_dir")}}{{.}}{{end}}{{end}}|{{with .Config.Labels}}{{with (index . "com.docker.compose.service")}}{{.}}{{end}}{{end}}' 2>/dev/null || true)
  fi
  if [ -z "$_meta" ]; then
    _meta=$(printf '%s\n' "$_cids" | while IFS= read -r _cid; do
      [ -z "$_cid" ] && continue
      _dk inspect --format '{{.Id}}|{{.Config.Image}}|{{.Image}}|{{with .Config.Labels}}{{with (index . "com.docker.compose.project.working_dir")}}{{.}}{{end}}{{end}}|{{with .Config.Labels}}{{with (index . "com.docker.compose.service")}}{{.}}{{end}}{{end}}' "$_cid" || true
    done)
  fi
  if [ -n "$_meta" ]; then
    printf '%s\n' "$_meta" | while IFS= read -r _mline; do
      [ -n "$_mline" ] && printf '__DK_META__|%s\n' "$_mline"
    done
    _imgids=$(printf '%s\n' "$_meta" | cut -d'|' -f3 | grep -v '^$' | sort -u || true)
    if [ -n "$_imgids" ]; then
      if [ "$_SUDO" -eq 1 ]; then
        _ivals=$(printf '%s\n' "$_imgids" | xargs -n 50 sudo -n docker image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoDigests}}|{{json .RepoTags}}|{{json .RootFS.Layers}}' 2>/dev/null || true)
      else
        _ivals=$(printf '%s\n' "$_imgids" | xargs -n 50 docker image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoDigests}}|{{json .RepoTags}}|{{json .RootFS.Layers}}' 2>/dev/null || true)
      fi
      if [ -z "$_ivals" ]; then
        _ivals=$(printf '%s\n' "$_imgids" | while IFS= read -r _iid; do
          [ -z "$_iid" ] && continue
          _dk image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoDigests}}|{{json .RepoTags}}|{{json .RootFS.Layers}}' "$_iid" || true
        done)
      fi
      printf '%s\n' "$_ivals" | while IFS= read -r _ival; do
        [ -n "$_ival" ] && printf '__DK_IMG__|%s\n' "$_ival"
      done
    fi
    _refs=$(printf '%s\n' "$_meta" | cut -d'|' -f2 | grep -v '^$' | grep -v '^sha256:' | sort -u || true)
    if [ -n "$_refs" ]; then
      if [ "$_SUDO" -eq 1 ]; then
        _tvals=$(printf '%s\n' "$_refs" | xargs -n 50 sudo -n docker image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoTags}}|{{json .RootFS.Layers}}' 2>/dev/null || true)
      else
        _tvals=$(printf '%s\n' "$_refs" | xargs -n 50 docker image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoTags}}|{{json .RootFS.Layers}}' 2>/dev/null || true)
      fi
      if [ -n "$_tvals" ]; then
        printf '%s\n' "$_tvals" | while IFS= read -r _tval; do
          [ -n "$_tval" ] && printf '__DK_TAG__|%s\n' "$_tval"
        done
      else
        printf '%s\n' "$_refs" | while IFS= read -r _ref; do
          [ -z "$_ref" ] && continue
          _tval=$(_dk image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoTags}}|{{json .RootFS.Layers}}' "$_ref" || true)
          if [ -n "$_tval" ]; then
            printf '__DK_TAG__|%s|%s\n' "$_ref" "$_tval"
          fi
        done
      fi
    fi
  fi
fi
exit 0`

	raw, err := exec.ExecOnSession(ctx, sessionID, cmd, nil, 25*time.Second)
	if err != nil {
		if strings.Contains(string(raw), "__DK_AVAIL=") {
			return parseServerDockerStateOutput(string(raw)), nil
		}
		if msg := strings.TrimSpace(string(raw)); msg != "" {
			return st, errors.New(msg)
		}
		return st, err
	}
	return parseServerDockerStateOutput(string(raw)), nil
}

func cleanStateField(s string) string {
	v := strings.TrimSpace(s)
	if v == "<no value>" || v == "null" {
		return ""
	}
	return v
}

func splitStateFields(line, prefix string) ([]string, bool) {
	if strings.HasPrefix(line, prefix+"|") {
		return strings.Split(strings.TrimPrefix(line, prefix+"|"), "|"), true
	}
	if strings.HasPrefix(line, prefix+"\t") {
		return strings.Split(strings.TrimPrefix(line, prefix+"\t"), "\t"), true
	}
	return nil, false
}

func fallbackStateImage(repoTags, repoDigests []string) string {
	for _, tag := range repoTags {
		t := strings.TrimSpace(tag)
		if t != "" && !strings.Contains(t, "<none>") && !isRawImageRef(t) {
			return t
		}
	}
	for _, dig := range repoDigests {
		d := strings.TrimSpace(dig)
		if repo, _, ok := strings.Cut(d, "@sha256:"); ok && repo != "" && !strings.Contains(repo, "<none>") {
			return repo
		}
	}
	return ""
}

func parseServerDockerStateOutput(raw string) serverDockerState {
	st := serverDockerState{
		osName:    "linux",
		arch:      "amd64",
		tagsByRef: make(map[string]localTagState),
	}
	type psRow struct {
		id      string
		name    string
		image   string
		running bool
	}
	type metaRow struct {
		configImage    string
		imageID        string
		composeDir     string
		composeService string
	}
	type imgRow struct {
		created      string
		repoDigests  []string
		repoTags     []string
		rootFSLayers []string
	}

	var psRows []psRow
	metaByID := make(map[string]metaRow)
	imgByID := make(map[string]imgRow)

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(t)
		if trimmed == "" {
			continue
		}
		if trimmed == "__DK_AVAIL=1__" {
			st.available = true
			continue
		}
		if trimmed == "__DK_AVAIL=0__" {
			st.available = false
			return st
		}
		if fields, ok := splitStateFields(t, "__DK_INFO__"); ok {
			st.available = true
			if len(fields) >= 1 {
				st.osName, st.arch, st.variant = parseDockerInfoLine(strings.Join(fields, "|"))
			}
			continue
		}
		if fields, ok := splitStateFields(t, "__DK_PS__"); ok {
			if len(fields) >= 4 {
				cid := cleanStateField(fields[0])
				if len(cid) > 12 {
					cid = cid[:12]
				}
				if cid != "" {
					psRows = append(psRows, psRow{
						id:      cid,
						name:    cleanStateField(fields[1]),
						image:   cleanStateField(fields[2]),
						running: strings.EqualFold(cleanStateField(fields[3]), "running"),
					})
				}
			}
			continue
		}
		if fields, ok := splitStateFields(t, "__DK_META__"); ok {
			if len(fields) >= 3 {
				cid := cleanStateField(fields[0])
				if len(cid) > 12 {
					cid = cid[:12]
				}
				var cDir, cSvc string
				if len(fields) >= 4 {
					cDir = cleanStateField(fields[3])
				}
				if len(fields) >= 5 {
					cSvc = cleanStateField(fields[4])
				}
				if cid != "" {
					metaByID[cid] = metaRow{
						configImage:    cleanStateField(fields[1]),
						imageID:        cleanStateField(fields[2]),
						composeDir:     cDir,
						composeService: cSvc,
					}
				}
			}
			continue
		}
		if fields, ok := splitStateFields(t, "__DK_IMG__"); ok {
			if len(fields) >= 2 {
				imgID := cleanStateField(fields[0])
				created := cleanStateField(fields[1])
				var digests []string
				if len(fields) >= 3 {
					if dRaw := cleanStateField(fields[2]); dRaw != "" {
						_ = json.Unmarshal([]byte(dRaw), &digests)
					}
				}
				var tags []string
				if len(fields) >= 4 {
					if tRaw := cleanStateField(fields[3]); tRaw != "" {
						_ = json.Unmarshal([]byte(tRaw), &tags)
					}
				}
				var layers []string
				if len(fields) >= 5 {
					if lRaw := cleanStateField(fields[4]); lRaw != "" {
						_ = json.Unmarshal([]byte(lRaw), &layers)
					}
				}
				if imgID != "" {
					imgByID[imgID] = imgRow{created: created, repoDigests: digests, repoTags: tags, rootFSLayers: layers}
				}
			}
			continue
		}
		if fields, ok := splitStateFields(t, "__DK_TAG__"); ok {
			if len(fields) >= 3 && strings.HasPrefix(cleanStateField(fields[0]), "sha256:") {
				tid := cleanStateField(fields[0])
				created := cleanStateField(fields[1])
				var repoTags []string
				if tRaw := cleanStateField(fields[2]); tRaw != "" {
					_ = json.Unmarshal([]byte(tRaw), &repoTags)
				}
				var layers []string
				if len(fields) >= 4 {
					if lRaw := cleanStateField(fields[3]); lRaw != "" {
						_ = json.Unmarshal([]byte(lRaw), &layers)
					}
				}
				if tid != "" {
					ts := localTagState{imageID: tid, created: created, rootFSLayers: layers}
					for _, rt := range repoTags {
						cleanTag := strings.TrimSpace(rt)
						if cleanTag == "" || strings.Contains(cleanTag, "<none>") {
							continue
						}
						st.tagsByRef[cleanTag] = ts
						st.tagsByRef[canonicalImageKey(cleanTag)] = ts
					}
				}
			} else if len(fields) >= 3 {
				ref := cleanStateField(fields[0])
				tid := cleanStateField(fields[1])
				created := cleanStateField(fields[2])
				var layers []string
				if len(fields) >= 5 {
					if lRaw := cleanStateField(fields[4]); lRaw != "" {
						_ = json.Unmarshal([]byte(lRaw), &layers)
					}
				} else if len(fields) >= 4 && strings.HasPrefix(cleanStateField(fields[3]), "[") {
					var maybeList []string
					if _ = json.Unmarshal([]byte(cleanStateField(fields[3])), &maybeList); len(maybeList) > 0 && strings.HasPrefix(maybeList[0], "sha256:") {
						layers = maybeList
					}
				}
				if ref != "" && tid != "" {
					ts := localTagState{imageID: tid, created: created, rootFSLayers: layers}
					st.tagsByRef[ref] = ts
					st.tagsByRef[canonicalImageKey(ref)] = ts
				}
			}
		}
	}

	for _, pr := range psRows {
		c := serverContainerState{
			id:          pr.id,
			name:        pr.name,
			configImage: pr.image,
			running:     pr.running,
		}
		if m, ok := metaByID[pr.id]; ok {
			if m.configImage != "" && !isRawImageRef(m.configImage) && (isRawImageRef(c.configImage) || c.configImage == "") {
				c.configImage = m.configImage
			}
			c.imageID = m.imageID
			c.composeDir = m.composeDir
			c.composeService = m.composeService
		}
		if im, ok := imgByID[c.imageID]; ok {
			c.imageCreated = im.created
			c.repoDigests = im.repoDigests
			c.rootFSLayers = im.rootFSLayers
			if isRawImageRef(c.configImage) || c.configImage == "" {
				if fb := fallbackStateImage(im.repoTags, im.repoDigests); fb != "" {
					c.configImage = fb
				}
			}
		}
		st.containers = append(st.containers, c)
	}
	return st
}

type resolvedDockerInfo struct {
	resolved *ResolvedImage
	created  string
	err      error
}

// CheckServerDockerUpdates inspects all containers on the SSH server and resolves upstream
// digests and build dates via App Proxy in parallel, detecting both upstream registry updates
// and local tag updates where a container is still running an older image ID.
func CheckServerDockerUpdates(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	serverID string,
	proxyCfg models.ProxyConfig,
) (models.DockerUpdateSummary, error) {
	summary := models.DockerUpdateSummary{
		SessionID: sessionID,
		ServerID:  serverID,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Items:     []models.DockerContainerUpdateStatus{},
	}
	st, err := inspectServerDockerState(ctx, exec, sessionID)
	if err != nil {
		return summary, err
	}
	summary.DockerAvailable = st.available
	if !st.available || len(st.containers) == 0 {
		return summary, nil
	}

	uniqueRefs := make([]string, 0, len(st.containers))
	seenRef := make(map[string]bool, len(st.containers))
	for _, c := range st.containers {
		ref := strings.TrimSpace(c.configImage)
		if ref == "" || isRawImageRef(ref) || seenRef[ref] {
			continue
		}
		seenRef[ref] = true
		uniqueRefs = append(uniqueRefs, ref)
	}

	httpClient := netproxy.NewHTTPClient(proxyCfg, 15*time.Second)
	regClient := NewRegistryClient(httpClient)
	results := make(map[string]resolvedDockerInfo, len(uniqueRefs))
	var resMu sync.Mutex

	jobs := make(chan string, len(uniqueRefs))
	for _, ref := range uniqueRefs {
		jobs <- ref
	}
	close(jobs)

	workers := 6
	if len(uniqueRefs) < workers {
		workers = len(uniqueRefs)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ref := range jobs {
				if ctx.Err() != nil {
					return
				}
				rCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				rem, rErr := regClient.ResolveImage(rCtx, ref, st.osName, st.arch, st.variant)
				var created string
				if rErr == nil && rem != nil {
					created, _, _ = regClient.FetchImageConfigMeta(rCtx, rem)
				}
				cancel()
				resMu.Lock()
				results[ref] = resolvedDockerInfo{resolved: rem, created: created, err: rErr}
				resMu.Unlock()
			}
		}()
	}
	wg.Wait()

	for _, c := range st.containers {
		item := models.DockerContainerUpdateStatus{
			ContainerID:    c.id,
			ContainerName:  c.name,
			Image:          c.configImage,
			ComposeDir:     c.composeDir,
			ComposeService: c.composeService,
			LocalImageID:   c.imageID,
			LocalCreated:   c.imageCreated,
		}
		tagState, hasTag := st.tagsByRef[c.configImage]
		if !hasTag {
			tagState, hasTag = st.tagsByRef[canonicalImageKey(c.configImage)]
		}
		localTagNewer := hasTag && tagState.imageID != "" && c.imageID != "" && tagState.imageID != c.imageID && !sameRootFSLayers(c.rootFSLayers, tagState.rootFSLayers)
		item.LocalTagNewer = localTagNewer
		if localTagNewer && tagState.created != "" {
			item.RemoteCreated = tagState.created
		}

		if isRawImageRef(c.configImage) || strings.TrimSpace(c.configImage) == "" {
			item.CheckError = "无镜像标签"
		} else if info, ok := results[c.configImage]; ok {
			if info.err != nil {
				item.CheckError = info.err.Error()
			} else if info.resolved != nil {
				rem := info.resolved
				remoteDigest := rem.IndexDigest
				if remoteDigest == "" {
					remoteDigest = rem.PlatformDigest
				}
				item.RemoteDigest = remoteDigest
				if info.created != "" {
					item.RemoteCreated = info.created
				}
				runningInspect := localDockerImageInspect{
					exists:       c.imageID != "" || len(c.repoDigests) > 0 || len(c.rootFSLayers) > 0,
					imageID:      c.imageID,
					repoDigests:  c.repoDigests,
					rootFSLayers: c.rootFSLayers,
				}
				if !runningInspect.exists {
					item.CheckError = "本地镜像信息不可用"
				} else {
					matched, _ := localMatchesRemote(runningInspect, rem)
					if !matched {
						item.HasUpdate = true
					}
				}
			}
		} else {
			item.CheckError = "检查超时"
		}
		if localTagNewer {
			item.HasUpdate = true
		}

		summary.Items = append(summary.Items, item)
		if item.HasUpdate {
			summary.UpdatableCount++
		}
	}
	summary.TotalChecked = len(summary.Items)
	return summary, nil
}

// RecreateContainersForImages finds all server containers referencing updatedImages whose running
// image ID differs from the current local tag image ID, and runs `docker compose up -d --pull never`
// per Compose directory (skipping skipComposeDir). Standalone non-Compose containers are returned in standaloneSkipped.
func RecreateContainersForImages(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	updatedImages []string,
	skipComposeDir string,
) (recreated int, standaloneSkipped []string, err error) {
	if exec == nil || len(updatedImages) == 0 {
		return 0, nil, nil
	}
	st, err := inspectServerDockerState(ctx, exec, sessionID)
	if err != nil || !st.available || len(st.containers) == 0 {
		return 0, nil, err
	}

	targetKeys := make(map[string]bool, len(updatedImages))
	for _, img := range updatedImages {
		if k := canonicalImageKey(img); k != "" {
			targetKeys[k] = true
		}
	}
	cleanSkipDir := ""
	if strings.TrimSpace(skipComposeDir) != "" {
		cleanSkipDir = path.Clean(strings.ReplaceAll(strings.TrimSpace(skipComposeDir), "\\", "/"))
	}

	servicesByDir := make(map[string][]string)
	seenSvcInDir := make(map[string]map[string]bool)
	countByDir := make(map[string]int)

	for _, c := range st.containers {
		cKey := canonicalImageKey(c.configImage)
		if !targetKeys[cKey] {
			continue
		}
		tagState, ok := st.tagsByRef[c.configImage]
		if !ok {
			tagState, ok = st.tagsByRef[cKey]
		}
		if !ok || tagState.imageID == "" || c.imageID == tagState.imageID || sameRootFSLayers(c.rootFSLayers, tagState.rootFSLayers) {
			continue
		}

		cDir := strings.TrimSpace(c.composeDir)
		if cDir != "" {
			normDir := path.Clean(strings.ReplaceAll(cDir, "\\", "/"))
			if cleanSkipDir != "" && normDir == cleanSkipDir {
				continue
			}
			countByDir[cDir]++
			svc := strings.TrimSpace(c.composeService)
			if svc != "" {
				if seenSvcInDir[cDir] == nil {
					seenSvcInDir[cDir] = make(map[string]bool)
				}
				if !seenSvcInDir[cDir][svc] {
					seenSvcInDir[cDir][svc] = true
					servicesByDir[cDir] = append(servicesByDir[cDir], svc)
				}
			}
		} else {
			name := strings.TrimSpace(c.name)
			if name == "" {
				name = c.id
			}
			standaloneSkipped = append(standaloneSkipped, name)
		}
	}

	if len(countByDir) == 0 {
		return 0, standaloneSkipped, nil
	}

	dirs := make([]string, 0, len(countByDir))
	for d := range countByDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	for _, dir := range dirs {
		qDir := shellQuote(dir)
		svcs := servicesByDir[dir]
		var svcArgs strings.Builder
		for _, s := range svcs {
			svcArgs.WriteByte(' ')
			svcArgs.WriteString(shellQuote(s))
		}
		svcStr := svcArgs.String()
		sudoV2 := shellQuote(fmt.Sprintf("cd %s && (docker compose up -d --pull never%s || docker compose up -d --no-build%s)", qDir, svcStr, svcStr))
		sudoV1 := shellQuote(fmt.Sprintf("cd %s && docker-compose up -d --no-build%s", qDir, svcStr))
		upCmd := fmt.Sprintf(
			`cd %s && if docker compose version >/dev/null 2>&1; then docker compose up -d --pull never%s || docker compose up -d --no-build%s; elif command -v docker-compose >/dev/null 2>&1; then docker-compose up -d --no-build%s; elif command -v sudo >/dev/null 2>&1; then if sudo -n docker compose version >/dev/null 2>&1; then sudo -n sh -c %s; else sudo -n sh -c %s; fi; else echo "未检测到 docker compose" >&2; exit 1; fi`,
			qDir, svcStr, svcStr, svcStr, sudoV2, sudoV1,
		)
		if out, uErr := exec.ExecOnSession(ctx, sessionID, upCmd, nil, 10*time.Minute); uErr != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = uErr.Error()
			}
			return recreated, standaloneSkipped, fmt.Errorf("重建目录 %s 容器失败: %s", dir, msg)
		}
		recreated += countByDir[dir]
	}
	return recreated, standaloneSkipped, nil
}

func buildContainerUpdateMessage(recreated int, skipped []string, fallbackMsg string) string {
	switch {
	case recreated > 0 && len(skipped) > 0:
		return fmt.Sprintf("已更新 %d 个容器（%s 需手动重建）", recreated, strings.Join(skipped, "、"))
	case recreated > 0:
		return fmt.Sprintf("已更新 %d 个容器", recreated)
	case len(skipped) > 0:
		return fmt.Sprintf("镜像已就绪（%s 为非 Compose 容器，需手动重建）", strings.Join(skipped, "、"))
	default:
		return fallbackMsg
	}
}

// UpdateImageAndContainersDirect runs `docker pull` directly on the remote server (without proxy)
// and recreates all Compose containers sharing imageRef whose running image is outdated.
func UpdateImageAndContainersDirect(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	imageRef string,
	onProgress func(stage string, percent int, msg string),
) (models.DockerProxyUpdateResult, error) {
	cleanImg := strings.TrimSpace(imageRef)
	res := models.DockerProxyUpdateResult{Image: cleanImg}
	if exec == nil {
		return res, errors.New("SSH 会话执行器未就绪")
	}
	if cleanImg == "" {
		return res, errors.New("镜像名称不能为空")
	}
	emit := func(stage string, pct int, msg string) {
		if onProgress != nil {
			onProgress(stage, pct, msg)
		}
	}

	emit("pull", 10, "直接拉取镜像...")
	qImg := shellQuote(cleanImg)
	pullCmd := fmt.Sprintf(
		`if docker info >/dev/null 2>&1; then docker pull %s; elif command -v sudo >/dev/null 2>&1; then sudo -n docker pull %s; else docker pull %s; fi`,
		qImg, qImg, qImg,
	)
	if out, err := exec.ExecOnSession(ctx, sessionID, pullCmd, nil, 20*time.Minute); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return res, fmt.Errorf("直接拉取失败: %s", msg)
	}

	emit("restart", 88, "同步更新同镜像容器...")
	recreated, skipped, recErr := RecreateContainersForImages(ctx, exec, sessionID, []string{cleanImg}, "")
	res.RecreatedCount = recreated
	res.StandaloneSkipped = skipped
	if recErr != nil {
		return res, recErr
	}
	res.Message = buildContainerUpdateMessage(recreated, skipped, "镜像已拉取")
	res.Warning = InspectPostUpdateHealth(ctx, exec, sessionID, nil, []string{cleanImg})
	return res, nil
}

// UpdateImageAndContainersViaProxy ensures imageRef is up to date on the remote daemon
// (skipping download when local tag already matches upstream digest) and automatically recreates
// all Compose containers on the server sharing imageRef whose running image ID is outdated.
func UpdateImageAndContainersViaProxy(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	imageRef string,
	proxyCfg models.ProxyConfig,
	onProgress func(stage string, percent int, msg string),
) (models.DockerProxyUpdateResult, error) {
	cleanImg := strings.TrimSpace(imageRef)
	res := models.DockerProxyUpdateResult{Image: cleanImg}
	if exec == nil {
		return res, errors.New("SSH 会话执行器未就绪")
	}
	if cleanImg == "" {
		return res, errors.New("镜像名称不能为空")
	}
	emit := func(stage string, pct int, msg string) {
		if onProgress != nil {
			onProgress(stage, pct, msg)
		}
	}

	emit("inspect", 2, "检查镜像版本...")
	targetOS, targetArch, targetVariant, err := queryServerDockerPlatform(ctx, exec, sessionID)
	if err != nil {
		return res, err
	}

	localMap, _ := inspectRemoteImagesBatch(ctx, exec, sessionID, []string{cleanImg})
	loc := localMap[cleanImg]
	if loc.exists {
		regClient := NewRegistryClient(netproxy.NewHTTPClient(proxyCfg, 15*time.Second))
		if rem, rErr := regClient.ResolveImage(ctx, cleanImg, targetOS, targetArch, targetVariant); rErr == nil {
			_, _, _ = regClient.FetchImageConfigMeta(ctx, rem)
			if matched, _ := localMatchesRemote(loc, rem); matched {
				res.SkippedPull = true
			}
		}
	}

	if !res.SkippedPull {
		if err := pullAndLoadResolvedPlatform(ctx, exec, sessionID, cleanImg, targetOS, targetArch, targetVariant, proxyCfg, emit); err != nil {
			return res, err
		}
	} else {
		emit("restart", 85, "本地镜像已最新，重建旧容器...")
	}

	emit("restart", 92, "同步更新同镜像容器...")
	recreated, skipped, recErr := RecreateContainersForImages(ctx, exec, sessionID, []string{cleanImg}, "")
	res.RecreatedCount = recreated
	res.StandaloneSkipped = skipped
	if recErr != nil {
		return res, recErr
	}

	res.Message = buildContainerUpdateMessage(recreated, skipped, "镜像已导入")
	res.Warning = InspectPostUpdateHealth(ctx, exec, sessionID, nil, []string{cleanImg})
	return res, nil
}
