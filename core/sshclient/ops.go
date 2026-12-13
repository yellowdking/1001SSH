package sshclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/ssh"
)

const (
	opsInspectTimeout   = 20 * time.Second
	opsActionTimeout    = 15 * time.Second
	maxDockerLogBytes   = 64 * 1024
	defaultDockerTail   = 120
	minDockerTail       = 10
	maxDockerTail       = 500
	opsSectionPortsMark = "---GSSH_OPS_PORTS---"
	opsSectionProcsMark = "---GSSH_OPS_PROCS---"
	opsSectionDockMark  = "---GSSH_OPS_DOCKER---"
)

var (
	dockerContainerIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	ssUsersProcPattern       = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)
)

func (m *Manager) sessionSSHClientForOps(ctx context.Context, sessionID string, timeout time.Duration) (*ssh.Client, context.Context, context.CancelFunc, error) {
	sess := m.getSession(strings.TrimSpace(sessionID))
	if sess == nil {
		return nil, nil, nil, errors.New("会话不存在或已断开")
	}
	sess.mu.Lock()
	var cli *ssh.Client
	if !sess.closed && !sess.userClosed && sess.dialRes != nil {
		cli = sess.dialRes.Client
	}
	sess.mu.Unlock()
	if cli == nil {
		return nil, nil, nil, errors.New("SSH 连接尚未就绪")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	execCtx, cancelBase := m.sessionExecContext(sessionID, timeout)
	mergedCtx, cancelMerged := context.WithCancel(execCtx)
	stopParent := context.AfterFunc(ctx, cancelMerged)
	cleanup := func() {
		_ = stopParent()
		cancelMerged()
		cancelBase()
	}
	return cli, mergedCtx, cleanup, nil
}

func buildOpsInspectCommand(section string) (string, error) {
	sec := strings.ToLower(strings.TrimSpace(section))
	if sec == "" {
		sec = "all"
	}
	if sec != "all" && sec != "ports" && sec != "processes" && sec != "docker" {
		return "", fmt.Errorf("无效的巡检模块: %s", section)
	}

	var parts []string
	if sec == "all" || sec == "ports" {
		parts = append(parts,
			fmt.Sprintf("echo '%s'", opsSectionPortsMark),
			"(ss -tulpnH 2>/dev/null || ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || lsof -iTCP -sTCP:LISTEN -P -n 2>/dev/null || true)",
		)
	}
	if sec == "all" || sec == "processes" {
		parts = append(parts,
			fmt.Sprintf("echo '%s'", opsSectionProcsMark),
			"(_p=$(LC_ALL=C ps -eo pid=,user=,pcpu=,pmem=,rss=,comm=,args= --sort=-pcpu 2>/dev/null | head -n 60); if [ -z \"$_p\" ]; then _p=$(LC_ALL=C ps -Ao pid=,user=,pcpu=,pmem=,rss=,comm=,args= -r 2>/dev/null | head -n 60); fi; if [ -z \"$_p\" ]; then _p=$(ps -o pid,user,vsz,comm,args 2>/dev/null | sed 1d | head -n 60); fi; [ -n \"$_p\" ] && printf '%s\\n' \"$_p\" || true)",
		)
	}
	if sec == "all" || sec == "docker" {
		parts = append(parts,
			fmt.Sprintf("echo '%s'", opsSectionDockMark),
			`_dk() { if docker "$@" 2>/dev/null; then return 0; fi; if command -v sudo >/dev/null 2>&1; then sudo -n docker "$@" 2>/dev/null && return 0; fi; return 1; }
_SUDO=0
_dk_ok=0
if command -v docker >/dev/null 2>&1; then
  if _dout=$(docker ps -a --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null); then
    _dk_ok=1
  elif command -v sudo >/dev/null 2>&1 && _dout=$(sudo -n docker ps -a --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null); then
    _SUDO=1
    _dk_ok=1
  fi
fi
if [ "$_dk_ok" -eq 1 ]; then
  echo '__DOCKER_AVAILABLE=1__'
  if [ -n "$_dout" ]; then
    printf '%s\n' "$_dout"
    _cids=$(printf '%s\n' "$_dout" | cut -f1)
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
        [ -n "$_mline" ] && printf '__DOCKER_META__|%s\n' "$_mline"
      done
      _imgids=$(printf '%s\n' "$_meta" | cut -d'|' -f3 | grep -v '^$' | sort -u || true)
      if [ -n "$_imgids" ]; then
        if [ "$_SUDO" -eq 1 ]; then
          _ivals=$(printf '%s\n' "$_imgids" | xargs -n 50 sudo -n docker image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoDigests}}|{{json .RepoTags}}' 2>/dev/null || true)
        else
          _ivals=$(printf '%s\n' "$_imgids" | xargs -n 50 docker image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoDigests}}|{{json .RepoTags}}' 2>/dev/null || true)
        fi
        if [ -z "$_ivals" ]; then
          _ivals=$(printf '%s\n' "$_imgids" | while IFS= read -r _iid; do
            [ -z "$_iid" ] && continue
            _dk image inspect --format '{{.Id}}|{{.Created}}|{{json .RepoDigests}}|{{json .RepoTags}}' "$_iid" || true
          done)
        fi
        printf '%s\n' "$_ivals" | while IFS= read -r _ival; do
          [ -n "$_ival" ] && printf '__DOCKER_IMG__|%s\n' "$_ival"
        done
      fi
      _imgrefs=$(printf '%s\n' "$_meta" | cut -d'|' -f2 | grep -v '^$' | grep -v '^sha256:' | sort -u || true)
      if [ -n "$_imgrefs" ]; then
        printf '%s\n' "$_imgrefs" | while IFS= read -r _ref; do
          [ -z "$_ref" ] && continue
          _tid=$(_dk image inspect --format '{{.Id}}|{{.Created}}' "$_ref" || true)
          if [ -n "$_tid" ]; then
            printf '__DOCKER_TAG__|%s|%s\n' "$_ref" "$_tid"
          fi
        done
      fi
    fi
  fi
  true
else
  echo '__DOCKER_AVAILABLE=0__'
fi`,
		)
	}
	return strings.Join(parts, "\n"), nil
}

// OpsInspect inspects listening ports, top processes, and/or Docker containers on sessionID.
func (m *Manager) OpsInspect(ctx context.Context, sessionID, section string) (models.OpsSnapshot, error) {
	start := time.Now()
	snap := models.OpsSnapshot{
		Ports:       []models.ListeningPortItem{},
		Processes:   []models.ProcessItem{},
		Containers:  []models.DockerContainerItem{},
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}
	cmd, err := buildOpsInspectCommand(section)
	if err != nil {
		return snap, codedErr(diag.ErrRPCArgs, diagDomainOps, "inspect.args", start, err)
	}
	cli, execCtx, cancel, err := m.sessionSSHClientForOps(ctx, sessionID, opsInspectTimeout)
	if err != nil {
		return snap, codedErr(diag.ErrSSHOps, diagDomainOps, "inspect.session", start, err)
	}
	defer cancel()

	out, runErr := runSSHExec(execCtx, cli, cmd, opsInspectTimeout, false)
	if runErr != nil && len(out) == 0 {
		return snap, codedErr(diag.ErrSSHOps, diagDomainOps, "inspect.exec", start, runErr)
	}

	parseOpsInspectOutput(string(out), &snap)
	secNorm := strings.ToLower(strings.TrimSpace(section))
	if (secNorm == "" || secNorm == "all" || secNorm == "docker") && snap.DockerAvailable {
		m.cacheSessionContainers(sessionID, snap.Containers)
	}
	snap.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	diagInfo(diagDomainOps, "inspect.ok", start, diagDetailf("section=%s ports=%d procs=%d containers=%d", section, len(snap.Ports), len(snap.Processes), len(snap.Containers)))
	return snap, nil
}

func parseOpsInspectOutput(raw string, snap *models.OpsSnapshot) {
	var (
		curSection string
		portsBuf   []string
		procsBuf   []string
		dockerBuf  []string
	)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case opsSectionPortsMark:
			curSection = "ports"
			continue
		case opsSectionProcsMark:
			curSection = "procs"
			continue
		case opsSectionDockMark:
			curSection = "docker"
			continue
		}
		switch curSection {
		case "ports":
			portsBuf = append(portsBuf, line)
		case "procs":
			procsBuf = append(procsBuf, line)
		case "docker":
			dockerBuf = append(dockerBuf, line)
		}
	}
	if len(portsBuf) > 0 {
		snap.Ports = parseListeningPorts(strings.Join(portsBuf, "\n"))
	}
	if len(procsBuf) > 0 {
		snap.Processes = parseProcessLines(strings.Join(procsBuf, "\n"))
	}
	if len(dockerBuf) > 0 {
		containers, avail := parseDockerLines(strings.Join(dockerBuf, "\n"))
		snap.Containers = containers
		snap.DockerAvailable = avail
	}
}

func splitAddrPort(addrPort string) (string, int, bool) {
	s := strings.TrimSpace(addrPort)
	if s == "" {
		return "", 0, false
	}
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return "", 0, false
	}
	host := s[:idx]
	portStr := s[idx+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	host = strings.Trim(host, "[]")
	if pct := strings.Index(host, "%"); pct > 0 {
		host = host[:pct]
	}
	if host == "" || host == "*" {
		host = "0.0.0.0"
	}
	return host, port, true
}

func parseListeningPorts(raw string) []models.ListeningPortItem {
	out := make([]models.ListeningPortItem, 0)
	seen := make(map[string]bool)

	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "Active ") || strings.HasPrefix(t, "Proto ") || strings.HasPrefix(t, "COMMAND ") || strings.HasPrefix(t, "Netid") || strings.HasPrefix(t, "State") {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 4 {
			continue
		}

		low0 := strings.ToLower(fields[0])
		var item models.ListeningPortItem
		var matched bool

		if strings.HasPrefix(low0, "tcp") || strings.HasPrefix(low0, "udp") {
			proto := "tcp"
			if strings.HasPrefix(low0, "udp") {
				proto = "udp"
			}
			// ss -tulpnH / ss -tulpn: Netid State Recv-Q Send-Q Local_Address:Port Peer_Address:Port [Process]
			if len(fields) >= 5 && (fields[1] == "LISTEN" || fields[1] == "UNCONN" || fields[1] == "ESTAB" || fields[1] == "CLOSE-WAIT" || fields[1] == "TIME-WAIT") {
				if fields[1] != "LISTEN" && fields[1] != "UNCONN" {
					continue
				}
				if addr, port, ok := splitAddrPort(fields[4]); ok {
					item = models.ListeningPortItem{Proto: proto, LocalAddr: addr, Port: port}
					if m := ssUsersProcPattern.FindStringSubmatch(t); len(m) == 3 {
						item.Process = m[1]
						item.PID, _ = strconv.Atoi(m[2])
					}
					matched = true
				}
			}
			// netstat -tulpn (including 5-col BusyBox UDP netstat where State/PID may be omitted):
			// Proto Recv-Q Send-Q Local_Address Foreign_Address [State] [PID/Program]
			if !matched && len(fields) >= 5 {
				if proto == "tcp" && !strings.Contains(t, "LISTEN") {
					continue
				}
				if addr, port, ok := splitAddrPort(fields[3]); ok && strings.Contains(fields[4], ":") {
					item = models.ListeningPortItem{Proto: proto, LocalAddr: addr, Port: port}
					if len(fields) >= 6 {
						last := fields[len(fields)-1]
						if slash := strings.Index(last, "/"); slash > 0 {
							if pid, err := strconv.Atoi(last[:slash]); err == nil {
								item.PID = pid
								item.Process = strings.TrimSuffix(last[slash+1:], ":")
							}
						}
					}
					matched = true
				}
			}
		} else if len(fields) >= 9 && strings.Contains(t, "(LISTEN)") {
			// macOS lsof -iTCP -sTCP:LISTEN -P -n: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME (LISTEN)
			pid, pErr := strconv.Atoi(fields[1])
			nameField := fields[len(fields)-2]
			if addr, port, ok := splitAddrPort(nameField); ok && pErr == nil {
				item = models.ListeningPortItem{
					Proto:     "tcp",
					LocalAddr: addr,
					Port:      port,
					PID:       pid,
					Process:   fields[0],
				}
				matched = true
			}
		}

		if matched {
			key := fmt.Sprintf("%s|%s|%d|%d", item.Proto, item.LocalAddr, item.Port, item.PID)
			if !seen[key] {
				seen[key] = true
				out = append(out, item)
			}
		}
	}
	return out
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isBusyBoxVSZToken(s string) bool {
	if s == "" {
		return false
	}
	last := s[len(s)-1]
	if last == 'k' || last == 'K' || last == 'm' || last == 'M' || last == 'g' || last == 'G' {
		s = s[:len(s)-1]
	}
	if s == "" {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func parseProcesses(raw string) []models.ProcessItem {
	return parseProcessLines(raw)
}

func parseProcessLines(raw string) []models.ProcessItem {
	out := make([]models.ProcessItem, 0)
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 4 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		cpuPct, err1 := strconv.ParseFloat(fields[2], 64)
		memPct, err2 := strconv.ParseFloat(fields[3], 64)
		if err1 == nil && err2 == nil && len(fields) >= 5 {
			var cmd string
			// 7-column GNU/BSD: pid, user, pcpu, pmem, rss, comm, args...
			if len(fields) >= 6 && isASCIIDigits(fields[4]) {
				if len(fields) >= 7 {
					cmd = strings.Join(fields[6:], " ")
				} else {
					cmd = fields[5]
				}
			} else {
				cmd = strings.Join(fields[4:], " ")
			}
			out = append(out, models.ProcessItem{
				PID:        pid,
				User:       fields[1],
				CPUPercent: cpuPct,
				MemPercent: memPct,
				Command:    cmd,
			})
			continue
		}
		// 5-column POSIX/BusyBox fallback: pid, user, vsz, comm, args...
		if isBusyBoxVSZToken(fields[2]) {
			cmd := fields[3]
			if len(fields) >= 5 {
				cmd = strings.Join(fields[4:], " ")
			}
			out = append(out, models.ProcessItem{
				PID:        pid,
				User:       fields[1],
				CPUPercent: 0,
				MemPercent: 0,
				Command:    cmd,
			})
		}
	}
	return out
}

func isRawDockerImageRef(img string) bool {
	s := strings.TrimSpace(img)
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

func cleanInspectField(s string) string {
	v := strings.TrimSpace(s)
	if v == "<no value>" || v == "null" {
		return ""
	}
	return v
}

func splitTaggedFields(line, prefix string) ([]string, bool) {
	if strings.HasPrefix(line, prefix+"|") {
		return strings.Split(strings.TrimPrefix(line, prefix+"|"), "|"), true
	}
	if strings.HasPrefix(line, prefix+"\t") {
		return strings.Split(strings.TrimPrefix(line, prefix+"\t"), "\t"), true
	}
	return nil, false
}

func fallbackImageFromTagsOrDigests(repoTags, repoDigests []string) string {
	for _, tag := range repoTags {
		t := strings.TrimSpace(tag)
		if t != "" && !strings.Contains(t, "<none>") && !isRawDockerImageRef(t) {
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

func parseDockerLines(raw string) ([]models.DockerContainerItem, bool) {
	type containerMeta struct {
		configImage    string
		imageID        string
		composeDir     string
		composeService string
	}
	type imgMeta struct {
		created     string
		repoDigests []string
		repoTags    []string
	}
	type tagMeta struct {
		imageID string
		created string
	}

	out := make([]models.DockerContainerItem, 0)
	metaByID := make(map[string]containerMeta)
	imgByID := make(map[string]imgMeta)
	tagByRef := make(map[string]tagMeta)
	available := false
	explicitUnavailable := false

	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(t)
		if trimmed == "" {
			continue
		}
		if trimmed == "__DOCKER_AVAILABLE=1__" {
			available = true
			continue
		}
		if trimmed == "__DOCKER_AVAILABLE=0__" {
			available = false
			explicitUnavailable = true
			continue
		}
		if fields, ok := splitTaggedFields(t, "__DOCKER_META__"); ok {
			if len(fields) >= 3 {
				cid := cleanInspectField(fields[0])
				if len(cid) > 12 {
					cid = cid[:12]
				}
				var cDir, cSvc string
				if len(fields) >= 4 {
					cDir = cleanInspectField(fields[3])
				}
				if len(fields) >= 5 {
					cSvc = cleanInspectField(fields[4])
				}
				if cid != "" {
					metaByID[cid] = containerMeta{
						configImage:    cleanInspectField(fields[1]),
						imageID:        cleanInspectField(fields[2]),
						composeDir:     cDir,
						composeService: cSvc,
					}
				}
			}
			continue
		}
		if fields, ok := splitTaggedFields(t, "__DOCKER_IMG__"); ok {
			if len(fields) >= 2 {
				imgID := cleanInspectField(fields[0])
				created := cleanInspectField(fields[1])
				var digests []string
				if len(fields) >= 3 {
					if dRaw := cleanInspectField(fields[2]); dRaw != "" {
						_ = json.Unmarshal([]byte(dRaw), &digests)
					}
				}
				var tags []string
				if len(fields) >= 4 {
					if tRaw := cleanInspectField(fields[3]); tRaw != "" {
						_ = json.Unmarshal([]byte(tRaw), &tags)
					}
				}
				if imgID != "" {
					imgByID[imgID] = imgMeta{created: created, repoDigests: digests, repoTags: tags}
				}
			}
			continue
		}
		if fields, ok := splitTaggedFields(t, "__DOCKER_TAG__"); ok {
			if len(fields) >= 3 {
				ref := cleanInspectField(fields[0])
				tid := cleanInspectField(fields[1])
				created := cleanInspectField(fields[2])
				if ref != "" && tid != "" {
					tagByRef[ref] = tagMeta{imageID: tid, created: created}
				}
			}
			continue
		}

		parts := strings.Split(t, "\t")
		if len(parts) < 5 {
			continue
		}
		id := strings.TrimSpace(parts[0])
		if id == "" || !dockerContainerIDPattern.MatchString(id) {
			continue
		}
		if !explicitUnavailable {
			available = true
		}
		if len(id) > 12 {
			id = id[:12]
		}
		var ports string
		if len(parts) >= 6 {
			ports = strings.TrimSpace(parts[5])
		}
		out = append(out, models.DockerContainerItem{
			ID:     id,
			Name:   strings.TrimSpace(parts[1]),
			Image:  strings.TrimSpace(parts[2]),
			State:  strings.ToLower(strings.TrimSpace(parts[3])),
			Status: strings.TrimSpace(parts[4]),
			Ports:  ports,
		})
	}

	for i := range out {
		rawPsImage := out[i].Image
		psWasRaw := isRawDockerImageRef(rawPsImage)
		if m, ok := metaByID[out[i].ID]; ok {
			out[i].ImageID = m.imageID
			out[i].ComposeDir = m.composeDir
			out[i].ComposeService = m.composeService
			if m.configImage != "" && !isRawDockerImageRef(m.configImage) && (psWasRaw || out[i].Image == "") {
				out[i].Image = m.configImage
			}
			if psWasRaw {
				out[i].ImageStale = true
			}
		}
		if im, ok := imgByID[out[i].ImageID]; ok {
			out[i].ImageCreated = im.created
			out[i].RepoDigests = im.repoDigests
			if isRawDockerImageRef(out[i].Image) || out[i].Image == "" {
				if fb := fallbackImageFromTagsOrDigests(im.repoTags, im.repoDigests); fb != "" {
					out[i].Image = fb
				}
			}
		}
		if tm, ok := tagByRef[out[i].Image]; ok && out[i].ImageID != "" && tm.imageID != "" && tm.imageID != out[i].ImageID {
			out[i].ImageStale = true
		}
	}
	return out, available
}

func validateContainerID(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if !dockerContainerIDPattern.MatchString(clean) {
		return "", errors.New("容器标识无效")
	}
	return clean, nil
}

// OpsKillProcess sends SIGTERM (or SIGKILL when force=true) to pid > 1 on sessionID.
func (m *Manager) OpsKillProcess(ctx context.Context, sessionID string, pid int, force bool) error {
	start := time.Now()
	if pid <= 1 {
		return codedErr(diag.ErrSSHOps, diagDomainOps, "kill.args", start, errors.New("禁止终止 PID <= 1 的进程"))
	}
	cli, execCtx, cancel, err := m.sessionSSHClientForOps(ctx, sessionID, opsActionTimeout)
	if err != nil {
		return codedErr(diag.ErrSSHOps, diagDomainOps, "kill.session", start, err)
	}
	defer cancel()

	sig := "TERM"
	if force {
		sig = "KILL"
	}
	cmd := fmt.Sprintf("kill -%s %d", sig, pid)
	out, runErr := runSSHExec(execCtx, cli, cmd, opsActionTimeout, true)
	if runErr != nil {
		return codedErr(diag.ErrSSHOps, diagDomainOps, "kill.exec", start, formatExecError("终止进程失败", out, runErr, 256))
	}
	diagInfo(diagDomainOps, "kill.ok", start, diagDetailf("pid=%d sig=%s", pid, sig))
	return nil
}

// OpsDockerAction runs start/stop/restart against a validated Docker container on sessionID.
func (m *Manager) OpsDockerAction(ctx context.Context, sessionID, containerID, action string) error {
	start := time.Now()
	cid, err := validateContainerID(containerID)
	if err != nil {
		return codedErr(diag.ErrRPCArgs, diagDomainOps, "docker.args", start, err)
	}
	act := strings.ToLower(strings.TrimSpace(action))
	if act != "start" && act != "stop" && act != "restart" {
		return codedErr(diag.ErrRPCArgs, diagDomainOps, "docker.args", start, fmt.Errorf("不支持的容器操作: %s", action))
	}
	cli, execCtx, cancel, err := m.sessionSSHClientForOps(ctx, sessionID, 25*time.Second)
	if err != nil {
		return codedErr(diag.ErrSSHOps, diagDomainOps, "docker.session", start, err)
	}
	defer cancel()

	cmd := fmt.Sprintf("docker %s -- '%s'", act, cid)
	out, runErr := runSSHExec(execCtx, cli, cmd, 25*time.Second, true)
	if runErr != nil {
		return codedErr(diag.ErrSSHOps, diagDomainOps, "docker.exec", start, formatExecError("容器操作失败", out, runErr, 256))
	}
	diagInfo(diagDomainOps, "docker.action", start, diagDetailf("action=%s id=%s", act, cid))
	return nil
}

// OpsDockerLogs fetches the latest tail lines ([10..500], default 120, capped at 64 KiB UTF-8 safe).
func (m *Manager) OpsDockerLogs(ctx context.Context, sessionID, containerID string, tail int) (string, error) {
	start := time.Now()
	cid, err := validateContainerID(containerID)
	if err != nil {
		return "", codedErr(diag.ErrRPCArgs, diagDomainOps, "docker.logs.args", start, err)
	}
	if tail <= 0 {
		tail = defaultDockerTail
	} else if tail < minDockerTail {
		tail = minDockerTail
	} else if tail > maxDockerTail {
		tail = maxDockerTail
	}
	cli, execCtx, cancel, err := m.sessionSSHClientForOps(ctx, sessionID, opsActionTimeout)
	if err != nil {
		return "", codedErr(diag.ErrSSHOps, diagDomainOps, "docker.logs.session", start, err)
	}
	defer cancel()

	cmd := fmt.Sprintf("docker logs --tail %d -- '%s' 2>&1", tail, cid)
	out, runErr := runSSHExec(execCtx, cli, cmd, opsActionTimeout, true)
	if runErr != nil && len(out) == 0 {
		return "", codedErr(diag.ErrSSHOps, diagDomainOps, "docker.logs.exec", start, runErr)
	}
	logs := tailUTF8Safe(string(out), maxDockerLogBytes)
	diagInfo(diagDomainOps, "docker.logs", start, diagDetailf("id=%s tail=%d bytes=%d", cid, tail, len(logs)))
	return logs, nil
}

func (m *Manager) cacheSessionContainers(sessionID string, containers []models.DockerContainerItem) {
	sess := m.getSession(strings.TrimSpace(sessionID))
	if sess == nil {
		return
	}
	seen := make(map[string]bool, len(containers))
	names := make([]string, 0, len(containers))
	hints := make([]models.ContainerHint, 0, len(containers))
	for _, c := range containers {
		state := strings.ToLower(strings.TrimSpace(c.State))
		image := strings.TrimSpace(c.Image)
		for _, part := range strings.Split(c.Name, ",") {
			n := strings.TrimPrefix(strings.TrimSpace(part), "/")
			if n != "" && dockerContainerIDPattern.MatchString(n) && !seen[n] {
				seen[n] = true
				names = append(names, n)
				hints = append(hints, models.ContainerHint{
					Name:  n,
					State: state,
					Image: image,
				})
			}
		}
	}
	sess.mu.Lock()
	if !sess.closed && !sess.userClosed {
		sess.cachedContainerNames = names
		sess.autoEnv.Containers = hints
	}
	sess.mu.Unlock()
}

// PeekCachedContainerNames returns a copy of the latest Docker container names
// observed by OpsInspect on sessionID without issuing any extra SSH command.
func (m *Manager) PeekCachedContainerNames(sessionID string) []string {
	sess := m.getSession(strings.TrimSpace(sessionID))
	if sess == nil {
		return nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if len(sess.cachedContainerNames) == 0 {
		return nil
	}
	out := make([]string, len(sess.cachedContainerNames))
	copy(out, sess.cachedContainerNames)
	return out
}
