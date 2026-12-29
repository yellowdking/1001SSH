package sshclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/autocomplete"
	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/ssh"
)

const (
	envProbeTimeout        = 6 * time.Second
	cwdProbeTimeout        = 5 * time.Second
	maxComposeProbeBytes   = 32768
	envMarkOS              = "__GSSH_OS__"
	envMarkBins            = "__GSSH_BINS__"
	envMarkContainers      = "__GSSH_CTRS__"
	envMarkImages          = "__GSSH_IMGS__"
	envMarkServices        = "__GSSH_SVCS__"
	envMarkTmux            = "__GSSH_TMUX__"
	envMarkPorts           = "__GSSH_PORTS__"
	envMarkProcs           = "__GSSH_PROCS__"
	envMarkEnvVars         = "__GSSH_ENV__"
	cwdMarkCompose         = "__GSSH_COMPOSE__"
	cwdMarkGitBranches     = "__GSSH_GIT__"
)

var composeFileNames = []string{
	"docker-compose.yml",
	"docker-compose.yaml",
	"compose.yml",
	"compose.yaml",
}

func (m *Manager) fireOnSessionConnected(sessionID, serverID string) {
	if m == nil || sessionID == "" {
		return
	}
	m.mu.RLock()
	fn := m.onSessionConnected
	m.mu.RUnlock()
	if fn != nil {
		go fn(sessionID, serverID)
	}
}

func (m *Manager) notifyCWDDiscovered(sessionID, serverID, dir string, entries []models.SFTPFileEntry) {
	if m == nil || sessionID == "" || dir == "" {
		return
	}
	cp := cloneDirEntries(entries)
	m.ProbeCWDContextAsync(sessionID, dir, cp)

	m.mu.RLock()
	fn := m.onCWDDiscovered
	m.mu.RUnlock()
	if fn != nil {
		go fn(sessionID, serverID, dir, cp)
	}
}

// GetSessionServerID returns the server ID associated with sessionID, or "" if unknown.
func (m *Manager) GetSessionServerID(sessionID string) string {
	s := m.getSession(strings.TrimSpace(sessionID))
	if s == nil {
		return ""
	}
	s.mu.Lock()
	srvID := s.info.ServerID
	s.mu.Unlock()
	return srvID
}

// ExecOnSession executes cmd on an active SSH session, streaming stdin directly from io.Reader
// without buffering into memory, and returns bounded combined stdout+stderr output.
func (m *Manager) ExecOnSession(
	ctx context.Context,
	sessionID, cmd string,
	stdin io.Reader,
	timeout time.Duration,
) ([]byte, error) {
	if m == nil {
		return nil, errors.New("SSH 管理器未初始化")
	}
	cli, execCtx, cleanup, err := m.sessionSSHClientForOps(ctx, sessionID, timeout)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	return runSSHExecReader(execCtx, cli, cmd, stdin, true)
}

func runSSHExecReader(
	execCtx context.Context,
	client *ssh.Client,
	cmd string,
	stdin io.Reader,
	combined bool,
) ([]byte, error) {
	if client == nil {
		return nil, errors.New("SSH 连接未就绪")
	}
	if execCtx == nil {
		execCtx = context.Background()
	}
	sshSess, err := newSessionWithContext(execCtx, client)
	if err != nil {
		return nil, err
	}

	buf := newBoundedBuffer(maxSSHExecOutputBytes, combined)
	sshSess.Stdout = buf
	if combined {
		sshSess.Stderr = buf
	}
	if stdin != nil {
		sshSess.Stdin = stdin
	}
	guard := newGuardedSSHSession(sshSess)

	type execResult struct {
		out []byte
		err error
	}
	resCh := make(chan execResult, 1)
	go func() {
		defer func() { _ = guard.Close() }()
		if startErr := guard.Start(cmd); startErr != nil {
			resCh <- execResult{out: buf.Bytes(), err: startErr}
			return
		}
		waitErr := sshSess.Wait()
		resCh <- execResult{out: buf.Bytes(), err: waitErr}
	}()

	select {
	case res := <-resCh:
		if res.err != nil && execCtx.Err() != nil {
			return res.out, execCtx.Err()
		}
		return res.out, res.err
	case <-execCtx.Done():
		guard.Abort()
		return buf.Bytes(), execCtx.Err()
	}
}

func cloneStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func cloneContainerHints(src []models.ContainerHint) []models.ContainerHint {
	if len(src) == 0 {
		return nil
	}
	out := make([]models.ContainerHint, len(src))
	copy(out, src)
	return out
}

// GetSessionAutocompleteEnv returns a thread-safe snapshot of the session's live remote
// environment hints, falling back to cached OpsInspect container names when needed.
func (m *Manager) GetSessionAutocompleteEnv(sessionID string) models.SessionAutocompleteEnv {
	s := m.getSession(strings.TrimSpace(sessionID))
	if s == nil {
		return models.SessionAutocompleteEnv{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	env := models.SessionAutocompleteEnv{
		PathBins:        cloneStrings(s.autoEnv.PathBins),
		Containers:      cloneContainerHints(s.autoEnv.Containers),
		Images:          cloneStrings(s.autoEnv.Images),
		Services:        cloneStrings(s.autoEnv.Services),
		TmuxSessions:    cloneStrings(s.autoEnv.TmuxSessions),
		ListenPorts:     cloneStrings(s.autoEnv.ListenPorts),
		Processes:       cloneStrings(s.autoEnv.Processes),
		EnvVars:         cloneStrings(s.autoEnv.EnvVars),
		ComposeServices: cloneStrings(s.autoEnv.ComposeServices),
		GitBranches:     cloneStrings(s.autoEnv.GitBranches),
	}
	if len(env.Containers) == 0 && len(s.cachedContainerNames) > 0 {
		env.Containers = make([]models.ContainerHint, 0, len(s.cachedContainerNames))
		for _, n := range s.cachedContainerNames {
			if n != "" {
				env.Containers = append(env.Containers, models.ContainerHint{Name: n})
			}
		}
	}
	return env
}

func buildSessionEnvProbeScript() string {
	body := strings.Join([]string{
		"echo '" + envMarkOS + "'",
		"(uname -s 2>/dev/null || true; [ -f /etc/synoinfo.conf ] && echo '__SYNO__'; for f in /etc/os-release /usr/lib/os-release; do [ -r \"$f\" ] && grep -E '^(ID|ID_LIKE)=' \"$f\" 2>/dev/null && break; done) || true",
		"echo '" + envMarkBins + "'",
		"(IFS=:; for d in $PATH; do [ -d \"$d\" ] && ls -1 \"$d\" 2>/dev/null; done | sort -u | head -n 400) || true",
		"echo '" + envMarkContainers + "'",
		"(command -v docker >/dev/null 2>&1 && docker ps -a --format '{{.Names}}\t{{.State}}\t{{.Image}}' 2>/dev/null | head -n 80) || true",
		"echo '" + envMarkImages + "'",
		"(command -v docker >/dev/null 2>&1 && docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -v '<none>' | head -n 80) || true",
		"echo '" + envMarkServices + "'",
		"(command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null | awk '{print $1}' | sed 's/\\.service$//' | head -n 150) || true",
		"echo '" + envMarkTmux + "'",
		"(command -v tmux >/dev/null 2>&1 && tmux ls -F '#S' 2>/dev/null | head -n 40) || true",
		"echo '" + envMarkPorts + "'",
		"(command -v ss >/dev/null 2>&1 && ss -tulpnH 2>/dev/null | awk '{print $5}' | awk -F: '{print $NF}' | grep -E '^[0-9]+$' | sort -nu | head -n 60) || true",
		"echo '" + envMarkProcs + "'",
		"(ps -eo comm= 2>/dev/null | sort -u | head -n 80) || true",
		"echo '" + envMarkEnvVars + "'",
		"(env 2>/dev/null | cut -d= -f1 | grep -E '^[A-Za-z_][A-Za-z0-9_]*$' | sort -u | head -n 120) || true",
	}, "\n")
	return "sh -c " + shellQuote(body)
}

// ProbeSessionEnvAsync launches a single non-blocking read-only POSIX environment probe
// on sessionID to populate $PATH binaries, Docker containers/images, systemd services,
// tmux sessions, listening ports, processes, and environment variable names.
func (m *Manager) ProbeSessionEnvAsync(sessionID string) {
	if m == nil {
		return
	}
	sid := strings.TrimSpace(sessionID)
	s := m.getSession(sid)
	if s == nil {
		return
	}
	s.mu.Lock()
	canProbe := !s.closed && !s.userClosed && s.dialRes != nil && s.dialRes.Client != nil
	if !canProbe || !s.envProbeInFlight.CompareAndSwap(false, true) {
		s.mu.Unlock()
		return
	}
	cli := s.dialRes.Client
	serverID := s.info.ServerID
	s.bgWg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.bgWg.Done()
		defer s.envProbeInFlight.Store(false)

		probeCtx, cancel := m.sessionExecContext(sid, envProbeTimeout)
		defer cancel()

		out, err := runSSHExec(probeCtx, cli, buildSessionEnvProbeScript(), envProbeTimeout, false)
		if err != nil && len(out) == 0 {
			return
		}
		rawOut := string(out)
		if detectedOS := parseDetectedOSFromProbeOutput(rawOut); detectedOS != "" && serverID != "" {
			m.RecordDetectedOS(serverID, detectedOS)
		}
		parsed := parseSessionEnvProbeOutput(rawOut)

		s.mu.Lock()
		if !s.closed && !s.userClosed {
			s.autoEnv.PathBins = parsed.PathBins
			if len(parsed.Containers) > 0 || len(s.autoEnv.Containers) == 0 {
				s.autoEnv.Containers = parsed.Containers
			}
			if len(parsed.Containers) > 0 && len(s.cachedContainerNames) == 0 {
				names := make([]string, 0, len(parsed.Containers))
				for _, c := range parsed.Containers {
					names = append(names, c.Name)
				}
				s.cachedContainerNames = names
			}
			s.autoEnv.Images = parsed.Images
			s.autoEnv.Services = parsed.Services
			s.autoEnv.TmuxSessions = parsed.TmuxSessions
			s.autoEnv.ListenPorts = parsed.ListenPorts
			s.autoEnv.Processes = parsed.Processes
			s.autoEnv.EnvVars = parsed.EnvVars
			s.envProbedAt = time.Now()
		}
		s.mu.Unlock()
	}()
}

func isSafeToken(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f || c == ';' || c == '|' || c == '&' || c == '`' || c == '$' || c == '\'' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func isEnvVarKey(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
		} else if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// SuggestCommandCompletions gathers session CWD/dir cache, environment probes,
// history, shortcuts, and known server hosts to build unified command completions
// shared across desktop and mobile engines.
func (m *Manager) SuggestCommandCompletions(sessionID, serverID, input string) []models.CompletionItem {
	if m == nil || m.store == nil {
		return []models.CompletionItem{}
	}
	settings := m.store.GetSettings()
	if !settings.AutocompleteEnabled {
		return []models.CompletionItem{}
	}

	var cwd, homeDir string
	var cwdEntries, targetEntries []models.SFTPFileEntry
	var containerNames []string
	var env models.SessionAutocompleteEnv
	if sessionID != "" {
		cwd = m.GetSessionCWD(sessionID)
		homeDir = m.GetSessionHomeDir(sessionID)
		cwdEntries = m.PeekCachedDirEntries(sessionID, cwd)
		containerNames = m.PeekCachedContainerNames(sessionID)
		env = m.GetSessionAutocompleteEnv(sessionID)
	}
	parsed := autocomplete.ParseLine(input, cwd, homeDir)
	if sessionID != "" && parsed.PathActive {
		if parsed.TargetDir == cwd {
			if len(cwdEntries) == 0 {
				cwdEntries = m.WaitCachedDirEntries(sessionID, cwd, 180*time.Millisecond)
			}
			targetEntries = cwdEntries
		} else {
			targetEntries = m.WaitCachedDirEntries(sessionID, parsed.TargetDir, 180*time.Millisecond)
		}
	}

	var history []models.CommandRecord
	if settings.AutocompleteFromHistory {
		history = m.store.ListHistory(serverID, 150)
		if serverID != "" && len(history) < 200 {
			for _, rec := range m.store.ListHistory("", 200) {
				if rec.ServerID == serverID {
					continue
				}
				history = append(history, rec)
				if len(history) >= 200 {
					break
				}
			}
		}
	}

	servers := m.store.ListServers()
	serverHosts := make([]string, 0, len(servers)*2)
	seenHosts := make(map[string]bool, len(servers)*2)
	addHost := func(raw string) {
		val := strings.TrimSpace(raw)
		if val == "" {
			return
		}
		key := strings.ToLower(val)
		if !seenHosts[key] {
			seenHosts[key] = true
			serverHosts = append(serverHosts, val)
		}
	}
	for _, srv := range servers {
		addHost(srv.Host)
		name := strings.TrimSpace(srv.Name)
		if name != "" && !strings.ContainsAny(name, " \t\r\n") {
			addHost(name)
		}
	}

	items := autocomplete.SuggestWithContext(autocomplete.SuggestRequest{
		Input:          input,
		CWD:            cwd,
		HomeDir:        homeDir,
		ServerID:       serverID,
		Parsed:         &parsed,
		CWDEntries:     cwdEntries,
		TargetEntries:  targetEntries,
		ContainerNames: containerNames,
		Env:            env,
		Shortcuts:      m.store.ListShortcuts(),
		ServerHosts:    serverHosts,
		History:        history,
		IncludeHistory: settings.AutocompleteFromHistory,
		Limit:          8,
	})
	if items == nil {
		return []models.CompletionItem{}
	}
	return items
}

type osCacheEntry struct {
	OSID string `json:"osId"`
	Sig  string `json:"sig"`
}

func serverViewTargetSignature(srv models.ServerView) string {
	return fmt.Sprintf("%s:%d|%s|%s|%s|%s:%d",
		strings.TrimSpace(srv.Host), srv.Port,
		strings.TrimSpace(srv.Username),
		string(srv.JumpHost.Mode),
		strings.TrimSpace(srv.JumpHost.ServerID),
		strings.TrimSpace(srv.JumpHost.Host), srv.JumpHost.Port,
	)
}

func normalizeDetectedOS(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.Trim(s, `"'`)
	switch s {
	case "ubuntu":
		return "ubuntu"
	case "debian":
		return "debian"
	case "centos":
		return "centos"
	case "rocky", "rockylinux":
		return "rocky"
	case "alma", "almalinux":
		return "alma"
	case "alpine":
		return "alpine"
	case "fedora":
		return "fedora"
	case "arch", "archlinux":
		return "arch"
	case "openwrt":
		return "openwrt"
	case "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "suse":
		return "opensuse"
	case "kali":
		return "kali"
	case "raspbian":
		return "raspbian"
	case "synology":
		return "synology"
	case "macos", "darwin":
		return "macos"
	case "freebsd":
		return "freebsd"
	case "openbsd":
		return "openbsd"
	case "windows":
		return "windows"
	case "linux":
		return "linux"
	default:
		return ""
	}
}

func parseDetectedOSFromProbeOutput(raw string) string {
	var inOS bool
	var uname string
	var isSyno bool
	var osReleaseID string
	for _, rawLine := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" {
			continue
		}
		if line == envMarkOS {
			inOS = true
			continue
		}
		if strings.HasPrefix(line, "__GSSH_") && strings.HasSuffix(line, "__") {
			if inOS {
				break
			}
			continue
		}
		if !inOS {
			continue
		}
		if line == "__SYNO__" {
			isSyno = true
			continue
		}
		if strings.HasPrefix(line, "ID=") {
			osReleaseID = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "ID=")), `"'`)
			continue
		}
		if strings.HasPrefix(line, "ID_LIKE=") {
			continue
		}
		if uname == "" {
			uname = line
		}
	}
	if isSyno {
		return "synology"
	}
	if id := normalizeDetectedOS(osReleaseID); id != "" {
		return id
	}
	uLower := strings.ToLower(uname)
	switch {
	case strings.HasPrefix(uLower, "darwin"):
		return "macos"
	case strings.HasPrefix(uLower, "freebsd"):
		return "freebsd"
	case strings.HasPrefix(uLower, "openbsd"):
		return "openbsd"
	case strings.HasPrefix(uLower, "mingw"), strings.HasPrefix(uLower, "msys"), strings.HasPrefix(uLower, "cygwin"), strings.HasPrefix(uLower, "windows"):
		return "windows"
	case uLower == "linux":
		return "linux"
	default:
		return ""
	}
}

func (m *Manager) osCacheFilePath() string {
	if m == nil || m.knownHostsPathFn == nil {
		return ""
	}
	kh := strings.TrimSpace(m.knownHostsPathFn())
	if kh == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(kh), "os_cache.json")
}

func (m *Manager) loadOSCacheLocked() {
	if m.osCacheLoaded {
		return
	}
	m.osCacheLoaded = true
	if m.osCache == nil {
		m.osCache = make(map[string]osCacheEntry)
	}
	p := m.osCacheFilePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return
	}
	var disk map[string]osCacheEntry
	if json.Unmarshal(raw, &disk) == nil {
		for k, v := range disk {
			if norm := normalizeDetectedOS(v.OSID); norm != "" && v.Sig != "" {
				m.osCache[k] = osCacheEntry{OSID: norm, Sig: v.Sig}
			}
		}
	}
}

func (m *Manager) saveOSCacheSnapshot(snapshot map[string]osCacheEntry) {
	p := m.osCacheFilePath()
	if p == "" {
		return
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return
	}
	dir := filepath.Dir(p)
	_ = os.MkdirAll(dir, 0o700)
	tmp, err := os.CreateTemp(dir, ".os_cache-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	if _, wErr := tmp.Write(raw); wErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if cErr := tmp.Close(); cErr != nil {
		_ = os.Remove(tmpPath)
		return
	}
	if rErr := os.Rename(tmpPath, p); rErr != nil {
		_ = os.Remove(tmpPath)
	}
}

// ClearOSCacheMemory clears in-memory OS detection results (called on vault lock / close).
func (m *Manager) ClearOSCacheMemory() {
	if m == nil {
		return
	}
	m.osCacheMu.Lock()
	m.osCache = nil
	m.osCacheLoaded = false
	m.osCacheMu.Unlock()
}

// AttachDetectedOS merges valid local-only cached OS IDs onto read-only ServerViews.
func (m *Manager) AttachDetectedOS(servers []models.ServerView) {
	if m == nil || len(servers) == 0 {
		return
	}
	m.osCacheMu.Lock()
	m.loadOSCacheLocked()
	for i := range servers {
		if entry, ok := m.osCache[servers[i].ID]; ok && entry.OSID != "" && entry.Sig == serverViewTargetSignature(servers[i]) {
			servers[i].DetectedOS = entry.OSID
		}
	}
	m.osCacheMu.Unlock()
}

// RecordDetectedOS stores a normalized OS ID locally (bound to target signature) and emits host:os on change.
func (m *Manager) RecordDetectedOS(serverID, osID string) {
	if m == nil || m.store == nil {
		return
	}
	sid := strings.TrimSpace(serverID)
	norm := normalizeDetectedOS(osID)
	if sid == "" || norm == "" {
		return
	}
	var targetSig string
	for _, srv := range m.store.ListServers() {
		if srv.ID == sid {
			targetSig = serverViewTargetSignature(srv)
			break
		}
	}
	if targetSig == "" {
		return
	}

	m.osCacheMu.Lock()
	m.loadOSCacheLocked()
	if prev, ok := m.osCache[sid]; ok && prev.OSID == norm && prev.Sig == targetSig {
		m.osCacheMu.Unlock()
		return
	}
	m.osCache[sid] = osCacheEntry{OSID: norm, Sig: targetSig}
	snap := make(map[string]osCacheEntry, len(m.osCache))
	for k, v := range m.osCache {
		snap[k] = v
	}
	m.osCacheMu.Unlock()

	m.saveOSCacheSnapshot(snap)
	m.emit("host:os", models.HostOSEvent{ServerID: sid, OSID: norm})
}

// DeleteDetectedOS removes a deleted server's local OS cache entry.
func (m *Manager) DeleteDetectedOS(serverID string) {
	if m == nil {
		return
	}
	sid := strings.TrimSpace(serverID)
	if sid == "" {
		return
	}
	m.osCacheMu.Lock()
	m.loadOSCacheLocked()
	if _, ok := m.osCache[sid]; !ok {
		m.osCacheMu.Unlock()
		return
	}
	delete(m.osCache, sid)
	snap := make(map[string]osCacheEntry, len(m.osCache))
	for k, v := range m.osCache {
		snap[k] = v
	}
	m.osCacheMu.Unlock()
	m.saveOSCacheSnapshot(snap)
}

func parseSessionEnvProbeOutput(raw string) models.SessionAutocompleteEnv {
	var env models.SessionAutocompleteEnv
	var section string

	seenBins := make(map[string]bool)
	seenCtrs := make(map[string]bool)
	seenImgs := make(map[string]bool)
	seenSvcs := make(map[string]bool)
	seenTmux := make(map[string]bool)
	seenPorts := make(map[string]bool)
	seenProcs := make(map[string]bool)
	seenVars := make(map[string]bool)

	for _, rawLine := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		switch trimmed {
		case envMarkOS, envMarkBins, envMarkContainers, envMarkImages, envMarkServices,
			envMarkTmux, envMarkPorts, envMarkProcs, envMarkEnvVars:
			section = trimmed
			continue
		}
		if trimmed == "" {
			continue
		}

		switch section {
		case envMarkBins:
			if len(env.PathBins) < 400 && isSafeToken(trimmed, 80) && trimmed != "." && trimmed != ".." && !strings.Contains(trimmed, "/") && !seenBins[trimmed] {
				seenBins[trimmed] = true
				env.PathBins = append(env.PathBins, trimmed)
			}
		case envMarkContainers:
			if len(env.Containers) >= 80 {
				continue
			}
			parts := strings.Split(line, "\t")
			rawName := strings.TrimSpace(parts[0])
			var state, image string
			if len(parts) >= 2 {
				state = strings.ToLower(strings.TrimSpace(parts[1]))
			}
			if len(parts) >= 3 {
				image = strings.TrimSpace(parts[2])
			}
			for _, part := range strings.Split(rawName, ",") {
				n := strings.TrimPrefix(strings.TrimSpace(part), "/")
				if n != "" && dockerContainerIDPattern.MatchString(n) && !seenCtrs[n] {
					seenCtrs[n] = true
					env.Containers = append(env.Containers, models.ContainerHint{
						Name:  n,
						State: state,
						Image: image,
					})
				}
			}
		case envMarkImages:
			if len(env.Images) < 80 && !strings.Contains(trimmed, "<none>") && isSafeToken(trimmed, 160) && !seenImgs[trimmed] {
				seenImgs[trimmed] = true
				env.Images = append(env.Images, trimmed)
			}
		case envMarkServices:
			svc := strings.TrimSuffix(trimmed, ".service")
			if len(env.Services) < 150 && svc != "" && !strings.HasSuffix(svc, "@") && isSafeToken(svc, 120) && !seenSvcs[svc] {
				seenSvcs[svc] = true
				env.Services = append(env.Services, svc)
			}
		case envMarkTmux:
			if len(env.TmuxSessions) < 40 && isSafeToken(trimmed, 80) && !seenTmux[trimmed] {
				seenTmux[trimmed] = true
				env.TmuxSessions = append(env.TmuxSessions, trimmed)
			}
		case envMarkPorts:
			if len(env.ListenPorts) < 60 && isASCIIDigits(trimmed) && !seenPorts[trimmed] {
				seenPorts[trimmed] = true
				env.ListenPorts = append(env.ListenPorts, trimmed)
			}
		case envMarkProcs:
			if len(env.Processes) < 80 && isSafeToken(trimmed, 64) && !strings.HasPrefix(trimmed, "[") && !seenProcs[trimmed] {
				seenProcs[trimmed] = true
				env.Processes = append(env.Processes, trimmed)
			}
		case envMarkEnvVars:
			// Enforce KEYS ONLY: cut anything from '=' onward just in case, then validate identifier syntax.
			key := trimmed
			if eq := strings.IndexByte(key, '='); eq >= 0 {
				key = key[:eq]
			}
			if len(env.EnvVars) < 120 && isEnvVarKey(key) && !seenVars[key] {
				seenVars[key] = true
				env.EnvVars = append(env.EnvVars, key)
			}
		}
	}
	return env
}

func detectCWDContextMarkers(entries []models.SFTPFileEntry) (composeFile string, hasGit bool) {
	byLower := make(map[string]models.SFTPFileEntry, len(entries))
	for _, e := range entries {
		lo := strings.ToLower(e.Name)
		if lo == ".git" {
			hasGit = true
		}
		if !e.IsDir {
			byLower[lo] = e
		}
	}
	for _, cand := range composeFileNames {
		if e, ok := byLower[cand]; ok {
			composeFile = e.Name
			break
		}
	}
	return composeFile, hasGit
}

// ProbeCWDContextAsync inspects entries in dir for docker-compose / .git markers, clearing
// stale ComposeServices / GitBranches immediately when absent and asynchronously probing
// compose service names and git branches when present.
func (m *Manager) ProbeCWDContextAsync(sessionID, dir string, entries []models.SFTPFileEntry) {
	if m == nil {
		return
	}
	sid := strings.TrimSpace(sessionID)
	cleanDir := cleanAbsPath(dir)
	s := m.getSession(sid)
	if s == nil {
		return
	}

	composeName, hasGit := detectCWDContextMarkers(entries)

	s.mu.Lock()
	if s.closed || s.userClosed {
		s.mu.Unlock()
		return
	}
	if composeName == "" {
		s.autoEnv.ComposeServices = nil
	}
	if !hasGit {
		s.autoEnv.GitBranches = nil
	}
	s.cwdProbeDir = cleanDir
	if composeName == "" && !hasGit {
		s.mu.Unlock()
		return
	}
	var cli *ssh.Client
	if s.dialRes != nil {
		cli = s.dialRes.Client
	}
	sc := s.sftpClient
	canRun := cli != nil || (composeName != "" && sc != nil)
	if canRun {
		s.bgWg.Add(1)
	}
	s.mu.Unlock()

	if !canRun {
		return
	}

	go func() {
		defer s.bgWg.Done()

		var composeSvcs []string
		var gitBranches []string

		if cli != nil {
			var scriptParts []string
			if composeName != "" {
				fullCompose := path.Join(cleanDir, composeName)
				scriptParts = append(scriptParts,
					"echo '"+cwdMarkCompose+"'",
					fmt.Sprintf("head -c %d -- %s 2>/dev/null || true", maxComposeProbeBytes, shellQuote(fullCompose)),
				)
			}
			if hasGit {
				scriptParts = append(scriptParts,
					"echo '"+cwdMarkGitBranches+"'",
					fmt.Sprintf("(command -v git >/dev/null 2>&1 && git -C %s for-each-ref --format='%%(refname:short)' refs/heads refs/remotes 2>/dev/null | head -n 60) || true", shellQuote(cleanDir)),
				)
			}
			cmd := "sh -c " + shellQuote(strings.Join(scriptParts, "\n"))
			probeCtx, cancel := m.sessionExecContext(sid, cwdProbeTimeout)
			out, err := runSSHExec(probeCtx, cli, cmd, cwdProbeTimeout, false)
			cancel()
			if err == nil || len(out) > 0 {
				composeRaw, gitRaw := splitCWDProbeOutput(string(out))
				if composeName != "" && composeRaw != "" {
					composeSvcs = parseComposeServiceNames(composeRaw)
				}
				if hasGit && gitRaw != "" {
					gitBranches = parseGitRefLines(gitRaw)
				}
			}
		} else if composeName != "" && sc != nil {
			if f, err := sc.Open(path.Join(cleanDir, composeName)); err == nil {
				raw, rErr := io.ReadAll(io.LimitReader(f, maxComposeProbeBytes))
				_ = f.Close()
				if rErr == nil && len(raw) > 0 {
					composeSvcs = parseComposeServiceNames(string(raw))
				}
			}
		}

		s.mu.Lock()
		if !s.closed && !s.userClosed && s.cwdProbeDir == cleanDir {
			if composeName != "" {
				s.autoEnv.ComposeServices = composeSvcs
			} else {
				s.autoEnv.ComposeServices = nil
			}
			if hasGit {
				s.autoEnv.GitBranches = gitBranches
			} else {
				s.autoEnv.GitBranches = nil
			}
		}
		s.mu.Unlock()
	}()
}

func splitCWDProbeOutput(raw string) (composeRaw, gitRaw string) {
	var composeLines, gitLines []string
	section := ""
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == cwdMarkCompose {
			section = cwdMarkCompose
			continue
		}
		if trimmed == cwdMarkGitBranches {
			section = cwdMarkGitBranches
			continue
		}
		switch section {
		case cwdMarkCompose:
			composeLines = append(composeLines, line)
		case cwdMarkGitBranches:
			gitLines = append(gitLines, line)
		}
	}
	return strings.Join(composeLines, "\n"), strings.Join(gitLines, "\n")
}

// parseComposeServiceNames extracts top-level `services:` child keys from a Docker Compose YAML document.
func parseComposeServiceNames(yamlText string) []string {
	var (
		out           []string
		seen          = make(map[string]bool)
		inServices    = false
		servicesInd   = -1
		serviceKeyInd = -1
	)
	for _, rawLine := range strings.Split(strings.ReplaceAll(yamlText, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" || trimmed == "..." {
			inServices = false
			servicesInd = -1
			serviceKeyInd = -1
			continue
		}
		indent := countLeadingIndent(line)
		content := line[indent:]
		if idx := indexYAMLComment(content); idx >= 0 {
			content = strings.TrimSpace(content[:idx])
		} else {
			content = strings.TrimSpace(content)
		}
		if content == "" {
			continue
		}

		if !inServices {
			if indent == 0 && (content == "services:" || strings.HasPrefix(content, "services:")) {
				rest := strings.TrimSpace(strings.TrimPrefix(content, "services:"))
				if rest == "" {
					inServices = true
					servicesInd = 0
					serviceKeyInd = -1
				}
			}
			continue
		}

		if indent <= servicesInd {
			inServices = false
			continue
		}
		if strings.HasPrefix(content, "-") {
			continue
		}
		colon := strings.IndexByte(content, ':')
		if colon <= 0 {
			continue
		}
		if serviceKeyInd < 0 {
			serviceKeyInd = indent
		}
		if indent != serviceKeyInd {
			continue
		}
		key := strings.Trim(strings.TrimSpace(content[:colon]), `"'`)
		if key == "" || strings.HasPrefix(key, "<<") {
			continue
		}
		if isComposeServiceIdent(key) && !seen[key] && len(out) < 80 {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func countLeadingIndent(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ':
			n++
		case '\t':
			n += 2
		default:
			return n
		}
	}
	return n
}

func indexYAMLComment(s string) int {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			if c == q {
				q = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			q = c
			continue
		}
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return i
		}
	}
	return -1
}

func isComposeServiceIdent(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func parseGitRefLines(raw string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		ref := strings.TrimSpace(line)
		if ref == "" || ref == "HEAD" || strings.HasSuffix(ref, "/HEAD") || ref == "origin" {
			continue
		}
		if !isSafeToken(ref, 128) || seen[ref] {
			continue
		}
		seen[ref] = true
		out = append(out, ref)
		if len(out) >= 60 {
			break
		}
	}
	return out
}
