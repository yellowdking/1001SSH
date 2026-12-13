package dockerproxy

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
)

var (
	postUpdateInspectDelay = 1500 * time.Millisecond

	pgCollationNamedRe = regexp.MustCompile(`(?i)collation\s+"([^"]+)"\s+has\s+(?:a\s+)?version\s+mismatch`)
	pgCollationDBRe    = regexp.MustCompile(`(?i)database\s+"([^"]+)"\s+has\s+(?:a\s+)?collation\s+version\s+mismatch`)
)

// InspectPostUpdateHealth waits briefly for recreated containers to initialize and performs a
// strictly read-only `docker inspect` + `docker logs` check (never mutating any database or container).
// Returns a concise Chinese warning summary if any container failed to stay running or emitted
// PostgreSQL collation version mismatch warnings.
func InspectPostUpdateHealth(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	composeDirs []string,
	updatedImages []string,
) string {
	if exec == nil || (len(composeDirs) == 0 && len(updatedImages) == 0) {
		return ""
	}
	st, err := inspectServerDockerState(ctx, exec, sessionID)
	if err != nil || !st.available || len(st.containers) == 0 {
		return ""
	}

	targetDirs := make(map[string]bool, len(composeDirs))
	for _, d := range composeDirs {
		d = strings.TrimSpace(d)
		if d != "" {
			targetDirs[path.Clean(strings.ReplaceAll(d, "\\", "/"))] = true
		}
	}
	targetImgs := make(map[string]bool, len(updatedImages))
	for _, img := range updatedImages {
		if k := canonicalImageKey(img); k != "" {
			targetImgs[k] = true
		}
	}

	var targetIDs []string
	seenID := make(map[string]bool)
	for _, c := range st.containers {
		id := strings.TrimSpace(c.id)
		if id == "" || seenID[id] {
			continue
		}
		matched := false
		if cDir := strings.TrimSpace(c.composeDir); cDir != "" {
			if targetDirs[path.Clean(strings.ReplaceAll(cDir, "\\", "/"))] {
				matched = true
			}
		}
		if !matched && targetImgs[canonicalImageKey(c.configImage)] {
			matched = true
		}
		if matched {
			seenID[id] = true
			targetIDs = append(targetIDs, id)
		}
	}
	if len(targetIDs) == 0 {
		return ""
	}

	if postUpdateInspectDelay > 0 {
		timer := time.NewTimer(postUpdateInspectDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ""
		case <-timer.C:
		}
	}

	var sb strings.Builder
	sb.WriteString(`_hdk() {
  if docker "$@" 2>/dev/null; then return 0; fi
  if command -v sudo >/dev/null 2>&1; then sudo -n docker "$@" 2>/dev/null && return 0; fi
  return 1
}
`)
	for _, cid := range targetIDs {
		qCid := shellQuote(cid)
		sb.WriteString(fmt.Sprintf(
			`_st=$(_hdk inspect --format '{{.Id}}|{{.Name}}|{{.State.Status}}|{{.RestartCount}}' %s || true)`+"\n"+
				`[ -n "$_st" ] && printf '__GSSH_HSTATE__|%%s\n' "$_st"`+"\n"+
				`printf '__GSSH_HLOG_START__|%%s\n' %s`+"\n"+
				`_hdk logs --since 10m --tail 80 %s 2>&1 || true`+"\n"+
				`printf '\n__GSSH_HLOG_END__\n'`+"\n",
			qCid, qCid, qCid,
		))
	}

	raw, execErr := exec.ExecOnSession(ctx, sessionID, sb.String(), nil, 15*time.Second)
	if execErr != nil && len(raw) == 0 {
		return ""
	}
	return parsePostUpdateHealthOutput(string(raw))
}

func parsePostUpdateHealthOutput(raw string) string {
	type containerHealthLog struct {
		key     string
		name    string
		status  string
		logText strings.Builder
	}

	order := make([]string, 0)
	byKey := make(map[string]*containerHealthLog)
	ensure := func(key string) *containerHealthLog {
		if entry, ok := byKey[key]; ok {
			return entry
		}
		entry := &containerHealthLog{key: key, name: key}
		byKey[key] = entry
		order = append(order, key)
		return entry
	}
	findEntry := func(idOrPrefix string) *containerHealthLog {
		if entry, ok := byKey[idOrPrefix]; ok {
			return entry
		}
		for k, entry := range byKey {
			if strings.HasPrefix(k, idOrPrefix) || strings.HasPrefix(idOrPrefix, k) {
				return entry
			}
		}
		return ensure(idOrPrefix)
	}

	var curLog *containerHealthLog
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if curLog != nil {
			if strings.TrimSpace(line) == "__GSSH_HLOG_END__" {
				curLog = nil
				continue
			}
			curLog.logText.WriteString(line)
			curLog.logText.WriteByte('\n')
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "__GSSH_HSTATE__|") {
			parts := strings.Split(trimmed, "|")
			if len(parts) >= 4 {
				cid := strings.TrimSpace(parts[1])
				name := strings.TrimPrefix(strings.TrimSpace(parts[2]), "/")
				status := strings.ToLower(strings.TrimSpace(parts[3]))
				entry := ensure(cid)
				if name != "" {
					entry.name = name
				}
				entry.status = status
			}
			continue
		}
		if strings.HasPrefix(trimmed, "__GSSH_HLOG_START__|") {
			key := strings.TrimSpace(strings.TrimPrefix(trimmed, "__GSSH_HLOG_START__|"))
			if key != "" {
				curLog = findEntry(key)
			}
		}
	}

	var warnings []string
	seenWarn := make(map[string]bool)
	addWarn := func(msg string) {
		if msg != "" && !seenWarn[msg] {
			seenWarn[msg] = true
			warnings = append(warnings, msg)
		}
	}

	for _, key := range order {
		entry := byKey[key]
		displayName := entry.name
		if displayName == "" {
			displayName = key
		}
		switch entry.status {
		case "restarting", "exited", "dead":
			addWarn(fmt.Sprintf("%s 更新后状态异常（%s），请查看日志", displayName, entry.status))
		}

		logs := entry.logText.String()
		if logs == "" {
			continue
		}
		var matchedNames []string
		seenNames := make(map[string]bool)
		addCollationName := func(n string) {
			n = strings.TrimSpace(n)
			if n != "" && !seenNames[n] {
				seenNames[n] = true
				matchedNames = append(matchedNames, n)
			}
		}
		hasGenericMismatch := false
		for _, ln := range strings.Split(logs, "\n") {
			for _, m := range pgCollationNamedRe.FindAllStringSubmatch(ln, -1) {
				if len(m) >= 2 {
					addCollationName(m[1])
				}
			}
			for _, m := range pgCollationDBRe.FindAllStringSubmatch(ln, -1) {
				if len(m) >= 2 {
					addCollationName(m[1])
				}
			}
			if strings.Contains(strings.ToLower(ln), "collation version mismatch") {
				hasGenericMismatch = true
			}
		}
		if len(matchedNames) > 0 {
			addWarn(fmt.Sprintf("%s 检测到排序规则版本不匹配（%s），建议手工执行 REINDEX 并刷新版本", displayName, strings.Join(matchedNames, "、")))
		} else if hasGenericMismatch {
			addWarn(fmt.Sprintf("%s 检测到排序规则版本不匹配，建议手工执行 REINDEX 并刷新版本", displayName))
		}
	}

	return strings.Join(warnings, "；")
}
