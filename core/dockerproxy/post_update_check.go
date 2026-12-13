package dockerproxy

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type postUpdateLogRule struct {
	re      *regexp.Regexp
	message string
}

var (
	postUpdateInspectDelay = 2000 * time.Millisecond

	ansiEscapeRe       = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	pgCollationNamedRe = regexp.MustCompile(`(?i)collation\s+"([^"]+)"\s+has\s+(?:a\s+)?version\s+mismatch`)
	pgCollationDBRe    = regexp.MustCompile(`(?i)database\s+"([^"]+)"\s+has\s+(?:a\s+)?collation\s+version\s+mismatch`)

	postUpdateLogRules = []postUpdateLogRule{
		{
			re:      regexp.MustCompile(`(?i)database files are incompatible with server|data directory .* was initialized by postgresql version`),
			message: "数据目录与当前 PostgreSQL 版本不兼容，需按官方流程升级数据",
		},
		{
			re:      regexp.MustCompile(`(?i)(?:run|execute|need[s]?|require[s]?|please).{0,30}(?:mysql_upgrade|mariadb-upgrade)|cannot downgrade from|upgrade of the data directory|innodb:.*unsupported redo log format|table\s+['"` + "`" + `"]?[^\s'"` + "`" + `"]+['"` + "`" + `"]?\s+is marked as crashed|unknown/unsupported storage engine|different version of (?:mysql|mariadb)|table 'mysql\.[^']+' doesn't exist`),
			message: "检测到 MySQL/MariaDB 版本或表结构兼容异常",
		},
		{
			re:      regexp.MustCompile(`(?i)innodb:.*(?:database page corruption|assertion failure|corrupt page)`),
			message: "检测到数据库文件损坏告警",
		},
		{
			re:      regexp.MustCompile(`(?i)can'?t handle rdb format version|wrong rdb version|short read or oom loading db|bad file format reading the append only file|fatal rdb|aof .* is corrupted|unrecoverable error.*(?:rdb|aof)`),
			message: "检测到 Redis/Valkey 持久化文件不兼容或损坏",
		},
		{
			re:      regexp.MustCompile(`(?i)featurecompatibilityversion.*(?:incompatible|unsupported|must be|invalid|upgrade)|(?:incompatible|unsupported|invalid).*featurecompatibilityversion|unsupported wiredtiger|wiredtiger_panic|this version of mongodb is too recent to start up on the existing data files`),
			message: "检测到 MongoDB 兼容版本或存储引擎异常",
		},
		{
			re:      regexp.MustCompile(`(?i)database disk image is malformed|sqlite_corrupt|malformed database schema`),
			message: "检测到 SQLite 数据库损坏",
		},
		{
			re:      regexp.MustCompile(`(?i)migration(?:s)? failed|failed to (?:run|apply|execute) .*migration|unable to run migrations|alembic\.util\.exc|flyway.*(?:migration.*failed|checksum mismatch|validate failed)|prisma.*migrate.*(?:error|failed)|knex:.*(?:error|failed)|error while migrating`),
			message: "检测到数据库迁移失败",
		},
		{
			re:      regexp.MustCompile(`(?i)(?:nginx|openresty):\s*\[(?:emerg|alert|crit)\]|nginx:\s*configuration file .* test failed|unknown directive\s+"|host not found in upstream`),
			message: "检测到 Nginx 配置错误",
		},
		{
			re:      regexp.MustCompile(`(?i)loading initial config:.*(?:error|failed)|adapting config using caddyfile:|haproxy.*fatal errors found in configuration|error (?:while )?parsing (?:traefik|static|dynamic) configuration`),
			message: "检测到代理配置异常",
		},
		{
			re:      regexp.MustCompile(`(?i)address already in use|\beaddrinuse\b|bind\(\) to .* failed \(98:`),
			message: "检测到端口被占用",
		},
		{
			re:      regexp.MustCompile(`(?i)\beacces\b|(?:cannot|failed to|unable to)\s+(?:open|create|write|access|remove|mkdir|chmod|chown)[^;\n]{0,120}permission denied|open\s+[^:\n]{1,120}:\s*permission denied|mkdir:\s*cannot create directory[^:\n]*:\s*permission denied|read-only file system|\berofs\b`),
			message: "检测到挂载目录或文件权限异常",
		},
		{
			re:      regexp.MustCompile(`(?i)no space left on device|\benospc\b`),
			message: "检测到磁盘空间不足，请及时清理",
		},
		{
			re:      regexp.MustCompile(`(?i)ssl_certificate.*failed|cannot load (?:certificate|private key)|failed to load (?:tls|ssl|certificate|key)|x509:\s*certificate has expired|unable to load (?:certificate|private key)`),
			message: "检测到 TLS 证书加载异常",
		},
		{
			re:      regexp.MustCompile(`(?i)exec format error|error while loading shared libraries|version ['"` + "`" + `"]?glibc_[0-9.]+['"` + "`" + `"]? not found|illegal instruction`),
			message: "检测到运行环境或架构不兼容",
		},
		{
			re:      regexp.MustCompile(`(?i)missing required (?:env|environment) variable|environment variable\s+['"` + "`" + `"]?[a-z0-9_]+['"` + "`" + `"]?\s+(?:is required|not set|must be set)|required env(?:ironment)?(?: variable)?\s+['"` + "`" + `"]?[a-z0-9_]+['"` + "`" + `"]?\s+(?:is )?(?:missing|not set|empty)|(?:failed to parse|error loading|invalid) config(?:uration)?(?:\s+file)?[:\s]`),
			message: "检测到配置或环境变量异常",
		},
		{
			re:      regexp.MustCompile(`(?i)javascript heap out of memory|fatal error:.*heap limit|java\.lang\.outofmemoryerror|runtime:\s*out of memory`),
			message: "检测到应用内存溢出（OOM），请检查内存限制",
		},
	}

	genericFatalLogRe = regexp.MustCompile(`(?i)(?:^|\s)panic:\s*runtime error|fatal error:\s*\S+|gave up:\s*\S+\s+entered fatal state|\blevel=fatal\b|"(?:level|severity)"\s*:\s*"fatal"|(?:^|\s)\[fatal\]\s+\S+|(?:^|\s)fatal:\s+\S+|cannot find module ['"]|modulenotfounderror:`)
)

// InspectPostUpdateHealth waits briefly for recreated containers to initialize and performs a
// strictly read-only `docker inspect` + `docker logs` check (never mutating any database or container).
// Returns a concise Chinese warning summary covering container runtime health, database upgrade alerts,
// web/proxy configuration failures, and common OS/runtime startup errors.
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
			`_st=$(_hdk inspect --format '{{.Id}}|{{.Name}}|{{.State.Status}}|{{.RestartCount}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}' %s || true)`+"\n"+
				`[ -n "$_st" ] && printf '__GSSH_HSTATE__|%%s\n' "$_st"`+"\n"+
				`printf '__GSSH_HLOG_START__|%%s\n' %s`+"\n"+
				`_hdk logs --since 3m --tail 100 %s 2>&1 || true`+"\n"+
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
		key          string
		name         string
		status       string
		restartCount int
		exitCode     int
		hasExitCode  bool
		oomKilled    bool
		health       string
		logText      strings.Builder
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
				if len(parts) >= 5 {
					if rc, err := strconv.Atoi(strings.TrimSpace(parts[4])); err == nil {
						entry.restartCount = rc
					}
				}
				if len(parts) >= 6 {
					if ec, err := strconv.Atoi(strings.TrimSpace(parts[5])); err == nil {
						entry.exitCode = ec
						entry.hasExitCode = true
					}
				}
				if len(parts) >= 7 {
					entry.oomKilled = strings.EqualFold(strings.TrimSpace(parts[6]), "true")
				}
				if len(parts) >= 8 {
					entry.health = strings.ToLower(strings.TrimSpace(parts[7]))
				}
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

		var stateParts []string
		switch entry.status {
		case "restarting", "dead":
			if entry.hasExitCode && entry.exitCode != 0 {
				stateParts = append(stateParts, fmt.Sprintf("更新后状态异常（%s，退出码 %d）", entry.status, entry.exitCode))
			} else {
				stateParts = append(stateParts, fmt.Sprintf("更新后状态异常（%s）", entry.status))
			}
		case "exited":
			if !entry.hasExitCode {
				stateParts = append(stateParts, "更新后状态异常（exited）")
			} else if entry.exitCode != 0 {
				stateParts = append(stateParts, fmt.Sprintf("更新后状态异常（exited，退出码 %d）", entry.exitCode))
			}
		case "running":
			if entry.restartCount > 0 {
				stateParts = append(stateParts, fmt.Sprintf("更新后发生重启（%d 次）", entry.restartCount))
			}
		}
		if entry.health == "unhealthy" && entry.status != "restarting" && entry.status != "dead" && entry.status != "exited" {
			stateParts = append(stateParts, "健康检查异常（unhealthy）")
		}
		if entry.oomKilled {
			stateParts = append(stateParts, "更新后发生内存溢出（OOM），请检查内存限制")
		}

		var logFindings []string
		seenFinding := make(map[string]bool)
		addFinding := func(msg string) {
			if msg != "" && !seenFinding[msg] && len(logFindings) < 2 {
				seenFinding[msg] = true
				logFindings = append(logFindings, msg)
			}
		}
		hasGenericFatal := false

		logs := entry.logText.String()
		if logs != "" {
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

			for _, rawLn := range strings.Split(logs, "\n") {
				ln := ansiEscapeRe.ReplaceAllString(rawLn, "")
				lowLn := strings.ToLower(ln)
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
				if strings.Contains(lowLn, "collation version mismatch") {
					hasGenericMismatch = true
				}
				for _, rule := range postUpdateLogRules {
					if rule.re.MatchString(ln) {
						addFinding(rule.message)
					}
				}
				if !hasGenericFatal && !isBenignFatalLine(lowLn) && genericFatalLogRe.MatchString(ln) {
					hasGenericFatal = true
				}
			}

			if len(matchedNames) > 0 {
				addFinding(fmt.Sprintf("检测到排序规则版本不匹配（%s），建议手工执行 REINDEX 并刷新版本", strings.Join(matchedNames, "、")))
			} else if hasGenericMismatch {
				addFinding("检测到排序规则版本不匹配，建议手工执行 REINDEX 并刷新版本")
			}
		}

		fragments := make([]string, 0, len(stateParts)+len(logFindings)+1)
		fragments = append(fragments, stateParts...)
		fragments = append(fragments, logFindings...)
		if len(fragments) == 0 && hasGenericFatal {
			fragments = append(fragments, "日志中检测到致命错误")
		}
		if len(fragments) == 0 {
			continue
		}

		msg := displayName + " " + strings.Join(fragments, "，")
		if !hasActionableSuffix(msg) {
			msg += "，请查看日志"
		}
		addWarn(msg)
	}

	return strings.Join(warnings, "；")
}

func isBenignFatalLine(lowLn string) bool {
	return strings.Contains(lowLn, "non-fatal") ||
		strings.Contains(lowLn, "fatal=0") ||
		strings.Contains(lowLn, "fatal=false") ||
		strings.Contains(lowLn, "log_level") ||
		strings.Contains(lowLn, "log-level") ||
		strings.Contains(lowLn, "loglevel")
}

func hasActionableSuffix(msg string) bool {
	for _, suffix := range []string{"请查看日志", "请检查内存限制", "请及时清理", "升级数据", "刷新版本"} {
		if strings.HasSuffix(msg, suffix) {
			return true
		}
	}
	return false
}
