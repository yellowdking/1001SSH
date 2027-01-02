package sshclient

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
)

const (
	healthFastProbeTimeout  = 8 * time.Second
	healthDeepProbeTimeout  = 25 * time.Second
	healthRefreshIdxTimeout = 45 * time.Second
	healthPreviewTimeout    = 20 * time.Second

	healthMarkMeta   = "---GSSH_H_META---"
	healthMarkDisk   = "---GSSH_H_DISK---"
	healthMarkInode  = "---GSSH_H_INODE---"
	healthMarkUnits  = "---GSSH_H_UNITS---"
	healthMarkPkg    = "---GSSH_H_PKG---"
	healthMarkSSH    = "---GSSH_H_SSH---"
	healthMarkDocker = "---GSSH_H_DOCKER---"
	healthMarkSpace  = "---GSSH_H_SPACE---"
	healthMarkEnd    = "---GSSH_H_END---"
)

var (
	sizeTokenRe      = regexp.MustCompile(`(?i)([0-9]+(?:\.[0-9]+)?)\s*(kib|mib|gib|tib|kb|mb|gb|tb|b|k|m|g|t)\b`)
	kernelPkgRe      = regexp.MustCompile(`(?i)^(linux-image|linux-headers|linux-generic|linux-virtual|linux-kbuild|linux-compiler|linux-support|linux-signed|linux-lts|linux-virt|linux-zen|linux-hardened|kernel(-core|-modules|-default|-lts)?$)`)
	highImpactPkgRe  = regexp.MustCompile(`(?i)^(linux-image|linux-generic|linux-virtual|linux-lts|linux-virt|kernel|docker|containerd|runc|nginx|caddy|apache2|httpd|mysql|mariadb|postgresql|redis|openssh|systemd|libc6|glibc)`)
	aptInstLineRe    = regexp.MustCompile(`^Inst\s+(\S+)\s+(.*)$`)
	updateNotifierRe = regexp.MustCompile(`(?i)(\d+)\s+.*(?:can be upgraded|updates? can be applied|packages? can be updated)`)
	updateSecRe      = regexp.MustCompile(`(?i)(\d+)\s+.*security`)
)

func buildHealthProbeCommand(deep bool) string {
	var b strings.Builder
	b.WriteString("LC_ALL=C sh -c '\n")
	b.WriteString("_t() { _s=\"$1\"; shift; if command -v timeout >/dev/null 2>&1; then timeout \"$_s\" \"$@\"; else \"$@\"; fi; }\n")
	b.WriteString("echo \"" + healthMarkMeta + "\"\n")
	b.WriteString("OS_UNAME=$(uname -s 2>/dev/null || echo unknown)\n")
	b.WriteString("echo \"UNAME=$OS_UNAME\"\n")
	b.WriteString("if [ \"$OS_UNAME\" != \"Linux\" ]; then exit 0; fi\n")
	b.WriteString("OS_ID=\"\"; OS_LIKE=\"\"; OS_PRETTY=\"\"\n")
	b.WriteString("if [ -r /etc/os-release ]; then . /etc/os-release 2>/dev/null; OS_ID=\"$ID\"; OS_LIKE=\"$ID_LIKE\"; OS_PRETTY=\"$PRETTY_NAME\"; fi\n")
	b.WriteString("echo \"OS_ID=$OS_ID\"\n")
	b.WriteString("echo \"OS_LIKE=$OS_LIKE\"\n")
	b.WriteString("echo \"OS_PRETTY=$OS_PRETTY\"\n")
	b.WriteString("echo \"KERNEL=$(uname -r 2>/dev/null)\"\n")
	b.WriteString("echo \"ARCH=$(uname -m 2>/dev/null)\"\n")
	b.WriteString("VIRT=\"\"\n")
	b.WriteString("if [ -f /.dockerenv ] || [ -f /run/.containerenv ]; then VIRT=\"docker\"; ")
	b.WriteString("elif [ -f /proc/user_beancounters ]; then VIRT=\"openvz\"; ")
	b.WriteString("elif command -v systemd-detect-virt >/dev/null 2>&1; then VIRT=$(systemd-detect-virt 2>/dev/null || true); ")
	b.WriteString("elif grep -qaE \"docker|kubepods|lxc|containerd\" /proc/1/cgroup 2>/dev/null; then VIRT=\"container\"; fi\n")
	b.WriteString("echo \"VIRT=$VIRT\"\n")
	b.WriteString("UID_VAL=$(id -u 2>/dev/null || echo 1000)\n")
	b.WriteString("echo \"UID=$UID_VAL\"\n")
	b.WriteString("SUDO_NP=0\n")
	b.WriteString("if [ \"$UID_VAL\" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true </dev/null >/dev/null 2>&1; then SUDO_NP=1; fi\n")
	b.WriteString("echo \"SUDO_NP=$SUDO_NP\"\n")
	b.WriteString("HAS_SYSD=0; [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 && HAS_SYSD=1\n")
	b.WriteString("echo \"HAS_SYSD=$HAS_SYSD\"\n")
	b.WriteString("awk \"/^MemTotal:/{mt=\\$2}/^MemAvailable:/{ma=\\$2}/^SwapTotal:/{st=\\$2}END{printf \\\"MEM_KB=%d\\\\nMEM_AVAIL_KB=%d\\\\nSWAP_KB=%d\\\\n\\\",mt+0,ma+0,st+0}\" /proc/meminfo 2>/dev/null || true\n")
	b.WriteString("OOM=$(awk \"/^oom_kill /{print \\$2; exit}\" /proc/vmstat 2>/dev/null || echo 0)\n")
	b.WriteString("echo \"OOM_KILL=${OOM:-0}\"\n")
	b.WriteString("REBOOT=0\n")
	b.WriteString("if [ -f /var/run/reboot-required ] || [ -f /run/reboot-required ]; then REBOOT=1; fi\n")
	b.WriteString("if [ \"$REBOOT\" -eq 0 ] && command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 || REBOOT=1; fi\n")
	b.WriteString("echo \"REBOOT=$REBOOT\"\n")
	b.WriteString("echo \"NOW_EPOCH=$(date +%s 2>/dev/null || echo 0)\"\n")

	b.WriteString("echo \"" + healthMarkDisk + "\"\n")
	b.WriteString("df -Pk -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x tracefs -x debugfs 2>/dev/null | awk \"NR>1{print \\$6,\\$5,\\$4}\" || df -Pk 2>/dev/null | awk \"NR>1 && \\$1 !~ /^(tmpfs|devtmpfs|overlay|squashfs|efivarfs)$/{print \\$6,\\$5,\\$4}\"\n")
	b.WriteString("echo \"" + healthMarkInode + "\"\n")
	b.WriteString("df -Pi -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x tracefs -x debugfs 2>/dev/null | awk \"NR>1{print \\$6,\\$5}\" || df -Pi 2>/dev/null | awk \"NR>1 && \\$1 !~ /^(tmpfs|devtmpfs|overlay|squashfs|efivarfs)$/{print \\$6,\\$5}\"\n")

	b.WriteString("echo \"" + healthMarkUnits + "\"\n")
	b.WriteString("if [ \"$HAS_SYSD\" -eq 1 ]; then systemctl --failed --no-legend --plain 2>/dev/null | head -n 10 || true; fi\n")

	b.WriteString("echo \"" + healthMarkPkg + "\"\n")
	b.WriteString("if command -v apt-get >/dev/null 2>&1; then\n")
	b.WriteString("  echo \"PM=apt\"\n")
	b.WriteString("  IDX_TS=$(stat -c %Y /var/lib/apt/lists 2>/dev/null || echo 0)\n")
	b.WriteString("  DPKG_TS=$(stat -c %Y /var/lib/dpkg/status 2>/dev/null || echo 0)\n")
	b.WriteString("  HAS_LISTS=$(ls /var/lib/apt/lists/*_Packages* /var/lib/apt/lists/*_InRelease* 2>/dev/null | head -n 1)\n")
	b.WriteString("  echo \"IDX_TS=$IDX_TS\"\n")
	b.WriteString("  if [ -z \"$HAS_LISTS\" ]; then echo \"NO_INDEX=1\"; else\n")
	b.WriteString("    _t 5 apt-get -s -o Debug::NoLocking=true --with-new-pkgs upgrade 2>/dev/null | awk \"/^Inst /{t++; is_k=(\\$2 ~ /^(linux-image|linux-headers|linux-generic|linux-virtual|linux-kbuild|linux-compiler|linux-support|linux-signed)/); if(\\$2 ~ /^(linux-image|linux-generic|linux-virtual)/ && k==\\\"\\\") k=\\$2; if(!is_k && tolower(\\$0) ~ /security/) s++} END{printf \\\"APT_TOT=%d\\\\nAPT_SEC=%d\\\\nKERN_PKG=%s\\\\n\\\",t+0,s+0,k}\"\n")
	b.WriteString("  fi\n")
	b.WriteString("elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then\n")
	b.WriteString("  PM_BIN=dnf; command -v dnf >/dev/null 2>&1 || PM_BIN=yum\n")
	b.WriteString("  echo \"PM=$PM_BIN\"\n")
	b.WriteString("  MA_KB=$(awk \"/^MemAvailable:/{print \\$2; exit}\" /proc/meminfo 2>/dev/null || echo 0)\n")
	b.WriteString("  if [ \"${MA_KB:-0}\" -ge 524288 ] && [ -d /var/cache/$PM_BIN ]; then\n")
	b.WriteString("    IDX_TS=$(stat -c %Y /var/cache/$PM_BIN 2>/dev/null || echo 0)\n")
	b.WriteString("    echo \"IDX_TS=$IDX_TS\"\n")
	b.WriteString("    _t 5 $PM_BIN -C -q check-update 2>/dev/null | awk \"NF>=3 && \\$1 !~ /^(Last|Obsoleting|Security)/{c++; if(\\$1 ~ /^kernel(-core|-modules)?\\./ && k==\\\"\\\") k=\\$1} END{printf \\\"RHEL_TOT=%d\\\\nKERN_PKG=%s\\\\n\\\",c+0,k}\"\n")
	b.WriteString("  else echo \"LOW_MEM_OR_NOCACHE=1\"; fi\n")
	b.WriteString("elif command -v apk >/dev/null 2>&1; then\n")
	b.WriteString("  echo \"PM=apk\"\n")
	b.WriteString("  _t 4 apk version -l \"<\" 2>/dev/null | awk \"NR>1{c++; if(\\$1 ~ /^linux-(lts|virt)/ && k==\\\"\\\") k=\\$1} END{printf \\\"APK_TOT=%d\\\\nKERN_PKG=%s\\\\n\\\",c+0,k}\"\n")
	b.WriteString("elif command -v pacman >/dev/null 2>&1; then\n")
	b.WriteString("  echo \"PM=pacman\"\n")
	b.WriteString("  IDX_TS=$(stat -c %Y /var/lib/pacman/sync 2>/dev/null || echo 0)\n")
	b.WriteString("  echo \"IDX_TS=$IDX_TS\"\n")
	b.WriteString("  _t 4 pacman -Qu 2>/dev/null | awk \"{c++; if(\\$1 ~ /^linux(-lts|-zen|-hardened)?$/ && k==\\\"\\\") k=\\$1} END{printf \\\"PAC_TOT=%d\\\\nKERN_PKG=%s\\\\n\\\",c+0,k}\"\n")
	b.WriteString("else echo \"PM=other\"; fi\n")

	b.WriteString("echo \"" + healthMarkSSH + "\"\n")
	b.WriteString("if [ \"$UID_VAL\" -eq 0 ] && command -v sshd >/dev/null 2>&1; then\n")
	b.WriteString("  sshd -T 2>/dev/null | awk \"/^permitrootlogin |^passwordauthentication /{print \\$1\\\"=\\\"\\$2}\"\n")
	b.WriteString("elif [ -r /etc/ssh/sshd_config ]; then\n")
	b.WriteString("  cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | awk \"BEGIN{IGNORECASE=1} /^[[:space:]]*(PermitRootLogin|PasswordAuthentication)[[:space:]]+/{k=tolower(\\$1); if(!(k in seen)){seen[k]=1; print k\\\"=\\\"tolower(\\$2)}}\"\n")
	b.WriteString("fi\n")
	b.WriteString("AK=0; grep -qE \"^(ssh-|ecdsa-sha2-|sk-)\" \"$HOME/.ssh/authorized_keys\" 2>/dev/null && AK=1; echo \"HAS_AUTH_KEYS=$AK\"\n")

	b.WriteString("echo \"" + healthMarkDocker + "\"\n")
	b.WriteString("DK_CMD=\"\"\n")
	b.WriteString("if command -v docker >/dev/null 2>&1; then\n")
	b.WriteString("  if _t 3 docker info >/dev/null 2>&1; then DK_CMD=\"docker\"; elif [ \"$SUDO_NP\" -eq 1 ] && _t 3 sudo -n docker info >/dev/null 2>&1; then DK_CMD=\"sudo -n docker\"; fi\n")
	b.WriteString("fi\n")
	b.WriteString("if [ -n \"$DK_CMD\" ]; then\n")
	b.WriteString("  echo \"DOCKER_OK=1\"\n")
	b.WriteString("  _t 4 $DK_CMD ps -a --format \"{{.Names}}|{{.State}}|{{.Status}}\" 2>/dev/null | awk -F\"|\" \"\\$2==\\\"restarting\\\" || (\\$2==\\\"exited\\\" && \\$3 !~ /Exited \\\\(0\\\\)/){print}\" | head -n 10 || true\n")
	b.WriteString("else echo \"DOCKER_OK=0\"; fi\n")

	if deep {
		b.WriteString("echo \"" + healthMarkSpace + "\"\n")
		b.WriteString("if command -v journalctl >/dev/null 2>&1; then echo \"JOURNAL=$(_t 4 journalctl --disk-usage 2>/dev/null | tr \"\\n\" \" \")\"; fi\n")
		b.WriteString("if [ -d /var/cache/apt/archives ]; then echo \"PKG_CACHE_KB=$(_t 4 du -sk /var/cache/apt/archives 2>/dev/null | awk \"{print \\$1}\")\"; ")
		b.WriteString("elif [ -d /var/cache/dnf ]; then echo \"PKG_CACHE_KB=$(_t 4 du -sk /var/cache/dnf 2>/dev/null | awk \"{print \\$1}\")\"; ")
		b.WriteString("elif [ -d /var/cache/apk ]; then echo \"PKG_CACHE_KB=$(_t 4 du -sk /var/cache/apk 2>/dev/null | awk \"{print \\$1}\")\"; fi\n")
		b.WriteString("if [ -n \"$DK_CMD\" ]; then\n")
		b.WriteString("  _t 5 $DK_CMD system df --format \"DKDF={{.Type}}|{{.Reclaimable}}\" 2>/dev/null || true\n")
		b.WriteString("  D_DANG=$(_t 4 $DK_CMD images -f dangling=true -q 2>/dev/null | wc -l | tr -d \" \")\n")
		b.WriteString("  echo \"DK_DANGLING_CNT=${D_DANG:-0}\"\n")
		b.WriteString("fi\n")
	}
	b.WriteString("echo \"" + healthMarkEnd + "\"\n")
	b.WriteString("'")
	return b.String()
}

type healthCacheEntry struct {
	report    models.ServerHealthReport
	fetchedAt time.Time
}

func (m *Manager) cacheHealthReport(serverID string, rep models.ServerHealthReport) {
	id := strings.TrimSpace(serverID)
	if m == nil || id == "" || !rep.Supported {
		return
	}
	m.healthCacheMu.Lock()
	if m.healthCache == nil {
		m.healthCache = make(map[string]healthCacheEntry)
	}
	m.healthCache[id] = healthCacheEntry{report: rep, fetchedAt: time.Now()}
	m.healthCacheMu.Unlock()
}

// OpsHealthCheckCached returns a recently cached report for serverID within ttl,
// or executes a fast read-only probe when cache is absent or expired.
func (m *Manager) OpsHealthCheckCached(ctx context.Context, sessionID, serverID string, ttl time.Duration) (models.ServerHealthReport, error) {
	id := strings.TrimSpace(serverID)
	if id == "" {
		id = m.GetSessionServerID(sessionID)
	}
	if id != "" && ttl > 0 {
		m.healthCacheMu.Lock()
		ent, ok := m.healthCache[id]
		m.healthCacheMu.Unlock()
		if ok && time.Since(ent.fetchedAt) < ttl {
			cp := ent.report
			cp.SessionID = strings.TrimSpace(sessionID)
			return cp, nil
		}
	}
	return m.OpsHealthCheck(ctx, sessionID, models.HealthCheckOptions{Deep: false})
}

func (m *Manager) OpsHealthCheck(ctx context.Context, sessionID string, opts models.HealthCheckOptions) (models.ServerHealthReport, error) {
	start := time.Now()
	sid := strings.TrimSpace(sessionID)
	srvID := m.GetSessionServerID(sid)

	if opts.RefreshIndex {
		if err := m.refreshRemotePkgIndex(ctx, sid); err != nil {
			return models.ServerHealthReport{}, codedErr(diag.ErrSSHOps, diagDomainOps, "health.refresh", start, err)
		}
		opts.Deep = true
	}

	timeout := healthFastProbeTimeout
	if opts.Deep {
		timeout = healthDeepProbeTimeout
	}
	cli, execCtx, cancel, err := m.sessionSSHClientForOps(ctx, sid, timeout)
	if err != nil {
		return models.ServerHealthReport{}, codedErr(diag.ErrSSHOps, diagDomainOps, "health.session", start, err)
	}
	defer cancel()

	cmd := buildHealthProbeCommand(opts.Deep)
	out, runErr := runSSHExec(execCtx, cli, cmd, timeout, true)
	rawOut := string(out)
	if runErr != nil && (len(out) == 0 || !strings.Contains(rawOut, healthMarkEnd)) {
		if runErr == context.DeadlineExceeded || execCtx.Err() == context.DeadlineExceeded {
			return models.ServerHealthReport{}, codedErr(diag.ErrSSHOps, diagDomainOps, "health.timeout", start, fmt.Errorf("自检超时，服务器可能正在启动或当前连接已中断"))
		}
		return models.ServerHealthReport{}, codedErr(diag.ErrSSHOps, diagDomainOps, "health.exec", start, runErr)
	}

	report := parseHealthProbeOutput(rawOut, sid, srvID, opts.Deep)
	report.DurationMs = time.Since(start).Milliseconds()
	report.CheckedAt = time.Now().UTC().Format(time.RFC3339)
	m.cacheHealthReport(srvID, report)
	diagInfo(diagDomainOps, "health.check", start, diagDetailf("deep=%v issues=%d actionable=%d", opts.Deep, report.IssueCount, report.ActionableCount))
	return report, nil
}

func (m *Manager) refreshRemotePkgIndex(ctx context.Context, sessionID string) error {
	cli, execCtx, cancel, err := m.sessionSSHClientForOps(ctx, sessionID, healthRefreshIdxTimeout)
	if err != nil {
		return err
	}
	defer cancel()
	cmd := buildPrivExecCmd(`if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
elif command -v dnf >/dev/null 2>&1; then
  dnf makecache -q
elif command -v yum >/dev/null 2>&1; then
  yum makecache -q
elif command -v apk >/dev/null 2>&1; then
  apk update -q
else
  echo "当前发行版不支持自动刷新索引" >&2
  exit 1
fi`)
	out, runErr := runSSHExec(execCtx, cli, cmd, healthRefreshIdxTimeout, true)
	if runErr != nil {
		return formatExecError("刷新软件源索引失败", out, runErr, 300)
	}
	return nil
}

type parsedHealthSections struct {
	meta   map[string]string
	disk   []string
	inode  []string
	units  []string
	pkg    []string
	ssh    map[string]string
	docker []string
	space  []string
}

func splitHealthSections(raw string) parsedHealthSections {
	res := parsedHealthSections{
		meta: make(map[string]string),
		ssh:  make(map[string]string),
	}
	cur := ""
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		switch trim {
		case healthMarkMeta, healthMarkDisk, healthMarkInode, healthMarkUnits,
			healthMarkPkg, healthMarkSSH, healthMarkDocker, healthMarkSpace, healthMarkEnd:
			cur = trim
			continue
		}
		if trim == "" {
			continue
		}
		switch cur {
		case healthMarkMeta:
			if k, v, ok := strings.Cut(trim, "="); ok {
				res.meta[k] = strings.Trim(v, `"'`)
			}
		case healthMarkDisk:
			res.disk = append(res.disk, trim)
		case healthMarkInode:
			res.inode = append(res.inode, trim)
		case healthMarkUnits:
			res.units = append(res.units, trim)
		case healthMarkPkg:
			res.pkg = append(res.pkg, trim)
		case healthMarkSSH:
			if k, v, ok := strings.Cut(trim, "="); ok {
				res.ssh[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
			}
		case healthMarkDocker:
			res.docker = append(res.docker, trim)
		case healthMarkSpace:
			res.space = append(res.space, trim)
		}
	}
	return res
}

func detectOSFamily(id, like, pm string) string {
	low := strings.ToLower(id + " " + like)
	switch {
	case pm == "apt" || strings.Contains(low, "debian") || strings.Contains(low, "ubuntu"):
		return "debian"
	case pm == "dnf" || pm == "yum" || strings.Contains(low, "rhel") || strings.Contains(low, "centos") || strings.Contains(low, "rocky") || strings.Contains(low, "alma") || strings.Contains(low, "fedora"):
		return "rhel"
	case pm == "apk" || strings.Contains(low, "alpine"):
		return "alpine"
	case pm == "pacman" || strings.Contains(low, "arch"):
		return "arch"
	default:
		return "other"
	}
}

func parseHealthProbeOutput(raw, sessionID, serverID string, deep bool) models.ServerHealthReport {
	sec := splitHealthSections(raw)
	rep := models.ServerHealthReport{
		SessionID:   sessionID,
		ServerID:    serverID,
		DeepScanned: deep,
		Items:       []models.HealthCheckItem{},
	}
	if !strings.EqualFold(sec.meta["UNAME"], "Linux") {
		return rep
	}
	rep.Supported = true
	rep.OSName = sec.meta["OS_PRETTY"]
	if rep.OSName == "" {
		rep.OSName = sec.meta["OS_ID"]
	}
	if rep.OSName == "" {
		rep.OSName = "Linux"
	}
	rep.Kernel = sec.meta["KERNEL"]
	rep.Arch = sec.meta["ARCH"]
	rep.Virt = strings.ToLower(strings.TrimSpace(sec.meta["VIRT"]))
	if rep.Virt == "none" {
		rep.Virt = ""
	}
	rep.IsContainer = rep.Virt == "docker" || rep.Virt == "lxc" || rep.Virt == "openvz" || rep.Virt == "container" || rep.Virt == "podman" || rep.Virt == "wsl"
	rep.IsRoot = sec.meta["UID"] == "0"
	rep.HasSudoNoPass = sec.meta["SUDO_NP"] == "1"
	rep.HasSystemd = sec.meta["HAS_SYSD"] == "1"
	rep.MemTotalMB = parseInt64(sec.meta["MEM_KB"]) / 1024
	rep.SwapTotalMB = parseInt64(sec.meta["SWAP_KB"]) / 1024
	rep.RebootRequired = sec.meta["REBOOT"] == "1"

	pm, pkgItem, secUpd, totUpd, kernPkg, idxStale, idxAgeDays := parsePkgSection(sec.pkg, parseInt64(sec.meta["NOW_EPOCH"]), sec.meta["OS_ID"], sec.meta["OS_LIKE"])
	rep.OSFamily = detectOSFamily(sec.meta["OS_ID"], sec.meta["OS_LIKE"], pm)
	rep.SecurityUpdates = secUpd
	rep.TotalUpdates = totUpd
	rep.HasKernelUpdate = kernPkg != ""
	rep.KernelUpdatePkg = kernPkg
	rep.HasAuthorizedKeys = sec.ssh["has_auth_keys"] == "1"
	rep.PkgIndexStale = idxStale
	rep.PkgIndexAgeDays = idxAgeDays

	items := make([]models.HealthCheckItem, 0, 12)
	if pkgItem != nil {
		items = append(items, *pkgItem)
	}
	if rep.RebootRequired {
		items = append(items, models.HealthCheckItem{
			ID:          "reboot_required",
			Category:    "updates",
			Title:       "系统待重启",
			StatusText:  "内核或关键库已更新",
			Severity:    models.HealthSeverityWarn,
			Actionable:  true,
			ActionID:    "reboot_server",
			ActionLabel: "重启服务器",
			RiskTier:    models.HealthRiskL3,
		})
	}
	items = append(items, parseDiskAndInodeItems(sec.disk, sec.inode)...)
	if rep.HasSystemd && !rep.IsContainer {
		items = append(items, parseFailedUnitsItem(sec.units))
	}
	if oom := parseInt64(sec.meta["OOM_KILL"]); oom > 0 {
		items = append(items, models.HealthCheckItem{
			ID:         "oom_kills",
			Category:   "system",
			Title:      "内存溢出记录",
			StatusText: fmt.Sprintf("开机以来 OOM %d 次", oom),
			Severity:   models.HealthSeverityWarn,
		})
	}
	if dockerItem := parseDockerHealthItem(sec.docker); dockerItem != nil {
		items = append(items, *dockerItem)
	}
	if sshItem := parseSSHAuthItem(sec.ssh); sshItem != nil {
		items = append(items, *sshItem)
	}
	if deep {
		items = append(items, parseSpaceCleanupItems(sec.space, rep.OSFamily, rep.HasSystemd)...)
	}
	if swapItem := parseSwapItem(rep.MemTotalMB, rep.SwapTotalMB, rep.IsContainer); swapItem != nil {
		items = append(items, *swapItem)
	}

	for _, it := range items {
		if it.Severity == models.HealthSeverityWarn || it.Severity == models.HealthSeverityCritical {
			rep.IssueCount++
		}
		if it.Severity == models.HealthSeverityCritical {
			rep.HasCritical = true
		}
		if it.Actionable {
			rep.ActionableCount++
		}
	}
	rep.Items = items
	return rep
}

func parsePkgSection(lines []string, nowEpoch int64, osID, osLike string) (string, *models.HealthCheckItem, int, int, string, bool, int) {
	pm := ""
	var idxTs int64
	noIndex := false
	lowMem := false
	var tot, sec int
	kernPkg := ""
	inNotifier := false
	var notifierLines []string

	for _, l := range lines {
		switch {
		case l == "APT_NOTIFIER_START":
			inNotifier = true
			continue
		case l == "APT_NOTIFIER_END":
			inNotifier = false
			continue
		case inNotifier:
			notifierLines = append(notifierLines, l)
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch k {
		case "PM":
			pm = v
		case "IDX_TS":
			idxTs = parseInt64(v)
		case "NO_INDEX":
			noIndex = v == "1"
		case "LOW_MEM_OR_NOCACHE":
			lowMem = v == "1"
		case "APT_TOT", "RHEL_TOT", "APK_TOT", "PAC_TOT":
			tot = int(parseInt64(v))
		case "APT_SEC":
			sec = int(parseInt64(v))
		case "KERN_PKG":
			kernPkg = strings.TrimSpace(v)
		}
	}

	if len(notifierLines) > 0 {
		for _, nl := range notifierLines {
			if m := updateNotifierRe.FindStringSubmatch(nl); len(m) == 2 {
				tot = int(parseInt64(m[1]))
			}
			if m := updateSecRe.FindStringSubmatch(nl); len(m) == 2 {
				sec = int(parseInt64(m[1]))
			}
		}
	}

	ageDays := 0
	stale := false
	if idxTs > 0 && nowEpoch > idxTs {
		ageDays = int((nowEpoch - idxTs) / 86400)
		stale = ageDays >= 7
	}

	fam := detectOSFamily(osID, osLike, pm)
	if fam == "other" {
		return pm, nil, 0, 0, "", stale, ageDays
	}

	if noIndex || lowMem {
		txt := "无本地索引"
		if lowMem {
			txt = "低内存跳过缓存检测"
		}
		return pm, &models.HealthCheckItem{
			ID:         "pkg_updates",
			Category:   "updates",
			Title:      "系统更新",
			StatusText: txt,
			Severity:   models.HealthSeverityInfo,
		}, 0, 0, "", true, ageDays
	}

	if tot == 0 && sec == 0 {
		status := "已是最新"
		sev := models.HealthSeverityOK
		if stale {
			status = fmt.Sprintf("本地索引 %d 天前", ageDays)
			sev = models.HealthSeverityInfo
		}
		return pm, &models.HealthCheckItem{
			ID:         "pkg_updates",
			Category:   "updates",
			Title:      "系统更新",
			StatusText: status,
			Severity:   sev,
		}, 0, 0, "", stale, ageDays
	}

	if sec > tot {
		tot = sec
	}
	status := fmt.Sprintf("可更新 %d 项", tot)
	sev := models.HealthSeverityInfo
	actionID := "upgrade_all"
	actionLabel := "更新软件包"
	if sec > 0 {
		status = fmt.Sprintf("安全更新 %d · 全部 %d", sec, tot)
		sev = models.HealthSeverityWarn
		actionID = "upgrade_security"
		actionLabel = "安全更新"
	} else if kernPkg != "" {
		status = fmt.Sprintf("内核更新 · 全部 %d", tot)
		sev = models.HealthSeverityWarn
		actionID = "upgrade_kernel"
		actionLabel = "内核更新"
	} else if tot >= 15 {
		sev = models.HealthSeverityWarn
	}
	if sec > 0 && kernPkg != "" {
		status += " · 含内核更新"
	}
	if stale {
		status += fmt.Sprintf("（索引 %d 天前）", ageDays)
	}
	item := &models.HealthCheckItem{
		ID:             "pkg_updates",
		Category:       "updates",
		Title:          "系统更新",
		StatusText:     status,
		Severity:       sev,
		Actionable:     fam == "debian" || fam == "rhel" || fam == "alpine",
		ActionID:       actionID,
		ActionLabel:    actionLabel,
		RiskTier:       models.HealthRiskL2,
		DefaultChecked: false,
		CommandPreview: previewUpgradeCommand(fam, sec > 0),
		Detail:         kernPkg,
	}
	return pm, item, sec, tot, kernPkg, stale, ageDays
}

func isPseudoMount(mount string) bool {
	return strings.HasPrefix(mount, "/sys/") || mount == "/sys" ||
		strings.HasPrefix(mount, "/proc/") || mount == "/proc" ||
		strings.HasPrefix(mount, "/dev/") || mount == "/dev" ||
		strings.HasPrefix(mount, "/run/") || mount == "/run" ||
		strings.HasPrefix(mount, "/snap/")
}

func parseDiskAndInodeItems(diskLines, inodeLines []string) []models.HealthCheckItem {
	var out []models.HealthCheckItem
	maxDiskPct := -1
	maxDiskMount := ""
	for _, l := range diskLines {
		f := strings.Fields(l)
		if len(f) < 2 || isPseudoMount(f[0]) {
			continue
		}
		pct := parsePercentInt(f[1])
		if pct > maxDiskPct {
			maxDiskPct = pct
			maxDiskMount = f[0]
		}
	}
	if maxDiskPct >= 0 {
		sev := models.HealthSeverityOK
		if maxDiskPct >= 90 {
			sev = models.HealthSeverityCritical
		} else if maxDiskPct >= 80 {
			sev = models.HealthSeverityWarn
		}
		out = append(out, models.HealthCheckItem{
			ID:         "disk_usage",
			Category:   "system",
			Title:      "磁盘空间",
			StatusText: fmt.Sprintf("%s %d%%", maxDiskMount, maxDiskPct),
			Severity:   sev,
		})
	}

	maxInodePct := -1
	maxInodeMount := ""
	for _, l := range inodeLines {
		f := strings.Fields(l)
		if len(f) < 2 || isPseudoMount(f[0]) {
			continue
		}
		pct := parsePercentInt(f[1])
		if pct > maxInodePct {
			maxInodePct = pct
			maxInodeMount = f[0]
		}
	}
	if maxInodePct >= 0 {
		sev := models.HealthSeverityOK
		if maxInodePct >= 92 {
			sev = models.HealthSeverityCritical
		} else if maxInodePct >= 85 {
			sev = models.HealthSeverityWarn
		}
		out = append(out, models.HealthCheckItem{
			ID:         "inode_usage",
			Category:   "system",
			Title:      "Inode 占用",
			StatusText: fmt.Sprintf("%s %d%%", maxInodeMount, maxInodePct),
			Severity:   sev,
		})
	}
	return out
}

func parseFailedUnitsItem(lines []string) models.HealthCheckItem {
	var names []string
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) > 0 && f[0] != "" {
			names = append(names, strings.TrimPrefix(f[0], "●"))
		}
	}
	if len(names) == 0 {
		return models.HealthCheckItem{
			ID:         "failed_units",
			Category:   "system",
			Title:      "系统服务",
			StatusText: "全部正常",
			Severity:   models.HealthSeverityOK,
		}
	}
	return models.HealthCheckItem{
		ID:         "failed_units",
		Category:   "system",
		Title:      "异常服务",
		StatusText: fmt.Sprintf("%d 个服务失败", len(names)),
		Severity:   models.HealthSeverityCritical,
		Detail:     strings.Join(names, ", "),
	}
}

func parseDockerHealthItem(lines []string) *models.HealthCheckItem {
	ok := false
	var bad []string
	for _, l := range lines {
		if l == "DOCKER_OK=1" {
			ok = true
			continue
		}
		if l == "DOCKER_OK=0" {
			return nil
		}
		parts := strings.SplitN(l, "|", 3)
		if len(parts) >= 2 {
			bad = append(bad, fmt.Sprintf("%s (%s)", parts[0], parts[1]))
		}
	}
	if !ok || len(bad) == 0 {
		return nil
	}
	return &models.HealthCheckItem{
		ID:         "docker_unhealthy",
		Category:   "system",
		Title:      "异常容器",
		StatusText: fmt.Sprintf("%d 个容器异常", len(bad)),
		Severity:   models.HealthSeverityWarn,
		Detail:     strings.Join(bad, ", "),
	}
}

func parseSSHAuthItem(kv map[string]string) *models.HealthCheckItem {
	rootLogin := kv["permitrootlogin"]
	passAuth := kv["passwordauthentication"]
	if rootLogin == "" && passAuth == "" {
		return nil
	}
	if rootLogin == "yes" && passAuth == "yes" {
		hasKey := kv["has_auth_keys"] == "1"
		detail := "未检测到公钥，请先部署密钥"
		actionID := "deploy_ssh_key"
		actionLabel := "部署密钥"
		if hasKey {
			detail = "已检测到公钥，可关闭密码登录"
			actionID = "disable_ssh_password"
			actionLabel = "关闭密码登录"
		}
		return &models.HealthCheckItem{
			ID:          "ssh_auth",
			Category:    "security",
			Title:       "SSH 登录风险",
			StatusText:  "允许 root 密码登录",
			Severity:    models.HealthSeverityWarn,
			Actionable:  true,
			ActionID:    actionID,
			ActionLabel: actionLabel,
			RiskTier:    models.HealthRiskL3,
			Detail:      detail,
		}
	}
	return &models.HealthCheckItem{
		ID:         "ssh_auth",
		Category:   "security",
		Title:      "SSH 登录安全",
		StatusText: "已限制密码或 root 登录",
		Severity:   models.HealthSeverityOK,
	}
}

func parseSpaceCleanupItems(lines []string, osFamily string, hasSystemd bool) []models.HealthCheckItem {
	var out []models.HealthCheckItem
	var journalBytes, pkgCacheBytes, dockerReclaimBytes int64
	var danglingCnt int64

	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "JOURNAL="):
			journalBytes = parseHumanBytes(strings.TrimPrefix(l, "JOURNAL="))
		case strings.HasPrefix(l, "PKG_CACHE_KB="):
			pkgCacheBytes = parseInt64(strings.TrimPrefix(l, "PKG_CACHE_KB=")) * 1024
		case strings.HasPrefix(l, "DKDF="):
			parts := strings.SplitN(strings.TrimPrefix(l, "DKDF="), "|", 2)
			if len(parts) == 2 {
				kind := strings.ToLower(parts[0])
				if strings.Contains(kind, "image") || strings.Contains(kind, "build") {
					dockerReclaimBytes += parseHumanBytes(parts[1])
				}
			}
		case strings.HasPrefix(l, "DK_DANGLING_CNT="):
			danglingCnt = parseInt64(strings.TrimPrefix(l, "DK_DANGLING_CNT="))
		}
	}

	if hasSystemd && journalBytes > 0 {
		const threshold = 220 * 1024 * 1024
		if journalBytes >= threshold {
			out = append(out, models.HealthCheckItem{
				ID:             "journal_logs",
				Category:       "cleanup",
				Title:          "系统日志",
				StatusText:     formatBytesShort(journalBytes),
				Severity:       models.HealthSeverityInfo,
				Actionable:     true,
				ActionID:       "clean_journal",
				ActionLabel:    "清理并限额 200MB",
				RiskTier:       models.HealthRiskL1,
				DefaultChecked: true,
				ReclaimBytes:   journalBytes - 200*1024*1024,
				CommandPreview: "journalctl --vacuum-size=200M && 写入 /etc/systemd/journald.conf.d/99-1001ssh.conf",
			})
		} else {
			out = append(out, models.HealthCheckItem{
				ID:         "journal_logs",
				Category:   "cleanup",
				Title:      "系统日志",
				StatusText: formatBytesShort(journalBytes),
				Severity:   models.HealthSeverityOK,
			})
		}
	}

	if pkgCacheBytes >= 32*1024*1024 && (osFamily == "debian" || osFamily == "rhel" || osFamily == "alpine") {
		out = append(out, models.HealthCheckItem{
			ID:             "pkg_cache",
			Category:       "cleanup",
			Title:          "软件包缓存",
			StatusText:     formatBytesShort(pkgCacheBytes),
			Severity:       models.HealthSeverityInfo,
			Actionable:     true,
			ActionID:       "clean_pkg_cache",
			ActionLabel:    "清理缓存",
			RiskTier:       models.HealthRiskL1,
			DefaultChecked: true,
			ReclaimBytes:   pkgCacheBytes,
			CommandPreview: previewPkgCleanCommand(osFamily),
		})
	}

	if danglingCnt > 0 || dockerReclaimBytes >= 100*1024*1024 {
		status := formatBytesShort(dockerReclaimBytes)
		if danglingCnt > 0 && dockerReclaimBytes > 0 {
			status = fmt.Sprintf("%d 个悬空镜像 · %s", danglingCnt, formatBytesShort(dockerReclaimBytes))
		} else if danglingCnt > 0 {
			status = fmt.Sprintf("%d 个悬空镜像", danglingCnt)
		}
		out = append(out, models.HealthCheckItem{
			ID:             "docker_dangling",
			Category:       "cleanup",
			Title:          "Docker 冗余缓存",
			StatusText:     status,
			Severity:       models.HealthSeverityInfo,
			Actionable:     true,
			ActionID:       "clean_docker_dangling",
			ActionLabel:    "清理悬空镜像与构建缓存",
			RiskTier:       models.HealthRiskL1,
			DefaultChecked: true,
			ReclaimBytes:   dockerReclaimBytes,
			CommandPreview: "docker image prune -f && docker builder prune -f",
		})
	}
	return out
}

func parseSwapItem(memMB, swapMB int64, isContainer bool) *models.HealthCheckItem {
	if isContainer || memMB <= 0 {
		return nil
	}
	if swapMB > 0 {
		return &models.HealthCheckItem{
			ID:         "swap",
			Category:   "tuning",
			Title:      "虚拟内存 Swap",
			StatusText: fmt.Sprintf("已配置 %s", formatBytesShort(swapMB*1024*1024)),
			Severity:   models.HealthSeverityOK,
		}
	}
	if memMB > 4096 {
		return nil
	}
	return &models.HealthCheckItem{
		ID:             "swap",
		Category:       "tuning",
		Title:          "虚拟内存 Swap",
		StatusText:     fmt.Sprintf("内存 %s 且无 Swap", formatBytesShort(memMB*1024*1024)),
		Severity:       models.HealthSeverityInfo,
		Actionable:     true,
		ActionID:       "create_swap",
		ActionLabel:    "创建 2G Swap",
		RiskTier:       models.HealthRiskL1,
		DefaultChecked: false,
		CommandPreview: "创建 /swapfile (2G, 600) -> 备份 /etc/fstab -> swapon",
	}
}

func (m *Manager) OpsHealthPreviewUpdates(ctx context.Context, sessionID string, securityOnly bool) (models.HealthUpdatePreview, error) {
	start := time.Now()
	sid := strings.TrimSpace(sessionID)
	cli, execCtx, cancel, err := m.sessionSSHClientForOps(ctx, sid, healthPreviewTimeout)
	if err != nil {
		return models.HealthUpdatePreview{}, codedErr(diag.ErrSSHOps, diagDomainOps, "health.preview.session", start, err)
	}
	defer cancel()

	cmd := `LC_ALL=C sh -c '
if command -v apt-get >/dev/null 2>&1; then
  echo "PM=debian"
  apt-get -s -o Debug::NoLocking=true --with-new-pkgs upgrade 2>/dev/null | grep "^Inst " | head -n 160 || true
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM_BIN=dnf; command -v dnf >/dev/null 2>&1 || PM_BIN=yum
  echo "PM=rhel"
  $PM_BIN -C -q check-update 2>/dev/null | awk "NF>=3 && \$1 !~ /^(Last|Obsoleting|Security)/{print \$1,\$2,\$3}" | head -n 160 || true
elif command -v apk >/dev/null 2>&1; then
  echo "PM=alpine"
  apk version -l "<" 2>/dev/null | tail -n +2 | head -n 160 || true
else
  echo "PM=other"
fi'`
	out, runErr := runSSHExec(execCtx, cli, cmd, healthPreviewTimeout, true)
	if runErr != nil && len(out) == 0 {
		return models.HealthUpdatePreview{}, codedErr(diag.ErrSSHOps, diagDomainOps, "health.preview.exec", start, runErr)
	}
	return parseUpdatePreviewOutput(string(out), securityOnly), nil
}

func parseUpdatePreviewOutput(raw string, securityOnly bool) models.HealthUpdatePreview {
	res := models.HealthUpdatePreview{
		SecurityOnly: securityOnly,
		Packages:     []models.HealthUpdatePreviewItem{},
	}
	highSeen := make(map[string]bool)
	kernSeen := make(map[string]bool)
	var priorityPkgs []models.HealthUpdatePreviewItem
	var normalPkgs []models.HealthUpdatePreviewItem
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "PM=") {
			res.OSFamily = strings.TrimPrefix(trim, "PM=")
			continue
		}
		var item models.HealthUpdatePreviewItem
		switch res.OSFamily {
		case "debian":
			m := aptInstLineRe.FindStringSubmatch(trim)
			if len(m) < 3 {
				continue
			}
			item.Name = m[1]
			item.Detail = m[2]
			item.Security = strings.Contains(strings.ToLower(m[2]), "security")
		case "rhel":
			f := strings.Fields(trim)
			if len(f) < 2 {
				continue
			}
			item.Name = f[0]
			item.Detail = f[1]
			item.Security = strings.Contains(strings.ToLower(trim), "security")
		case "alpine":
			f := strings.Fields(trim)
			if len(f) == 0 {
				continue
			}
			item.Name = f[0]
			if len(f) > 1 {
				item.Detail = strings.Join(f[1:], " ")
			}
		default:
			continue
		}
		item.Kernel = kernelPkgRe.MatchString(item.Name)
		item.HighImpact = item.Kernel || highImpactPkgRe.MatchString(item.Name)
		res.TotalCount++
		if item.Security {
			res.SecurityCount++
		}
		if item.Kernel {
			res.HasKernelUpdate = true
			if !kernSeen[item.Name] {
				kernSeen[item.Name] = true
				res.KernelPackages = append(res.KernelPackages, item.Name)
			}
		}
		if securityOnly && res.OSFamily == "debian" && !item.Security && !item.Kernel {
			continue
		}
		if item.HighImpact && !highSeen[item.Name] {
			highSeen[item.Name] = true
			res.HighImpactNames = append(res.HighImpactNames, item.Name)
		}
		if item.Kernel || item.Security {
			priorityPkgs = append(priorityPkgs, item)
		} else {
			normalPkgs = append(normalPkgs, item)
		}
	}
	res.Packages = append(priorityPkgs, normalPkgs...)
	res.CommandPreview = previewUpgradeCommand(res.OSFamily, securityOnly)
	return res
}

func previewUpgradeCommand(osFamily string, securityOnly bool) string {
	switch osFamily {
	case "debian":
		if securityOnly {
			return "DEBIAN_FRONTEND=noninteractive apt-get -y --with-new-pkgs -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install <安全与内核更新包>"
		}
		return "DEBIAN_FRONTEND=noninteractive apt-get -y --with-new-pkgs -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade"
	case "rhel":
		if securityOnly {
			return "dnf -y upgrade --security"
		}
		return "dnf -y upgrade"
	case "alpine":
		return "apk upgrade"
	default:
		return ""
	}
}

func previewPkgCleanCommand(osFamily string) string {
	switch osFamily {
	case "debian":
		return "apt-get clean"
	case "rhel":
		return "dnf clean packages"
	case "alpine":
		return "apk cache clean"
	default:
		return ""
	}
}

func parseInt64(s string) int64 {
	v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return v
}

func parsePercentInt(s string) int {
	clean := strings.TrimSuffix(strings.TrimSpace(s), "%")
	v, err := strconv.Atoi(clean)
	if err != nil {
		return -1
	}
	return v
}

func parseHumanBytes(s string) int64 {
	m := sizeTokenRe.FindStringSubmatch(s)
	if len(m) < 3 {
		return 0
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || val <= 0 {
		return 0
	}
	switch strings.ToLower(m[2]) {
	case "t", "tb", "tib":
		return int64(val * 1024 * 1024 * 1024 * 1024)
	case "g", "gb", "gib":
		return int64(val * 1024 * 1024 * 1024)
	case "m", "mb", "mib":
		return int64(val * 1024 * 1024)
	case "k", "kb", "kib":
		return int64(val * 1024)
	default:
		return int64(val)
	}
}

func formatBytesShort(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	const (
		kb = 1024.0
		mb = kb * 1024
		gb = mb * 1024
	)
	f := float64(n)
	switch {
	case f >= gb:
		return fmt.Sprintf("%.1f GB", f/gb)
	case f >= mb:
		return fmt.Sprintf("%.0f MB", f/mb)
	case f >= kb:
		return fmt.Sprintf("%.0f KB", f/kb)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func buildPrivExecCmd(innerScript string) string {
	wrapper := `if [ "$(id -u)" -eq 0 ]; then exec sh -c "$1"; fi
if command -v sudo >/dev/null 2>&1 && sudo -n true </dev/null >/dev/null 2>&1; then exec sudo -n -- sh -c "$1"; fi
echo "当前账号非 root 且未配置免密 sudo，请复制命令在终端手动执行" >&2
exit 32`
	return fmt.Sprintf("env LC_ALL=C sh -c %s _ %s", shellQuote(wrapper), shellQuote(innerScript))
}
