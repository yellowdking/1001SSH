package sshclient

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
)

const (
	healthIssueLogTimeout  = 15 * time.Second
	maxHealthIssueLogBytes = 32 * 1024
)

var safeSystemdUnitRe = regexp.MustCompile(`^[a-zA-Z0-9@_.:-]+$`)

func buildIssueLogCommand(itemID, detail string) (string, error) {
	id := strings.TrimSpace(itemID)
	header := `echo "=== Host ==="
[ -r /etc/os-release ] && . /etc/os-release 2>/dev/null && echo "OS: ${PRETTY_NAME:-$ID}"
echo "Kernel: $(uname -a 2>/dev/null)"
echo "Time: $(date -Iseconds 2>/dev/null || date)"
`

	switch id {
	case "failed_units":
		var units []string
		for _, part := range strings.Split(detail, ",") {
			u := strings.TrimSpace(part)
			if u != "" && safeSystemdUnitRe.MatchString(u) {
				units = append(units, u)
				if len(units) >= 5 {
					break
				}
			}
		}
		var b strings.Builder
		b.WriteString(header)
		b.WriteString("echo \"=== Failed Units ===\"\n")
		b.WriteString("systemctl --failed --no-pager 2>&1 || true\n")
		if len(units) == 0 {
			b.WriteString("for u in $(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | head -n 5); do\n")
			b.WriteString("  echo \"\"\n  echo \"=== systemctl status $u ===\"\n  systemctl status \"$u\" --no-pager -l 2>&1 || true\n")
			b.WriteString("  echo \"=== journalctl -u $u (last 60) ===\"\n  journalctl -u \"$u\" -n 60 --no-pager 2>&1 || true\n")
			b.WriteString("done\n")
		} else {
			for _, u := range units {
				qu := shellQuote(u)
				fmt.Fprintf(&b, "echo \"\"\necho \"=== systemctl status %s ===\"\nsystemctl status %s --no-pager -l 2>&1 || true\n", u, qu)
				fmt.Fprintf(&b, "echo \"=== journalctl -u %s (last 60) ===\"\njournalctl -u %s -n 60 --no-pager 2>&1 || true\n", u, qu)
			}
		}
		return fmt.Sprintf("LC_ALL=C sh -c %s", shellQuote(b.String())), nil

	case "oom_kills":
		script := header + `echo "=== Memory ==="
free -h 2>&1 || true
echo "=== OOM Logs ==="
OUT=$(dmesg -T 2>/dev/null | grep -iE 'oom|killed process|out of memory' | tail -n 50 || true)
if [ -z "$OUT" ] && command -v journalctl >/dev/null 2>&1; then
  OUT=$(journalctl -k -n 200 --no-pager 2>/dev/null | grep -iE 'oom|killed process|out of memory' | tail -n 50 || true)
fi
if [ -n "$OUT" ]; then printf '%s\n' "$OUT"; else echo "(无可读内核 OOM 日志，可能受 dmesg_restrict 限制)"; fi
`
		return fmt.Sprintf("LC_ALL=C sh -c %s", shellQuote(script)), nil

	case "disk_usage", "inode_usage":
		script := header + `echo "=== Disk Usage ==="
df -hT -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>&1 || df -h 2>&1 || true
echo "=== Inode Usage ==="
df -hi -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>&1 || df -i 2>&1 || true
echo "=== Top /var/log ==="
du -xh --max-depth=2 /var/log 2>/dev/null | sort -hr | head -n 15 || true
`
		return fmt.Sprintf("LC_ALL=C sh -c %s", shellQuote(script)), nil

	case "docker_unhealthy":
		script := header + `DK="docker"
if ! docker info >/dev/null 2>&1 && command -v sudo >/dev/null 2>&1 && sudo -n docker info >/dev/null 2>&1; then DK="sudo -n docker"; fi
echo "=== Abnormal Containers ==="
$DK ps -a --format "table {{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}" 2>&1 || true
for cid in $($DK ps -a --format "{{.Names}}|{{.State}}|{{.Status}}" 2>/dev/null | awk -F'|' '$2=="restarting" || ($2=="exited" && $3 !~ /Exited \(0\)/){print $1}' | head -n 3); do
  echo ""
  echo "=== docker logs --tail 50 $cid ==="
  $DK logs --tail 50 -- "$cid" 2>&1 || true
done
`
		return fmt.Sprintf("LC_ALL=C sh -c %s", shellQuote(script)), nil

	case "reboot_required":
		script := header + `echo "=== Running Kernel ==="
uname -r 2>&1 || true
echo "=== Installed Kernels ==="
ls -1t /boot/vmlinuz-* 2>/dev/null | head -n 6 || true
echo "=== Reboot Required Packages ==="
cat /var/run/reboot-required.pkgs /run/reboot-required.pkgs 2>/dev/null || echo "(无 reboot-required.pkgs 清单)"
`
		return fmt.Sprintf("LC_ALL=C sh -c %s", shellQuote(script)), nil

	case "ssh_auth":
		script := header + `echo "=== SSH Effective Auth Config ==="
if [ "$(id -u)" -eq 0 ] && command -v sshd >/dev/null 2>&1; then
  sshd -T 2>/dev/null | grep -E '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication) ' || true
else
  grep -hiE '^\s*(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication)\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true
fi
`
		return fmt.Sprintf("LC_ALL=C sh -c %s", shellQuote(script)), nil

	default:
		return "", fmt.Errorf("不支持的日志采集项: %s", id)
	}
}

// OpsHealthInspectIssueLogs collects AI-ready diagnostic logs for a specific health alert item.
func (m *Manager) OpsHealthInspectIssueLogs(ctx context.Context, sessionID, itemID, detail string) (string, error) {
	start := time.Now()
	cmd, err := buildIssueLogCommand(itemID, detail)
	if err != nil {
		return "", codedErr(diag.ErrRPCArgs, diagDomainOps, "health.logs.args", start, err)
	}
	cli, execCtx, cancel, err := m.sessionSSHClientForOps(ctx, sessionID, healthIssueLogTimeout)
	if err != nil {
		return "", codedErr(diag.ErrSSHOps, diagDomainOps, "health.logs.session", start, err)
	}
	defer cancel()

	out, runErr := runSSHExec(execCtx, cli, cmd, healthIssueLogTimeout, true)
	if runErr != nil && len(out) == 0 {
		return "", codedErr(diag.ErrSSHOps, diagDomainOps, "health.logs.exec", start, runErr)
	}
	logs := strings.TrimSpace(tailUTF8Safe(string(out), maxHealthIssueLogBytes))
	diagInfo(diagDomainOps, "health.logs", start, diagDetailf("item=%s bytes=%d", itemID, len(logs)))
	return logs, nil
}
