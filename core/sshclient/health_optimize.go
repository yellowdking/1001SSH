package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/ssh"
)

const (
	healthL1ActionTimeout = 60 * time.Second
	healthL2ActionTimeout = 10 * time.Minute
	maxHealthOutputBytes  = 16 * 1024
)

type healthActionSpec struct {
	ID      string
	Title   string
	Tier    models.HealthRiskTier
	Timeout time.Duration
	Script  string
}

var healthActionCatalog = map[string]healthActionSpec{
	"clean_journal": {
		ID:      "clean_journal",
		Title:   "清理系统日志",
		Tier:    models.HealthRiskL1,
		Timeout: healthL1ActionTimeout,
		Script: `set -e
mkdir -p /etc/systemd/journald.conf.d
printf "[Journal]\nSystemMaxUse=200M\n" >/etc/systemd/journald.conf.d/99-1001ssh.conf
journalctl --vacuum-size=200M
systemctl reload-or-restart systemd-journald 2>/dev/null || true
journalctl --disk-usage 2>/dev/null || true`,
	},
	"clean_pkg_cache": {
		ID:      "clean_pkg_cache",
		Title:   "清理软件包缓存",
		Tier:    models.HealthRiskL1,
		Timeout: healthL1ActionTimeout,
		Script: `set -e
if command -v apt-get >/dev/null 2>&1; then
  apt-get clean
  echo "已清理 APT 缓存"
elif command -v dnf >/dev/null 2>&1; then
  dnf clean packages -q
  echo "已清理 DNF 缓存"
elif command -v yum >/dev/null 2>&1; then
  yum clean packages -q
  echo "已清理 YUM 缓存"
elif command -v apk >/dev/null 2>&1; then
  apk cache clean
  echo "已清理 APK 缓存"
else
  echo "未识别到支持的包管理器" >&2
  exit 1
fi`,
	},
	"clean_docker_dangling": {
		ID:      "clean_docker_dangling",
		Title:   "清理 Docker 冗余缓存",
		Tier:    models.HealthRiskL1,
		Timeout: healthL1ActionTimeout,
		Script: `set -e
if ! command -v docker >/dev/null 2>&1; then
  echo "未安装 Docker" >&2
  exit 1
fi
docker image prune -f
docker builder prune -f`,
	},
	"create_swap": {
		ID:      "create_swap",
		Title:   "创建 2G Swap",
		Tier:    models.HealthRiskL1,
		Timeout: 90 * time.Second,
		Script: `set -e
if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || [ -f /proc/user_beancounters ]; then
  echo "容器环境不支持创建 Swap" >&2
  exit 1
fi
if [ -f /swapfile ] || [ "$(awk '/^SwapTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0)" -gt 0 ]; then
  echo "Swap 已存在，跳过创建"
  swapon --show 2>/dev/null || true
  exit 0
fi
AVAIL_KB=$(df -Pk / | awk 'NR==2{print $4}')
if [ "${AVAIL_KB:-0}" -lt 3145728 ]; then
  echo "根分区剩余空间不足 3GB，已取消创建 Swap" >&2
  exit 1
fi
cleanup_fail() { swapoff /swapfile 2>/dev/null || true; rm -f /swapfile; }
FSTYPE=$(df -T / 2>/dev/null | awk 'NR==2{print $2}')
if ! (
  if [ "$FSTYPE" = "btrfs" ]; then
    truncate -s 0 /swapfile
    chattr +C /swapfile 2>/dev/null || true
    dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  else
    fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  fi
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
); then
  cleanup_fail
  exit 1
fi
mkdir -p /var/backups/1001ssh
cp -a /etc/fstab "/var/backups/1001ssh/fstab.$(date +%Y%m%d%H%M%S).bak"
grep -q '^/swapfile ' /etc/fstab || printf "/swapfile none swap sw 0 0\n" >>/etc/fstab
swapon --show 2>/dev/null || free -h`,
	},
	"upgrade_security": {
		ID:      "upgrade_security",
		Title:   "安全更新（不含内核）",
		Tier:    models.HealthRiskL2,
		Timeout: healthL2ActionTimeout,
		Script: `set -e
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  PKGS=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | awk '/^Inst / && tolower($0) ~ /security/ && $2 !~ /^(linux-image|linux-headers|linux-generic|linux-virtual|linux-kbuild|linux-compiler|linux-support|linux-signed|linux-libc-dev)/ {print $2}' | tr '\n' ' ')
  if [ -z "$(echo "$PKGS" | tr -d ' ')" ]; then
    echo "当前无待安装的非内核安全更新"
    exit 0
  fi
  DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" install --only-upgrade $PKGS
elif command -v dnf >/dev/null 2>&1; then
  dnf -y upgrade --security --exclude='kernel*'
elif command -v yum >/dev/null 2>&1; then
  yum -y update --security --exclude='kernel*'
elif command -v apk >/dev/null 2>&1; then
  apk update -q && apk upgrade
else
  echo "当前发行版不支持自动安装安全更新" >&2
  exit 1
fi`,
	},
	"upgrade_kernel": {
		ID:      "upgrade_kernel",
		Title:   "内核更新",
		Tier:    models.HealthRiskL2,
		Timeout: healthL2ActionTimeout,
		Script: `set -e
BOOT_MNT=$(df -Pk /boot 2>/dev/null | awk 'NR==2{print $6}')
ROOT_MNT=$(df -Pk / 2>/dev/null | awk 'NR==2{print $6}')
if [ -n "$BOOT_MNT" ] && [ "$BOOT_MNT" != "$ROOT_MNT" ]; then
  BOOT_AVAIL_KB=$(df -Pk /boot 2>/dev/null | awk 'NR==2{print $4}')
  if [ "${BOOT_AVAIL_KB:-0}" -lt 153600 ]; then
    echo "/boot 分区剩余空间不足 150MB，已取消内核更新" >&2
    exit 1
  fi
fi
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  PKGS=$(apt-get -s -o Debug::NoLocking=true --with-new-pkgs upgrade 2>/dev/null | awk '/^Inst / && $2 ~ /^(linux-image|linux-headers|linux-generic|linux-virtual|linux-kbuild|linux-compiler|linux-support|linux-signed|linux-libc-dev)/ {print $2}' | tr '\n' ' ')
  if [ -z "$(echo "$PKGS" | tr -d ' ')" ]; then
    echo "当前无待安装的内核更新"
    exit 0
  fi
  DEBIAN_FRONTEND=noninteractive apt-get -y --with-new-pkgs -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" install $PKGS
elif command -v dnf >/dev/null 2>&1; then
  dnf -y upgrade 'kernel*'
elif command -v yum >/dev/null 2>&1; then
  yum -y update 'kernel*'
elif command -v apk >/dev/null 2>&1; then
  apk update -q && (apk upgrade linux-lts linux-virt 2>/dev/null || apk upgrade)
else
  echo "当前发行版不支持自动更新内核" >&2
  exit 1
fi`,
	},
	"upgrade_all": {
		ID:      "upgrade_all",
		Title:   "更新全部软件包",
		Tier:    models.HealthRiskL2,
		Timeout: healthL2ActionTimeout,
		Script: `set -e
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get -y --with-new-pkgs -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade
elif command -v dnf >/dev/null 2>&1; then
  dnf -y upgrade
elif command -v yum >/dev/null 2>&1; then
  yum -y update
elif command -v apk >/dev/null 2>&1; then
  apk update -q && apk upgrade
else
  echo "当前发行版不支持自动升级软件包" >&2
  exit 1
fi`,
	},
	"reboot_server": {
		ID:      "reboot_server",
		Title:   "重启服务器",
		Tier:    models.HealthRiskL3,
		Timeout: 15 * time.Second,
		Script: `set -e
nohup sh -c 'sleep 1; (systemctl reboot 2>/dev/null || reboot 2>/dev/null || shutdown -r now 2>/dev/null)' </dev/null >/dev/null 2>&1 &
echo "已发送重启指令，服务器将在 1 秒后重启"`,
	},
	"disable_ssh_password": {
		ID:      "disable_ssh_password",
		Title:   "关闭 SSH 密码登录",
		Tier:    models.HealthRiskL3,
		Timeout: 30 * time.Second,
		Script: `set -e
if ! grep -qE '^(ssh-|ecdsa-sha2-|sk-)' "$HOME/.ssh/authorized_keys" 2>/dev/null; then
  echo "未在 ~/.ssh/authorized_keys 检测到有效公钥，已中止关闭密码登录" >&2
  exit 1
fi
mkdir -p /var/backups/1001ssh
TS=$(date +%Y%m%d%H%M%S)
cp -a /etc/ssh/sshd_config "/var/backups/1001ssh/sshd_config.${TS}.bak"
DROPIN="/etc/ssh/sshd_config.d/00-1001ssh-auth.conf"
USED_DROPIN=0
if [ -d /etc/ssh/sshd_config.d ] && grep -qiE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config 2>/dev/null; then
  USED_DROPIN=1
  printf "PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nPermitRootLogin prohibit-password\n" >"$DROPIN"
  chmod 600 "$DROPIN"
else
  sed -i -E 's/^[#[:space:]]*PasswordAuthentication[[:space:]].*/PasswordAuthentication no/i; s/^[#[:space:]]*ChallengeResponseAuthentication[[:space:]].*/ChallengeResponseAuthentication no/i; s/^[#[:space:]]*KbdInteractiveAuthentication[[:space:]].*/KbdInteractiveAuthentication no/i; s/^[#[:space:]]*PermitRootLogin[[:space:]].*/PermitRootLogin prohibit-password/i' /etc/ssh/sshd_config
  grep -qiE '^\s*PasswordAuthentication\b' /etc/ssh/sshd_config || printf "\nPasswordAuthentication no\n" >>/etc/ssh/sshd_config
  grep -qiE '^\s*PermitRootLogin\b' /etc/ssh/sshd_config || printf "PermitRootLogin prohibit-password\n" >>/etc/ssh/sshd_config
fi
if command -v sshd >/dev/null 2>&1 && ! sshd -t 2>&1; then
  if [ "$USED_DROPIN" -eq 1 ]; then rm -f "$DROPIN"; else cp -a "/var/backups/1001ssh/sshd_config.${TS}.bak" /etc/ssh/sshd_config; fi
  echo "sshd 配置校验失败，已自动回滚" >&2
  exit 1
fi
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || kill -HUP "$(cat /run/sshd.pid /var/run/sshd.pid 2>/dev/null | head -n 1)" 2>/dev/null || true
echo "已关闭 SSH 密码登录，当前连接不受影响"`,
	},
}

func (m *Manager) OpsHealthOptimize(
	ctx context.Context,
	sessionID string,
	actionIDs []string,
	onProgress func(models.HealthActionProgressEvent),
) (models.HealthOptimizeResult, error) {
	start := time.Now()
	sid := strings.TrimSpace(sessionID)
	specs, err := validateHealthActionBatch(actionIDs)
	if err != nil {
		return models.HealthOptimizeResult{}, codedErr(diag.ErrRPCArgs, diagDomainOps, "health.opt.args", start, err)
	}

	results := make([]models.HealthActionResult, 0, len(specs))
	emit := func(ev models.HealthActionProgressEvent) {
		if onProgress != nil {
			onProgress(ev)
		}
	}

	for _, sp := range specs {
		stepStart := time.Now()
		emit(models.HealthActionProgressEvent{
			SessionID: sid,
			ActionID:  sp.ID,
			Title:     sp.Title,
			Status:    "running",
			Message:   "正在执行...",
		})

		var (
			out    []byte
			runErr error
		)
		if sp.ID == "disable_ssh_password" {
			out, runErr = m.execDisableSSHPasswordVerified(ctx, sid, sp.Script, sp.Timeout)
		} else {
			cli, execCtx, cancel, sErr := m.sessionSSHClientForOps(ctx, sid, sp.Timeout)
			if sErr != nil {
				results = append(results, models.HealthActionResult{
					ActionID:   sp.ID,
					Title:      sp.Title,
					OK:         false,
					DurationMs: time.Since(stepStart).Milliseconds(),
					Error:      sErr.Error(),
				})
				emit(models.HealthActionProgressEvent{
					SessionID: sid,
					ActionID:  sp.ID,
					Title:     sp.Title,
					Status:    "error",
					Error:     sErr.Error(),
					Done:      true,
				})
				break
			}
			execScript := sp.Script
			if sp.Tier == models.HealthRiskL2 {
				execScript = wrapDetachedPkgUpgrade(execScript)
			}
			cmd := buildPrivExecCmd(execScript)
			out, runErr = runSSHExec(execCtx, cli, cmd, sp.Timeout, true)
			cancel()
		}

		trimmedOut := strings.TrimSpace(tailUTF8Safe(string(out), maxHealthOutputBytes))
		if runErr != nil {
			var errText string
			if sp.Tier == models.HealthRiskL2 && isDetachedUpgradeInterrupt(runErr) {
				errText = "连接中断或等待超时，更新已在服务器后台继续执行，稍后刷新自检确认"
			} else {
				errText = formatExecError(sp.Title+"失败", out, runErr, 260).Error()
			}
			results = append(results, models.HealthActionResult{
				ActionID:   sp.ID,
				Title:      sp.Title,
				OK:         false,
				DurationMs: time.Since(stepStart).Milliseconds(),
				Output:     trimmedOut,
				Error:      errText,
			})
			emit(models.HealthActionProgressEvent{
				SessionID: sid,
				ActionID:  sp.ID,
				Title:     sp.Title,
				Status:    "error",
				Output:    trimmedOut,
				Error:     errText,
				Done:      true,
			})
			break
		}

		results = append(results, models.HealthActionResult{
			ActionID:   sp.ID,
			Title:      sp.Title,
			OK:         true,
			DurationMs: time.Since(stepStart).Milliseconds(),
			Output:     trimmedOut,
		})
		emit(models.HealthActionProgressEvent{
			SessionID: sid,
			ActionID:  sp.ID,
			Title:     sp.Title,
			Status:    "done",
			Message:   "已完成",
			Output:    trimmedOut,
			Done:      true,
		})
	}

	skipRecheck := len(results) == 1 && results[0].ActionID == "reboot_server" && results[0].OK
	var report models.ServerHealthReport
	if !skipRecheck {
		report, _ = m.OpsHealthCheck(ctx, sid, models.HealthCheckOptions{Deep: true})
	}
	diagInfo(diagDomainOps, "health.optimize", start, diagDetailf("actions=%d", len(results)))
	return models.HealthOptimizeResult{
		SessionID: sid,
		Results:   results,
		Report:    report,
	}, nil
}

func (m *Manager) sessionPeerHostKey(sessionID string) ssh.PublicKey {
	sess := m.getSession(strings.TrimSpace(sessionID))
	if sess == nil {
		return nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.dialRes != nil {
		return sess.dialRes.PeerHostKey
	}
	return nil
}

func (m *Manager) execDisableSSHPasswordVerified(ctx context.Context, sessionID, applyScript string, timeout time.Duration) ([]byte, error) {
	if m.store == nil {
		return nil, errors.New("保险库未就绪")
	}
	srvID := m.GetSessionServerID(sessionID)
	if srvID == "" {
		return nil, errors.New("无法识别当前会话对应的主机配置")
	}
	srv, err := m.store.GetServerInternal(srvID)
	if err != nil {
		return nil, fmt.Errorf("读取主机配置失败: %w", err)
	}
	keyID := strings.TrimSpace(srv.SSHKeyID)
	if keyID == "" {
		return nil, errors.New("当前主机未绑定本机私钥，请先点击「部署密钥」")
	}
	port := defaultPort(srv.Port)
	peerHostKey := m.sessionPeerHostKey(sessionID)

	// Step 1: Pre-verify key-only login in a silent background connection (auto-closed).
	if err := m.probeDeployedKey(ctx, srv, port, keyID, peerHostKey, 10*time.Second); err != nil {
		return []byte(fmt.Sprintf("前置后台密钥试连失败: %v", err)), errors.New("后台密钥试连失败，已中止关闭密码登录（请先点击「部署密钥」同步本机公钥）")
	}

	// Step 2: Apply sshd password-disable config with sshd -t check and reload.
	cli, execCtx, cancel, sErr := m.sessionSSHClientForOps(ctx, sessionID, timeout)
	if sErr != nil {
		return nil, sErr
	}
	out, runErr := runSSHExec(execCtx, cli, buildPrivExecCmd(applyScript), timeout, true)
	cancel()
	if runErr != nil {
		return out, runErr
	}

	// Step 3: Post-verify key-only login after sshd reload; auto-rollback if it fails.
	if verifyErr := m.probeDeployedKey(ctx, srv, port, keyID, peerHostKey, 10*time.Second); verifyErr != nil {
		rbCli, rbCtx, rbCancel, rbSessErr := m.sessionSSHClientForOps(context.Background(), sessionID, 20*time.Second)
		if rbSessErr == nil {
			rbScript := `rm -f /etc/ssh/sshd_config.d/00-1001ssh-auth.conf
LATEST=$(ls -1t /var/backups/1001ssh/sshd_config.*.bak 2>/dev/null | head -n 1)
[ -n "$LATEST" ] && cp -a "$LATEST" /etc/ssh/sshd_config
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || true`
			_, _ = runSSHExec(rbCtx, rbCli, buildPrivExecCmd(rbScript), 20*time.Second, true)
			rbCancel()
		}
		return []byte(fmt.Sprintf("重载后后台密钥复验失败: %v", verifyErr)), errors.New("关闭密码后后台密钥复验失败，已自动回滚配置")
	}

	// Step 4: Ensure local vault record is switched to pure key auth.
	if srv.AuthType != models.AuthKey {
		_ = m.store.ApplyHardenedKeyDeploy(srv.ID, keyID, 0)
	}
	msg := strings.TrimSpace(string(out))
	if msg != "" {
		msg += "\n"
	}
	msg += "✓ 后台密钥试连通过并已关闭测试连接"
	return []byte(msg), nil
}

func validateHealthActionBatch(actionIDs []string) ([]healthActionSpec, error) {
	if len(actionIDs) == 0 {
		return nil, errors.New("未选择任何优化项")
	}
	seen := make(map[string]bool, len(actionIDs))
	specs := make([]healthActionSpec, 0, len(actionIDs))
	hasStandalone := false
	for _, raw := range actionIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		sp, ok := healthActionCatalog[id]
		if !ok {
			return nil, fmt.Errorf("不支持的优化项: %s", id)
		}
		if sp.Tier == models.HealthRiskL2 || sp.Tier == models.HealthRiskL3 {
			hasStandalone = true
		}
		seen[id] = true
		specs = append(specs, sp)
	}
	if len(specs) == 0 {
		return nil, errors.New("未选择任何有效优化项")
	}
	if hasStandalone && len(specs) > 1 {
		return nil, errors.New("系统更新或高风险操作需单独确认执行，不可与其他项合并批量执行")
	}
	return specs, nil
}

func wrapDetachedPkgUpgrade(innerScript string) string {
	return `PIDF=/tmp/1001ssh-pkg-upgrade.pid
LOGF=/tmp/1001ssh-pkg-upgrade.log
RCF=/tmp/1001ssh-pkg-upgrade.rc
SCRF=/tmp/1001ssh-pkg-upgrade.sh
if [ -f "$PIDF" ]; then
  OLD_PID=$(cat "$PIDF" 2>/dev/null || true)
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    echo "系统更新正在后台进行中，请稍后刷新自检查看结果" >&2
    exit 1
  fi
fi
rm -f "$RCF" "$LOGF"
cat <<'__GSSH_UPG_EOF__' >"$SCRF"
` + strings.TrimSpace(innerScript) + `
__GSSH_UPG_EOF__
chmod 700 "$SCRF"
RUNNER='trap "" HUP PIPE; printf "%s\n" "$$" >"$4"; sh "$1" >"$2" 2>&1; RC=$?; printf "%s\n" "$RC" >"$3"; rm -f "$1" "$4"'
if command -v nohup >/dev/null 2>&1; then
  nohup sh -c "$RUNNER" _ "$SCRF" "$LOGF" "$RCF" "$PIDF" </dev/null >/dev/null 2>&1 &
else
  sh -c "$RUNNER" _ "$SCRF" "$LOGF" "$RCF" "$PIDF" </dev/null >/dev/null 2>&1 &
fi
UPG_PID=$!
wait "$UPG_PID" 2>/dev/null || true
[ -f "$LOGF" ] && tail -n 120 "$LOGF"
RC=$(cat "$RCF" 2>/dev/null || echo 1)
rm -f "$PIDF"
exit "$RC"`
}

func isDetachedUpgradeInterrupt(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, token := range []string{"deadline exceeded", "closed", "broken pipe", "connection reset", "eof"} {
		if strings.Contains(low, token) {
			return true
		}
	}
	return false
}
