package setip

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
)

type legacySnapshotRecord struct {
	ServerID   string                   `json:"serverId"`
	SavedAt    string                   `json:"savedAt"`
	OldVersion string                   `json:"oldVersion"`
	Arch       string                   `json:"arch"`
	RawConf    string                   `json:"rawConf"`
	Plan       models.SetipLegacyUpgradePlan `json:"plan"`
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func pendingLegacyBackupPath(cacheDir, serverID string) string {
	if strings.TrimSpace(cacheDir) == "" {
		return ""
	}
	return filepath.Join(cacheDir, "legacy-backups", "pending-"+sanitizeBackupID(serverID)+".json")
}

func loadPendingLegacySnapshot(cacheDir, serverID string) (legacySnapshotRecord, bool) {
	p := pendingLegacyBackupPath(cacheDir, serverID)
	if p == "" {
		return legacySnapshotRecord{}, false
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return legacySnapshotRecord{}, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return legacySnapshotRecord{}, false
	}
	var rec legacySnapshotRecord
	if json.Unmarshal(raw, &rec) != nil {
		return legacySnapshotRecord{}, false
	}
	if strings.TrimSpace(rec.RawConf) == "" && !rec.Plan.HasLegacyConf &&
		len(rec.Plan.Rules) == 0 && len(rec.Plan.Forwards) == 0 && len(rec.Plan.NPMGroups) == 0 {
		return legacySnapshotRecord{}, false
	}
	return rec, true
}

// HasPendingLegacyUpgrade reports whether an unfinished legacy->v3 migration snapshot exists locally.
func HasPendingLegacyUpgrade(cacheDir, serverID string) bool {
	_, ok := loadPendingLegacySnapshot(cacheDir, serverID)
	return ok
}

func probeLegacyRemoteSnapshot(ctx context.Context, exec SessionExecutor, sessionID string) (arch, oldVer string, hasBin, hasConf, hasV3TOML bool, rawConf, sshPorts string, err error) {
	probeScript := `
run_ro() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; elif command -v sudo >/dev/null 2>&1; then sudo -n "$@" 2>/dev/null || "$@"; else "$@"; fi
}
ARCH="$(uname -m 2>/dev/null || true)"
HAS_BIN=0
OLD_VER=""
if [ -x /usr/local/bin/setip ]; then
  HAS_BIN=1
  OLD_VER="$(/usr/local/bin/setip --version 2>/dev/null | head -n 1 | sed 's/^setip[[:space:]]*//')"
fi
HAS_CONF=0
if run_ro test -f /opt/geoip/geoip.conf 2>/dev/null; then
  HAS_CONF=1
fi
HAS_TOML=0
if run_ro test -f /opt/geoip/config.toml 2>/dev/null; then
  HAS_TOML=1
fi
SSH_PORTS=""
if [ -n "${SSH_CONNECTION:-}" ]; then
  SSH_PORTS="$(printf '%s' "$SSH_CONNECTION" | awk '{print $4}')"
fi
if [ -r /etc/ssh/sshd_config ]; then
  P_CFG="$(awk 'tolower($1)=="port" && $2 ~ /^[0-9]+$/ {print $2}' /etc/ssh/sshd_config 2>/dev/null | tr '\n' ' ')"
  SSH_PORTS="$SSH_PORTS $P_CFG"
fi
printf '__LEG_META__|%s|%s|%s|%s|%s|%s\n' "$ARCH" "$OLD_VER" "$HAS_BIN" "$HAS_CONF" "$SSH_PORTS" "$HAS_TOML"
printf '__LEG_CONF_START__\n'
if [ "$HAS_CONF" -eq 1 ]; then
  run_ro cat /opt/geoip/geoip.conf 2>/dev/null || true
fi
printf '\n__LEG_CONF_END__\n'
`
	outBytes, err := exec.ExecOnSession(ctx, sessionID, strings.TrimSpace(probeScript), nil, 20*time.Second)
	if err != nil {
		return "", "", false, false, false, "", "", fmt.Errorf("检查旧版 setip 状态失败: %w", err)
	}
	outText := strings.ReplaceAll(string(outBytes), "\r\n", "\n")
	if idx := strings.Index(outText, "__LEG_META__|"); idx >= 0 {
		line, _, _ := strings.Cut(outText[idx:], "\n")
		parts := strings.Split(line, "|")
		if len(parts) >= 6 {
			arch = strings.TrimSpace(parts[1])
			oldVer = NormalizeSetipVersion(parts[2])
			hasBin = strings.TrimSpace(parts[3]) == "1"
			hasConf = strings.TrimSpace(parts[4]) == "1"
			sshPorts = strings.TrimSpace(parts[5])
		}
		if len(parts) >= 7 {
			hasV3TOML = strings.TrimSpace(parts[6]) == "1"
		}
	}
	rawConf = extractSection(outText, "__LEG_CONF_START__", "__LEG_CONF_END__")
	return arch, oldVer, hasBin, hasConf, hasV3TOML, rawConf, sshPorts, nil
}

func buildLegacyUpgradePlan(
	savedCfg models.SetipServerConfig,
	arch, oldVer string,
	hasBin, hasConf bool,
	rawConf, sshPortsRaw string,
) (models.SetipLegacyUpgradePlan, parsedGeoipConf, error) {
	normArch, err := NormalizeLinuxArch(arch)
	if err != nil {
		return models.SetipLegacyUpgradePlan{}, parsedGeoipConf{}, err
	}
	conf := parseGeoipConf(rawConf)
	plan := models.SetipLegacyUpgradePlan{
		ServerID:      savedCfg.ServerID,
		OldVersion:    oldVer,
		TargetVersion: LatestKnownSetipVersion,
		Arch:          normArch,
		Mode:          savedCfg.Mode,
		HasLegacyConf: hasConf,
		HasLegacyBin:  hasBin,
	}
	if conf.found {
		plan.Rules = append([]models.SetipRuleSpec(nil), conf.rules...)
		plan.Forwards = append([]models.SetipPortForwardSpec(nil), conf.forwards...)
		for _, g := range conf.npmGroups {
			name, regs, st, gErr := parseNPMGroupSpec(g)
			if gErr != nil {
				return models.SetipLegacyUpgradePlan{}, parsedGeoipConf{}, fmt.Errorf("解析旧版 NPM 组 %q 失败: %w", g, gErr)
			}
			plan.NPMGroups = append(plan.NPMGroups, models.SetipLegacyNPMGroup{
				Name:    name,
				Regions: regs,
				Enabled: st != "off",
			})
		}
		plan.WhitelistV4 = conf.whitelistV4
		plan.WhitelistV6 = conf.whitelistV6
		plan.EnableFW = conf.enableFW
		plan.EnablePF = conf.enablePF
		plan.EnableNPM = conf.enableNPM
		plan.EnableCron = conf.enableCron
		if plan.Mode != models.SetipModeLocal && plan.Mode != models.SetipModeServer {
			if conf.enableCron {
				plan.Mode = models.SetipModeServer
			} else {
				plan.Mode = models.SetipModeLocal
			}
		}
	} else {
		plan.Rules = append([]models.SetipRuleSpec(nil), savedCfg.Rules...)
		plan.Forwards = append([]models.SetipPortForwardSpec(nil), savedCfg.Forwards...)
		for _, g := range savedCfg.NPMGroups {
			name, regs, st, gErr := parseNPMGroupSpec(g)
			if gErr != nil {
				return models.SetipLegacyUpgradePlan{}, parsedGeoipConf{}, fmt.Errorf("解析旧版 NPM 组 %q 失败: %w", g, gErr)
			}
			plan.NPMGroups = append(plan.NPMGroups, models.SetipLegacyNPMGroup{
				Name:    name,
				Regions: regs,
				Enabled: st != "off",
			})
		}
		plan.WhitelistV4 = savedCfg.WhitelistV4
		plan.WhitelistV6 = savedCfg.WhitelistV6
		plan.EnableNPM = savedCfg.EnableNPM
		plan.EnableFW = len(plan.Rules) > 0
		plan.EnablePF = len(plan.Forwards) > 0
	}
	if plan.Mode != models.SetipModeServer {
		plan.Mode = models.SetipModeLocal
	}
	if plan.Rules == nil {
		plan.Rules = []models.SetipRuleSpec{}
	}

	// Check if any active FW rule covers detected SSH ports
	sshSet := map[int]bool{22: true}
	for _, tok := range strings.Fields(sshPortsRaw) {
		if p, pErr := strconv.Atoi(tok); pErr == nil && p >= 1 && p <= 65535 {
			sshSet[p] = true
		}
	}
	for _, r := range plan.Rules {
		if !r.Enabled {
			continue
		}
		for _, pTok := range strings.Fields(normalizeWhitespaceList(r.Ports)) {
			if ruleCoversAnyPort(pTok, sshSet) {
				plan.Warnings = append(plan.Warnings, "规则涉及 SSH 端口，升级过程将自动保留连接并在确认后生效")
				break
			}
		}
		if len(plan.Warnings) > 0 {
			break
		}
	}

	return plan, conf, nil
}

func ruleCoversAnyPort(portSpec string, targets map[int]bool) bool {
	if strings.Contains(portSpec, "-") {
		aStr, bStr, ok := strings.Cut(portSpec, "-")
		if !ok {
			return false
		}
		a, err1 := strconv.Atoi(aStr)
		b, err2 := strconv.Atoi(bStr)
		if err1 != nil || err2 != nil {
			return false
		}
		for p := range targets {
			if p >= a && p <= b {
				return true
			}
		}
		return false
	}
	p, err := strconv.Atoi(portSpec)
	return err == nil && targets[p]
}

func buildPlanFromPendingSnapshot(
	snap legacySnapshotRecord,
	savedCfg models.SetipServerConfig,
	arch string,
	hasBin bool,
	sshPorts string,
) (models.SetipLegacyUpgradePlan, parsedGeoipConf, error) {
	if strings.TrimSpace(snap.RawConf) != "" {
		return buildLegacyUpgradePlan(savedCfg, arch, snap.OldVersion, hasBin, true, snap.RawConf, sshPorts)
	}
	normArch, err := NormalizeLinuxArch(arch)
	if err != nil {
		return models.SetipLegacyUpgradePlan{}, parsedGeoipConf{}, err
	}
	plan := snap.Plan
	plan.ServerID = savedCfg.ServerID
	plan.TargetVersion = LatestKnownSetipVersion
	plan.Arch = normArch
	plan.HasLegacyBin = hasBin
	if savedCfg.Mode == models.SetipModeLocal || savedCfg.Mode == models.SetipModeServer {
		plan.Mode = savedCfg.Mode
	}
	if plan.Mode != models.SetipModeServer {
		plan.Mode = models.SetipModeLocal
	}
	if plan.Rules == nil {
		plan.Rules = []models.SetipRuleSpec{}
	}
	return plan, parsedGeoipConf{}, nil
}

// PreviewLegacyUpgrade inspects a legacy server and returns the recorded rules & migration plan without modifying the server.
func PreviewLegacyUpgrade(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	savedCfg models.SetipServerConfig,
) (models.SetipLegacyUpgradePlan, error) {
	return PreviewLegacyUpgradeWithCache(ctx, exec, sessionID, "", savedCfg)
}

// PreviewLegacyUpgradeWithCache inspects a legacy server and falls back to any pending local upgrade snapshot if geoip.conf was already cleaned.
func PreviewLegacyUpgradeWithCache(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	cacheDir string,
	savedCfg models.SetipServerConfig,
) (models.SetipLegacyUpgradePlan, error) {
	if exec == nil {
		return models.SetipLegacyUpgradePlan{}, errors.New("SSH 会话执行器未就绪")
	}
	arch, oldVer, hasBin, hasConf, _, rawConf, sshPorts, err := probeLegacyRemoteSnapshot(ctx, exec, sessionID)
	if err != nil {
		return models.SetipLegacyUpgradePlan{}, err
	}
	if !hasConf {
		if snap, ok := loadPendingLegacySnapshot(cacheDir, savedCfg.ServerID); ok {
			plan, _, pErr := buildPlanFromPendingSnapshot(snap, savedCfg, arch, hasBin, sshPorts)
			if pErr != nil {
				return models.SetipLegacyUpgradePlan{}, pErr
			}
			plan.Warnings = append([]string{"检测到未完成的上次升级，将从本地备份恢复旧版规则"}, plan.Warnings...)
			return plan, nil
		}
	}
	plan, _, err := buildLegacyUpgradePlan(savedCfg, arch, oldVer, hasBin, hasConf, rawConf, sshPorts)
	return plan, err
}

// RunLegacyUpgrade backs up legacy rules locally, cleans all legacy v1/v2 artifacts without SSH lockout,
// installs v3, replays each rule via v3 CLI, applies safely (no --force), verifies SSH, and confirms.
func RunLegacyUpgrade(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	savedCfg models.SetipServerConfig,
	mode models.SetipRunMode,
	combos []models.SetipComboPreset,
	onProgress func(models.SetipLegacyUpgradeProgressEvent),
) (models.SetipLegacyUpgradeResult, error) {
	return RunLegacyUpgradeWithSources(ctx, exec, sessionID, proxyCfg, cacheDir, savedCfg, mode, combos, defaultUpstreamSources(), onProgress)
}

// RunLegacyUpgradeWithSources is the testable core of RunLegacyUpgrade with configurable UpstreamSources.
func RunLegacyUpgradeWithSources(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	savedCfg models.SetipServerConfig,
	mode models.SetipRunMode,
	combos []models.SetipComboPreset,
	sources UpstreamSources,
	onProgress func(models.SetipLegacyUpgradeProgressEvent),
) (models.SetipLegacyUpgradeResult, error) {
	if exec == nil {
		return models.SetipLegacyUpgradeResult{}, errors.New("SSH 会话执行器未就绪")
	}
	if strings.TrimSpace(cacheDir) == "" {
		return models.SetipLegacyUpgradeResult{}, errors.New("缓存目录不能为空")
	}
	emit := func(stage string, pct int, msg string, done bool, errMsg string) {
		if onProgress != nil {
			onProgress(models.SetipLegacyUpgradeProgressEvent{
				SessionID: sessionID,
				ServerID:  savedCfg.ServerID,
				Stage:     stage,
				Percent:   pct,
				Message:   msg,
				Done:      done,
				Error:     errMsg,
			})
		}
	}

	// Stage 1: Snapshot legacy config (or resume pending snapshot) + write local backup BEFORE any changes
	emit("snapshot", 10, "正在读取并备份旧版规则...", false, "")
	arch, oldVer, hasBin, hasConf, hasV3TOML, rawConf, sshPorts, err := probeLegacyRemoteSnapshot(ctx, exec, sessionID)
	if err != nil {
		emit("error", 0, "读取旧版配置失败", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	}
	if mode == models.SetipModeServer || mode == models.SetipModeLocal {
		savedCfg.Mode = mode
	}

	var (
		plan               models.SetipLegacyUpgradePlan
		parsedLegacy       parsedGeoipConf
		backupPath         string
		resumedFromPending bool
	)
	pendingPath := pendingLegacyBackupPath(cacheDir, savedCfg.ServerID)

	if hasConf {
		plan, parsedLegacy, err = buildLegacyUpgradePlan(savedCfg, arch, oldVer, hasBin, hasConf, rawConf, sshPorts)
		if err != nil {
			emit("error", 0, "解析旧版配置失败", true, err.Error())
			return models.SetipLegacyUpgradeResult{}, err
		}
	} else if snap, hasPending := loadPendingLegacySnapshot(cacheDir, savedCfg.ServerID); hasPending {
		resumedFromPending = true
		if strings.TrimSpace(snap.RawConf) != "" {
			rawConf = snap.RawConf
		}
		plan, parsedLegacy, err = buildPlanFromPendingSnapshot(snap, savedCfg, arch, hasBin, sshPorts)
		if err != nil {
			emit("error", 0, "恢复本地规则备份失败", true, err.Error())
			return models.SetipLegacyUpgradeResult{}, err
		}
		backupPath = pendingPath
	} else if (oldVer != "" && !isVersionMajorLessThan(oldVer, 3)) || hasV3TOML {
		verDisplay := oldVer
		if verDisplay == "" {
			verDisplay = "3.x"
		}
		err = fmt.Errorf("服务器已是 setip v%s 且未检测到旧版配置或待恢复备份，已中止升级以避免清空现有规则", verDisplay)
		emit("error", 0, "已中止重复升级", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	} else {
		plan, parsedLegacy, err = buildLegacyUpgradePlan(savedCfg, arch, oldVer, hasBin, hasConf, rawConf, sshPorts)
		if err != nil {
			emit("error", 0, "解析旧版配置失败", true, err.Error())
			return models.SetipLegacyUpgradeResult{}, err
		}
	}
	effectiveMode := plan.Mode

	if !resumedFromPending {
		backupName := fmt.Sprintf("%s-%s.json", sanitizeBackupID(savedCfg.ServerID), time.Now().UTC().Format("20060102T150405Z"))
		backupPath = filepath.Join(cacheDir, "legacy-backups", backupName)
		snapRec := legacySnapshotRecord{
			ServerID:   savedCfg.ServerID,
			SavedAt:    time.Now().UTC().Format(time.RFC3339),
			OldVersion: plan.OldVersion,
			Arch:       plan.Arch,
			RawConf:    rawConf,
			Plan:       plan,
		}
		b, mErr := json.MarshalIndent(snapRec, "", "  ")
		if mErr != nil {
			emit("error", 0, "序列化本地规则备份失败", true, mErr.Error())
			return models.SetipLegacyUpgradeResult{}, fmt.Errorf("序列化本地规则备份失败: %w", mErr)
		}
		if wErr := writeFileAtomic(backupPath, b, 0o600); wErr != nil {
			emit("error", 0, "保存本地规则备份失败", true, wErr.Error())
			return models.SetipLegacyUpgradeResult{}, fmt.Errorf("保存本地规则备份失败: %w", wErr)
		}
		hasPayload := hasConf || len(plan.Rules) > 0 || len(plan.Forwards) > 0 || len(plan.NPMGroups) > 0
		if hasPayload && pendingPath != "" {
			if wErr := writeFileAtomic(pendingPath, b, 0o600); wErr != nil {
				emit("error", 0, "保存断点续传备份失败", true, wErr.Error())
				return models.SetipLegacyUpgradeResult{}, fmt.Errorf("保存断点续传备份失败: %w", wErr)
			}
		}
	}

	// Stage 2: Pre-fetch v3 binary & signed GeoIP lists BEFORE cleaning old version on server
	emit("prepare", 25, "正在准备新版程序与名单...", false, "")
	var pushedAt string
	var status models.SetipListCacheStatus
	if effectiveMode == models.SetipModeLocal {
		tmpCfg := models.SetipServerConfig{
			ServerID:    savedCfg.ServerID,
			Mode:        effectiveMode,
			Rules:       plan.Rules,
			Forwards:    plan.Forwards,
			WhitelistV4: plan.WhitelistV4,
			WhitelistV6: plan.WhitelistV6,
			EnableNPM:   plan.EnableNPM,
		}
		activeRegions := collectActiveRuleRegions(tmpCfg)
		status, err = RefreshLocalListsWithSources(ctx, proxyCfg, cacheDir, combos, activeRegions, sources)
		if err != nil {
			emit("error", 0, "下载新版 IP 名单失败（未改动服务器）", true, err.Error())
			return models.SetipLegacyUpgradeResult{}, err
		}
		if _, _, _, bErr := EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, plan.Arch, sources); bErr != nil {
			emit("error", 0, "下载新版程序失败（未改动服务器）", true, bErr.Error())
			return models.SetipLegacyUpgradeResult{}, bErr
		}
	} else {
		if _, _, _, bErr := EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, plan.Arch, sources); bErr != nil {
			// Non-fatal in server mode only if server itself can download; still warn cleanly
			_ = bErr
		}
	}

	// Stage 3: Thorough zero-lockout cleanup of legacy v1/v2 on server
	emit("cleanup", 45, "正在清理旧版规则与残留...", false, "")
	cleanupScript := `
set -eu
# 1. Flush setip nftables tables first (default policy accept, zero SSH lockout)
if command -v nft >/dev/null 2>&1; then
  nft delete table inet setip_geoip 2>/dev/null || true
  nft delete table ip setip_forward 2>/dev/null || true
  nft delete table ip6 setip_geoip 2>/dev/null || true
fi

# 2. Remove legacy v1 iptables / ipset / forward-compat rules
for bin in iptables iptables-nft iptables-legacy ip6tables; do
  command -v "$bin" >/dev/null 2>&1 || continue
  for ch in INPUT DOCKER-USER FORWARD; do
    while "$bin" -S "$ch" 2>/dev/null | grep -qE 'SETIP_GEOIP|GEOIP_FILTER|setip-forward'; do
      RULE_LINE="$("$bin" -S "$ch" 2>/dev/null | grep -E 'SETIP_GEOIP|GEOIP_FILTER|setip-forward' | head -n 1)"
      [ -n "$RULE_LINE" ] || break
      DEL_ARGS="$(printf '%s' "${RULE_LINE#-A }" | sed 's/"//g')"
      # shellcheck disable=SC2086
      "$bin" -D $DEL_ARGS 2>/dev/null || break
    done
  done
  for custom_ch in SETIP_GEOIP GEOIP_FILTER; do
    "$bin" -F "$custom_ch" 2>/dev/null || true
    "$bin" -X "$custom_ch" 2>/dev/null || true
  done
done
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --direct --remove-rule ipv4 filter FORWARD 0 -m connmark --mark 0x5e710000/0xffff0000 -m comment --comment setip-forward -j ACCEPT 2>/dev/null || true
  firewall-cmd --permanent --direct --remove-rule ipv4 filter FORWARD 0 -m connmark --mark 0x5e710000/0xffff0000 -m comment --comment setip-forward -j ACCEPT 2>/dev/null || true
fi
if command -v ipset >/dev/null 2>&1; then
  for sname in $(ipset list -n 2>/dev/null | grep -E '^(setip_|geoip_)' || true); do
    ipset destroy "$sname" 2>/dev/null || true
  done
fi

# 3. Stop, disable, and delete legacy systemd units
if command -v systemctl >/dev/null 2>&1; then
  for unit in setip-geoip.service setip-update.timer setip-update.service setip-pf-refresh.timer setip-pf-refresh.service geoip-firewall.service; do
    systemctl disable --now "$unit" 2>/dev/null || true
    rm -f "/etc/systemd/system/${unit}"
  done
  systemctl daemon-reload 2>/dev/null || true
fi

# 4. Strip legacy crontab entries & cron.d files
if command -v crontab >/dev/null 2>&1; then
  CRON_TMP="$(mktemp)"
  crontab -l 2>/dev/null | grep -vE 'setip-geoip-auto-update|setip-pf-dns-refresh|/usr/local/bin/setip|/opt/geoip/' > "$CRON_TMP" || true
  crontab "$CRON_TMP" 2>/dev/null || true
  rm -f "$CRON_TMP"
fi
rm -f /etc/cron.d/setip* /etc/sysctl.d/99-zzz-setip-forward.conf

# 5. Remove legacy binaries & /opt/geoip directory completely
rm -f /usr/local/bin/setip /usr/local/bin/setip.sh
rm -rf /opt/geoip

if [ -e /usr/local/bin/setip ] || [ -e /opt/geoip ]; then
  echo "旧版残留未完全清除" >&2
  exit 1
fi

# 6. Migrate legacy NPM geoip/*.conf headers so setip v3 recognizes them as managed
NPM_OUT_DIR=__NPM_OUT_DIR__
case "$NPM_OUT_DIR" in
  ""|"/"|"/etc"|"/opt"|"/usr"|"/var"|"/root"|"/home"|"/bin"|"/sbin"|"/lib")
    ;;
  *)
    if [ -d "$NPM_OUT_DIR" ]; then
      for f in "$NPM_OUT_DIR"/*.conf; do
        [ -f "$f" ] || continue
        [ ! -L "$f" ] || continue
        if head -n 5 "$f" 2>/dev/null | grep -q '^# Generated by setip'; then
          continue
        fi
        if head -n 1 "$f" 2>/dev/null | grep -q '^# GeoIP:'; then
          TMP_NPM="${f}.gssh_mig.$$"
          { printf '# Generated by setip\n'; cat "$f"; } > "$TMP_NPM"
          chmod --reference="$f" "$TMP_NPM" 2>/dev/null || chmod 0644 "$TMP_NPM"
          mv -f "$TMP_NPM" "$f"
        fi
      done
    fi
    ;;
esac
`
	npmOutDir := "/opt/npm/data/geoip"
	if parsedLegacy.found && strings.TrimSpace(parsedLegacy.npmOutDir) != "" {
		npmOutDir = strings.TrimSpace(parsedLegacy.npmOutDir)
	}
	cleanupScript = strings.ReplaceAll(cleanupScript, "__NPM_OUT_DIR__", shellSingleQuote(npmOutDir))
	if out, cErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(cleanupScript)), nil, 90*time.Second); cErr != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			err = fmt.Errorf("清理旧版残留失败: %s (%w)", msg, cErr)
		} else {
			err = fmt.Errorf("清理旧版残留失败: %w", cErr)
		}
		emit("error", 0, "清理旧版残留失败", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	}

	// Stage 4: Install clean v3 binary (and signed cache in local mode)
	emit("install", 60, "正在安装新版 setip...", false, "")
	if effectiveMode == models.SetipModeLocal {
		pushedAt, err = pushCacheBundleToServerWithSources(ctx, exec, sessionID, proxyCfg, cacheDir, plan.Arch, sources)
		if err != nil {
			emit("error", 0, "安装新版程序失败", true, err.Error())
			return models.SetipLegacyUpgradeResult{}, err
		}
	} else {
		if iErr := installSetipV3OnServer(ctx, exec, sessionID, proxyCfg, cacheDir, plan.Arch, sources); iErr != nil {
			emit("error", 0, "安装新版程序失败", true, iErr.Error())
			return models.SetipLegacyUpgradeResult{}, iErr
		}
	}

	verOut, vErr := exec.ExecOnSession(ctx, sessionID, "/usr/local/bin/setip --version", nil, 10*time.Second)
	newVer := NormalizeSetipVersion(string(verOut))
	if vErr != nil || isVersionMajorLessThan(newVer, 3) || newVer == "" {
		err = fmt.Errorf("校验新版 setip 版本失败: %q (%v)", strings.TrimSpace(string(verOut)), vErr)
		emit("error", 0, "校验新版程序失败", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	}

	// Stage 5: Write base config.toml (empty rules) & replay each recorded rule via v3 CLI
	emit("replay", 80, "正在迁移并逐条添加规则...", false, "")
	baseTOML := defaultParsedConfigTOML()
	if parsedLegacy.found {
		baseTOML.found = true
		baseTOML.proxy = parsedLegacy.proxy
		if parsedLegacy.baseURL != "" && !strings.Contains(parsedLegacy.baseURL, "metowolf.github.io") {
			baseTOML.baseURL = parsedLegacy.baseURL
		}
		baseTOML.localAllow = !strings.EqualFold(parsedLegacy.localAllow, "no")
		if parsedLegacy.ipv6Mode == "drop" || parsedLegacy.ipv6Mode == "ignore" || parsedLegacy.ipv6Mode == "allow" {
			baseTOML.ipv6Mode = parsedLegacy.ipv6Mode
		}
		baseTOML.sshRollback = !strings.EqualFold(parsedLegacy.sshRollback, "no")
		if t, tErr := strconv.Atoi(parsedLegacy.sshTimeout); tErr == nil && t >= 15 && t <= 600 {
			baseTOML.sshTimeout = t
		}
		baseTOML.pfDNSCron = parsedLegacy.pfDNSCron
		baseTOML.npmRuntime = parsedLegacy.npmRuntime
		baseTOML.npmContainer = parsedLegacy.npmContainer
		baseTOML.npmOutDir = parsedLegacy.npmOutDir
		baseTOML.npmIncludePref = parsedLegacy.npmIncludePref
		baseTOML.npmAllProv = !strings.EqualFold(parsedLegacy.npmAllProv, "no")
		if parsedLegacy.cronSchedule != "" {
			baseTOML.cronSchedule = parsedLegacy.cronSchedule
		}
	}
	baseTOML.fwEnabled = plan.EnableFW || len(plan.Rules) > 0
	baseTOML.pfEnabled = plan.EnablePF || len(plan.Forwards) > 0

	baseCfgOnly := models.SetipServerConfig{
		ServerID:    savedCfg.ServerID,
		Mode:        effectiveMode,
		WhitelistV4: plan.WhitelistV4,
		WhitelistV6: plan.WhitelistV6,
		EnableNPM:   plan.EnableNPM,
	}
	enableCron := effectiveMode == models.SetipModeServer && plan.EnableCron
	baseTOMLText, err := buildConfigTOML(baseCfgOnly, baseTOML, enableCron)
	if err != nil {
		emit("error", 0, "生成新版基础配置失败", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	}

	var replayCmds []string
	replayCmds = append(replayCmds,
		"set -eu",
		"mkdir -p /opt/geoip /opt/geoip/cache",
		fmt.Sprintf("printf '%%s' %s | base64 -d > /opt/geoip/.config.toml.gssh.$$", shellSingleQuote(base64.StdEncoding.EncodeToString([]byte(baseTOMLText)))),
		"chmod 0600 /opt/geoip/.config.toml.gssh.$$",
		"mv -f /opt/geoip/.config.toml.gssh.$$ /opt/geoip/config.toml",
	)

	var disabledFW []models.SetipRuleSpec
	var disabledPF []models.SetipPortForwardSpec
	var disabledNPM []models.SetipLegacyNPMGroup
	fwMigrated, pfMigrated, npmMigrated := 0, 0, 0

	for _, r := range plan.Rules {
		if !r.Enabled {
			disabledFW = append(disabledFW, r)
			continue
		}
		toks, _, rErr := NormalizeRegionTokens(r.Regions)
		if rErr != nil {
			emit("error", 0, "迁移防火墙规则失败", true, rErr.Error())
			return models.SetipLegacyUpgradeResult{}, rErr
		}
		portsCSV := strings.Join(strings.Fields(normalizeWhitespaceList(r.Ports)), ",")
		if portsCSV == "" {
			continue
		}
		replayCmds = append(replayCmds,
			fmt.Sprintf("/usr/local/bin/setip fw add %s %s --json >/dev/null", shellSingleQuote(strings.Join(toks, ",")), shellSingleQuote(portsCSV)),
		)
		fwMigrated++
	}

	for _, f := range plan.Forwards {
		if !f.Enabled {
			disabledPF = append(disabledPF, f)
			continue
		}
		tp := f.TargetPort
		if tp == "" {
			tp = f.ListenPort
		}
		proto := f.Proto
		if proto != "udp" && proto != "both" {
			proto = "tcp"
		}
		cmd := fmt.Sprintf("/usr/local/bin/setip pf add %s %s %s --proto %s",
			shellSingleQuote(f.ListenPort),
			shellSingleQuote(f.TargetHost),
			shellSingleQuote(tp),
			shellSingleQuote(proto),
		)
		if strings.TrimSpace(f.Label) != "" {
			cmd += " --label " + shellSingleQuote(f.Label)
		}
		cmd += " --json >/dev/null"
		replayCmds = append(replayCmds, cmd)
		pfMigrated++
	}

	for _, g := range plan.NPMGroups {
		if !g.Enabled {
			disabledNPM = append(disabledNPM, g)
			continue
		}
		replayCmds = append(replayCmds,
			fmt.Sprintf("/usr/local/bin/setip npm add %s %s --json >/dev/null", shellSingleQuote(g.Name), shellSingleQuote(g.Regions)),
		)
		npmMigrated++
	}

	// Preserve any disabled rules verbatim into config.toml after CLI replay
	if len(disabledFW) > 0 || len(disabledPF) > 0 || len(disabledNPM) > 0 {
		var extraTOML strings.Builder
		for _, r := range disabledFW {
			if toks, _, tErr := NormalizeRegionTokens(r.Regions); tErr == nil {
				ports := strings.Fields(normalizeWhitespaceList(r.Ports))
				if len(ports) > 0 {
					extraTOML.WriteString("\n[[fw_rules]]\n")
					fmt.Fprintf(&extraTOML, "regions = %s\n", formatTOMLStringArray(toks))
					fmt.Fprintf(&extraTOML, "ports = %s\n", formatTOMLStringArray(ports))
					extraTOML.WriteString("enabled = false\n")
					fwMigrated++
				}
			}
		}
		for _, f := range disabledPF {
			extraTOML.WriteString("\n[[pf_rules]]\n")
			fmt.Fprintf(&extraTOML, "listen_port = %s\n", strconv.Quote(f.ListenPort))
			fmt.Fprintf(&extraTOML, "target_host = %s\n", strconv.Quote(f.TargetHost))
			fmt.Fprintf(&extraTOML, "target_port = %s\n", strconv.Quote(f.TargetPort))
			fmt.Fprintf(&extraTOML, "proto = %s\n", strconv.Quote(f.Proto))
			fmt.Fprintf(&extraTOML, "label = %s\n", strconv.Quote(f.Label))
			extraTOML.WriteString("enabled = false\n")
			pfMigrated++
		}
		for _, g := range disabledNPM {
			extraTOML.WriteString("\n[[npm_groups]]\n")
			fmt.Fprintf(&extraTOML, "name = %s\n", strconv.Quote(g.Name))
			fmt.Fprintf(&extraTOML, "regions = %s\n", formatTOMLStringArray(strings.Split(g.Regions, ",")))
			extraTOML.WriteString("enabled = false\n")
			npmMigrated++
		}
		if extraTOML.Len() > 0 {
			replayCmds = append(replayCmds,
				fmt.Sprintf("printf '%%s' %s | base64 -d >> /opt/geoip/config.toml", shellSingleQuote(base64.StdEncoding.EncodeToString([]byte(extraTOML.String())))),
			)
		}
	}

	if out, rErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.Join(replayCmds, "\n")), nil, 2*time.Minute); rErr != nil {
		msg := strings.TrimSpace(string(out))
		err = fmt.Errorf("迁移规则失败: %s (%w)", msg, rErr)
		emit("error", 0, "迁移规则失败", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	}

	// Stage 6: Safe apply (without --force) -> SSH liveness status check -> confirm
	emit("apply", 92, "正在应用新版规则并校验 SSH 连通性...", false, "")
	applyCmd := "/usr/local/bin/setip apply --cache"
	if effectiveMode == models.SetipModeServer {
		applyCmd = "/usr/local/bin/setip update"
	}
	if out, aErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell(applyCmd), nil, 5*time.Minute); aErr != nil {
		msg := strings.TrimSpace(string(out))
		err = fmt.Errorf("应用新版规则失败: %s (%w)", msg, aErr)
		emit("error", 0, "应用新版规则失败", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	}
	if out, sErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell("/usr/local/bin/setip status --json"), nil, 20*time.Second); sErr != nil {
		msg := strings.TrimSpace(string(out))
		err = fmt.Errorf("校验新版运行状态失败: %s (%w)", msg, sErr)
		emit("error", 0, "校验运行状态失败", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	}
	if out, cErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell("/usr/local/bin/setip confirm --json"), nil, 20*time.Second); cErr != nil {
		msg := strings.TrimSpace(string(out))
		err = fmt.Errorf("确认 SSH 防火墙变更失败: %s (%w)", msg, cErr)
		emit("error", 0, "确认防火墙变更失败", true, err.Error())
		return models.SetipLegacyUpgradeResult{}, err
	}

	if pendingPath != "" {
		_ = os.Remove(pendingPath)
	}

	var npmStrs []string
	for _, g := range plan.NPMGroups {
		entry := g.Name + "|" + g.Regions
		if !g.Enabled {
			entry += "|off"
		}
		npmStrs = append(npmStrs, entry)
	}
	finalCfg := models.SetipServerConfig{
		ServerID:                savedCfg.ServerID,
		Mode:                    effectiveMode,
		Rules:                   plan.Rules,
		Forwards:                plan.Forwards,
		WhitelistV4:             plan.WhitelistV4,
		WhitelistV6:             plan.WhitelistV6,
		EnableNPM:               plan.EnableNPM,
		NPMGroups:               npmStrs,
		LastPushedScriptVersion: newVer,
		LastAppliedAt:           time.Now().UTC().Format(time.RFC3339),
	}
	if effectiveMode == models.SetipModeLocal {
		if status.UpdatedAt != "" {
			finalCfg.LastPushedListAt = status.UpdatedAt
		}
		if pushedAt > finalCfg.LastPushedListAt {
			finalCfg.LastPushedListAt = pushedAt
		}
	}

	emit("done", 100, "已升级至 setip v"+newVer, true, "")
	return models.SetipLegacyUpgradeResult{
		ServerID:          savedCfg.ServerID,
		OldVersion:        plan.OldVersion,
		NewVersion:        newVer,
		Mode:              effectiveMode,
		Arch:              plan.Arch,
		FWRulesMigrated:   fwMigrated,
		PFRulesMigrated:   pfMigrated,
		NPMGroupsMigrated: npmMigrated,
		BackupPath:        backupPath,
		Config:            finalCfg,
	}, nil
}

func sanitizeBackupID(id string) string {
	s := strings.TrimSpace(id)
	if s == "" {
		return "server"
	}
	var sb strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	return sb.String()
}
