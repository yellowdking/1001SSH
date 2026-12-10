package setip

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
)

type upgradeSnapshotRecord struct {
	ServerID   string                  `json:"serverId"`
	SavedAt    string                  `json:"savedAt"`
	OldVersion string                  `json:"oldVersion"`
	Arch       string                  `json:"arch"`
	RawConf    string                  `json:"rawConf,omitempty"`
	RawTOML    string                  `json:"rawToml,omitempty"`
	Plan       models.SetipUpgradePlan `json:"plan"`
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func sanitizeUpgradeID(id string) string {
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

func pendingUpgradeBackupPath(cacheDir, serverID string) string {
	if strings.TrimSpace(cacheDir) == "" {
		return ""
	}
	return filepath.Join(cacheDir, "upgrade-backups", "pending-"+sanitizeUpgradeID(serverID)+".json")
}

func loadPendingUpgradeSnapshot(cacheDir, serverID string) (upgradeSnapshotRecord, bool) {
	p := pendingUpgradeBackupPath(cacheDir, serverID)
	if p == "" {
		return upgradeSnapshotRecord{}, false
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return upgradeSnapshotRecord{}, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return upgradeSnapshotRecord{}, false
	}
	var rec upgradeSnapshotRecord
	if json.Unmarshal(raw, &rec) != nil {
		return upgradeSnapshotRecord{}, false
	}
	if strings.TrimSpace(rec.RawConf) == "" &&
		strings.TrimSpace(rec.RawTOML) == "" &&
		!rec.Plan.HasLegacyConf &&
		!rec.Plan.HasTOMLConf &&
		len(rec.Plan.Rules) == 0 &&
		len(rec.Plan.Forwards) == 0 &&
		len(rec.Plan.NPMGroups) == 0 {
		return upgradeSnapshotRecord{}, false
	}
	return rec, true
}

// HasPendingSetipUpgrade reports whether an interrupted setip upgrade snapshot is pending recovery locally.
func HasPendingSetipUpgrade(cacheDir, serverID string) bool {
	_, ok := loadPendingUpgradeSnapshot(cacheDir, serverID)
	return ok
}

type remoteUpgradeProbe struct {
	arch         string
	oldVer       string
	hasBin       bool
	hasConf      bool
	hasTOML      bool
	hasResiduals bool
	sshPorts     string
	rawConf      string
	rawTOML      string
}

func probeRemoteForUpgrade(ctx context.Context, exec SessionExecutor, sessionID string) (remoteUpgradeProbe, error) {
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
HAS_RES=0
for f in \
  /opt/geoip/cache/cn.txt \
  /opt/geoip/cache/CN.txt \
  /opt/geoip/cache/710000.txt \
  /opt/geoip/cache/810000.txt \
  /opt/geoip/cache/820000.txt \
  /opt/geoip/cache/manifest.json \
  /opt/geoip/cache/manifest.json.sig \
  /opt/geoip/geoip.conf \
  /opt/geoip/geoip.conf.bak \
  /opt/geoip/engine.py \
  /opt/geoip/setip.sh \
  /opt/geoip/.setip.prev \
  /usr/local/bin/setip.sh \
  /etc/systemd/system/geoip-firewall.service \
  /etc/systemd/system/geoip-fw.service \
  /etc/systemd/system/setip-forward.service
do
  if run_ro test -e "$f" 2>/dev/null || run_ro test -L "$f" 2>/dev/null; then
    HAS_RES=1
    break
  fi
done
if [ "$HAS_RES" -eq 0 ] && run_ro test -d /opt/geoip/lib 2>/dev/null; then
  HAS_RES=1
fi
if [ "$HAS_RES" -eq 0 ]; then
  for p in /etc/cron.d/setip* /opt/geoip/geoip.conf.bak.*; do
    if run_ro test -e "$p" 2>/dev/null; then
      HAS_RES=1
      break
    fi
  done
fi
if [ "$HAS_RES" -eq 0 ] && command -v crontab >/dev/null 2>&1; then
  if run_ro crontab -l 2>/dev/null | grep -qE 'setip-geoip-auto-update|setip-pf-dns-refresh'; then
    for u in /etc/systemd/system/setip-update.timer /etc/systemd/system/setip-pf-refresh.timer /etc/systemd/system/timers.target.wants/setip-update.timer /etc/systemd/system/timers.target.wants/setip-pf-refresh.timer; do
      if run_ro test -e "$u" 2>/dev/null || run_ro test -L "$u" 2>/dev/null; then
        HAS_RES=1
        break
      fi
    done
  fi
fi
SSH_PORTS=""
if [ -n "${SSH_CONNECTION:-}" ]; then
  SSH_PORTS="$(printf '%s' "$SSH_CONNECTION" | awk '{print $4}')"
fi
if [ -r /etc/ssh/sshd_config ]; then
  P_CFG="$(awk 'tolower($1)=="port" && $2 ~ /^[0-9]+$/ {print $2}' /etc/ssh/sshd_config 2>/dev/null | tr '\n' ' ')"
  SSH_PORTS="$SSH_PORTS $P_CFG"
fi
printf '__UPG_META__|%s|%s|%s|%s|%s|%s|%s\n' "$ARCH" "$OLD_VER" "$HAS_BIN" "$HAS_CONF" "$HAS_TOML" "$HAS_RES" "$SSH_PORTS"
printf '__UPG_CONF_START__\n'
if [ "$HAS_CONF" -eq 1 ]; then
  run_ro cat /opt/geoip/geoip.conf 2>/dev/null || true
fi
printf '\n__UPG_CONF_END__\n'
printf '__UPG_TOML_START__\n'
if [ "$HAS_TOML" -eq 1 ]; then
  run_ro cat /opt/geoip/config.toml 2>/dev/null || true
fi
printf '\n__UPG_TOML_END__\n'
`
	outBytes, err := exec.ExecOnSession(ctx, sessionID, strings.TrimSpace(probeScript), nil, 20*time.Second)
	if err != nil {
		return remoteUpgradeProbe{}, fmt.Errorf("探测服务器 setip 状态失败: %w", err)
	}
	outText := strings.ReplaceAll(string(outBytes), "\r\n", "\n")
	var p remoteUpgradeProbe
	if idx := strings.Index(outText, "__UPG_META__|"); idx >= 0 {
		line, _, _ := strings.Cut(outText[idx:], "\n")
		parts := strings.Split(line, "|")
		if len(parts) >= 8 {
			p.arch = strings.TrimSpace(parts[1])
			p.oldVer = NormalizeSetipVersion(parts[2])
			p.hasBin = strings.TrimSpace(parts[3]) == "1"
			p.hasConf = strings.TrimSpace(parts[4]) == "1"
			p.hasTOML = strings.TrimSpace(parts[5]) == "1"
			p.hasResiduals = strings.TrimSpace(parts[6]) == "1"
			p.sshPorts = strings.TrimSpace(parts[7])
		}
	}
	p.rawConf = extractSection(outText, "__UPG_CONF_START__", "__UPG_CONF_END__")
	p.rawTOML = extractSection(outText, "__UPG_TOML_START__", "__UPG_TOML_END__")
	return p, nil
}

// migrateRegionSpecForV324 converts legacy region specs:
//   - cn / 中国 / 全中国 / 中国含港澳台 -> china
//   - hk / mo / tw / 710000 / 810000 / 820000 / 香港 / 澳门 / 台湾 -> dropped
//
// Returns canonical CSV (empty if no valid regions remain) and whether cn or dropped regions were seen.
func migrateRegionSpecForV324(raw string) (canonicalCSV string, convertedCN bool, dropped []string, err error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '_' || r == ' ' || r == '\t' || r == ';' || r == '+' || r == '，' || r == '、'
	})
	var kept []string
	droppedSeen := make(map[string]bool)
	for _, part := range parts {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		switch strings.ToLower(tok) {
		case "cn", "中国", "中国含港澳台", "全中国":
			convertedCN = true
			kept = append(kept, "china")
		case "hk", "810000", "香港", "mo", "820000", "澳门", "tw", "710000", "台湾":
			low := strings.ToLower(tok)
			if !droppedSeen[low] {
				droppedSeen[low] = true
				dropped = append(dropped, tok)
			}
		default:
			kept = append(kept, tok)
		}
	}
	if len(kept) == 0 {
		return "", convertedCN, dropped, nil
	}
	normToks, _, err := NormalizeRegionTokens(strings.Join(kept, ","))
	if err != nil {
		return "", convertedCN, dropped, err
	}
	return strings.Join(normToks, ","), convertedCN, dropped, nil
}

func migrateWhitelistForV324(raw string) (cleaned string, normalized []string, dropped []string) {
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t' || r == '\r' || r == '\n' || r == ';' || r == '，'
	})
	var kept []string
	seen := make(map[string]bool)
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		cand := tok
		if strings.Contains(tok, "/") {
			if p, err := netip.ParsePrefix(tok); err == nil {
				masked := p.Masked()
				if masked != p {
					normalized = append(normalized, fmt.Sprintf("%s→%s", tok, masked.String()))
					cand = masked.String()
				}
			}
		}
		validTok, err := validateExtraAllowForV3(cand)
		if err != nil {
			dropped = append(dropped, tok)
			continue
		}
		if !seen[validTok] {
			seen[validTok] = true
			kept = append(kept, validTok)
		}
	}
	return strings.Join(kept, " "), normalized, dropped
}

func appendUniqueWarning(list []string, msg string) []string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return list
	}
	for _, existing := range list {
		if existing == msg {
			return list
		}
	}
	return append(list, msg)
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

func migrateNPMGroupEntryForV324(raw string) (name, csv string, enabled, sawCN bool, dropped []string, err error) {
	enabled = true
	parts := strings.Split(raw, "|")
	if len(parts) == 3 {
		if strings.EqualFold(strings.TrimSpace(parts[2]), "off") {
			enabled = false
		}
		parts = parts[:2]
	}
	if len(parts) != 2 {
		return "", "", enabled, false, nil, fmt.Errorf("无效 NPM 组格式: %q", raw)
	}
	a := strings.TrimSpace(parts[0])
	b := strings.TrimSpace(parts[1])
	aName := strings.TrimSuffix(a, ".conf")
	bName := strings.TrimSuffix(b, ".conf")
	aValid := npmGroupRe.MatchString(aName) && !isReservedNPMGroupName(aName)
	bValid := npmGroupRe.MatchString(bName) && !isReservedNPMGroupName(bName)

	// Try parts[0]=name, parts[1]=regions first if parts[0] looks like a valid non-reserved group name
	// and regions either look multi-token or parts[1] isn't a standalone valid group name.
	tryFirst := aValid && (!bValid || strings.ContainsAny(b, ",_ \t") || isReservedNPMGroupName(bName) || strings.Contains(aName, "_"))
	if tryFirst {
		c, cn, dr, mErr := migrateRegionSpecForV324(b)
		if mErr == nil || (c == "" && (cn || len(dr) > 0)) {
			return aName, c, enabled, cn, dr, nil
		}
	}
	if bValid {
		c, cn, dr, mErr := migrateRegionSpecForV324(a)
		if mErr == nil || (c == "" && (cn || len(dr) > 0)) {
			return bName, c, enabled, cn, dr, nil
		}
	}
	if aValid {
		c, cn, dr, mErr := migrateRegionSpecForV324(b)
		if mErr == nil || (c == "" && (cn || len(dr) > 0)) {
			return aName, c, enabled, cn, dr, nil
		}
	}
	return "", "", enabled, false, nil, fmt.Errorf("无效 NPM 组格式: %q", raw)
}

func buildUpgradePlan(
	savedCfg models.SetipServerConfig,
	probe remoteUpgradeProbe,
) (models.SetipUpgradePlan, parsedConfigTOML, int, error) {
	normArch, err := NormalizeLinuxArch(probe.arch)
	if err != nil {
		return models.SetipUpgradePlan{}, parsedConfigTOML{}, 0, err
	}

	baseTOML := defaultParsedConfigTOML()
	var (
		rawRules    []models.SetipRuleSpec
		rawForwards []models.SetipPortForwardSpec
		rawNPM      []string
		rawWLv4     string
		rawWLv6     string
		hasForeign  bool
	)

	plan := models.SetipUpgradePlan{
		ServerID:      savedCfg.ServerID,
		OldVersion:    probe.oldVer,
		TargetVersion: LatestKnownSetipVersion,
		Arch:          normArch,
		Mode:          savedCfg.Mode,
		HasLegacyConf: probe.hasConf,
		HasTOMLConf:   probe.hasTOML,
		HasBinary:     probe.hasBin,
		HasResiduals:  probe.hasResiduals,
	}

	tomlCfg := parseConfigTOML(probe.rawTOML)
	legacyCfg := parseGeoipConf(probe.rawConf)

	switch {
	case tomlCfg.found:
		baseTOML = tomlCfg
		rawRules = append([]models.SetipRuleSpec(nil), tomlCfg.rules...)
		rawForwards = append([]models.SetipPortForwardSpec(nil), tomlCfg.forwards...)
		rawNPM = append([]string(nil), tomlCfg.npmGroups...)
		rawWLv4 = tomlCfg.whitelistV4
		rawWLv6 = tomlCfg.whitelistV6
		plan.EnableFW = tomlCfg.fwEnabled || len(tomlCfg.rules) > 0
		plan.EnablePF = tomlCfg.pfEnabled || len(tomlCfg.forwards) > 0
		plan.EnableNPM = tomlCfg.npmEnabled
		plan.EnableCron = tomlCfg.cronEnabled
		if baseTOML.baseURL != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(baseTOML.baseURL)), "https://metowolf.github.io/") {
			hasForeign = true
			baseTOML.baseURL = DefaultIPListBaseURL
		}
		if plan.Mode != models.SetipModeLocal && plan.Mode != models.SetipModeServer {
			if tomlCfg.cronEnabled {
				plan.Mode = models.SetipModeServer
			} else {
				plan.Mode = models.SetipModeLocal
			}
		}
	case legacyCfg.found:
		baseTOML.found = true
		baseTOML.proxy = legacyCfg.proxy
		if legacyCfg.baseURL != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(legacyCfg.baseURL)), "https://metowolf.github.io/") {
			hasForeign = true
		}
		baseTOML.baseURL = DefaultIPListBaseURL
		baseTOML.localAllow = !strings.EqualFold(legacyCfg.localAllow, "no")
		if legacyCfg.ipv6Mode == "drop" || legacyCfg.ipv6Mode == "ignore" || legacyCfg.ipv6Mode == "allow" {
			baseTOML.ipv6Mode = legacyCfg.ipv6Mode
		}
		baseTOML.sshRollback = !strings.EqualFold(legacyCfg.sshRollback, "no")
		if t, tErr := strconv.Atoi(legacyCfg.sshTimeout); tErr == nil && t >= 15 && t <= 600 {
			baseTOML.sshTimeout = t
		}
		baseTOML.pfDNSCron = legacyCfg.pfDNSCron
		if legacyCfg.npmRuntime == "auto" || legacyCfg.npmRuntime == "docker" || legacyCfg.npmRuntime == "podman" || legacyCfg.npmRuntime == "native" {
			baseTOML.npmRuntime = legacyCfg.npmRuntime
		}
		if strings.TrimSpace(legacyCfg.npmContainer) != "" {
			baseTOML.npmContainer = strings.TrimSpace(legacyCfg.npmContainer)
		}
		if strings.TrimSpace(legacyCfg.npmOutDir) != "" {
			baseTOML.npmOutDir = strings.TrimSpace(legacyCfg.npmOutDir)
		}
		if strings.TrimSpace(legacyCfg.npmIncludePref) != "" {
			baseTOML.npmIncludePref = strings.TrimSpace(legacyCfg.npmIncludePref)
		}
		baseTOML.npmAllProv = !strings.EqualFold(legacyCfg.npmAllProv, "no")
		if strings.TrimSpace(legacyCfg.cronSchedule) != "" {
			baseTOML.cronSchedule = strings.TrimSpace(legacyCfg.cronSchedule)
		}
		rawRules = append([]models.SetipRuleSpec(nil), legacyCfg.rules...)
		rawForwards = append([]models.SetipPortForwardSpec(nil), legacyCfg.forwards...)
		rawNPM = append([]string(nil), legacyCfg.npmGroups...)
		rawWLv4 = legacyCfg.whitelistV4
		rawWLv6 = legacyCfg.whitelistV6
		plan.EnableFW = legacyCfg.enableFW || len(legacyCfg.rules) > 0
		plan.EnablePF = legacyCfg.enablePF || len(legacyCfg.forwards) > 0
		plan.EnableNPM = legacyCfg.enableNPM
		plan.EnableCron = legacyCfg.enableCron
		if plan.Mode != models.SetipModeLocal && plan.Mode != models.SetipModeServer {
			if legacyCfg.enableCron {
				plan.Mode = models.SetipModeServer
			} else {
				plan.Mode = models.SetipModeLocal
			}
		}
	default:
		rawRules = append([]models.SetipRuleSpec(nil), savedCfg.Rules...)
		rawForwards = append([]models.SetipPortForwardSpec(nil), savedCfg.Forwards...)
		rawNPM = append([]string(nil), savedCfg.NPMGroups...)
		rawWLv4 = savedCfg.WhitelistV4
		rawWLv6 = savedCfg.WhitelistV6
		plan.EnableNPM = savedCfg.EnableNPM
		plan.EnableFW = len(rawRules) > 0
		plan.EnablePF = len(rawForwards) > 0
	}

	if plan.Mode != models.SetipModeServer {
		plan.Mode = models.SetipModeLocal
	}

	// Detect foreign base_url in raw config.toml / geoip.conf even when parser filtered it
	for _, rawCfg := range []string{probe.rawTOML, probe.rawConf} {
		for _, line := range strings.Split(strings.ReplaceAll(rawCfg, "\r\n", "\n"), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "base_url") || strings.HasPrefix(trimmed, "BASE_URL") {
				_, val, ok := strings.Cut(trimmed, "=")
				if ok {
					u := strings.TrimSpace(unquoteTOMLStr(unquoteBashString(stripTOMLInlineComment(val))))
					if u != "" && !strings.HasPrefix(strings.ToLower(u), "https://metowolf.github.io/") {
						hasForeign = true
					}
				}
			}
		}
	}
	if hasForeign {
		plan.HasResiduals = true
		plan.Warnings = appendUniqueWarning(plan.Warnings, "非 metowolf 数据源将重置为官方源")
	}

	// Migrate FW rules
	skipped := 0
	var cnMigrated, dropMigrated bool
	var droppedList []string
	plan.Rules = []models.SetipRuleSpec{}
	for _, r := range rawRules {
		portsNorm := normalizeWhitespaceList(r.Ports)
		if portsNorm == "" || !isPortTargetSpec(portsNorm) {
			skipped++
			plan.Warnings = appendUniqueWarning(plan.Warnings, fmt.Sprintf("跳过无效端口规则: %s", r.Ports))
			continue
		}
		csv, sawCN, dropped, rErr := migrateRegionSpecForV324(r.Regions)
		if sawCN {
			cnMigrated = true
		}
		if len(dropped) > 0 {
			dropMigrated = true
			droppedList = append(droppedList, dropped...)
		}
		if rErr != nil {
			skipped++
			plan.Warnings = appendUniqueWarning(plan.Warnings, fmt.Sprintf("跳过无效地区规则 (%s): %v", portsNorm, rErr))
			continue
		}
		if csv == "" {
			skipped++
			plan.Warnings = appendUniqueWarning(plan.Warnings, fmt.Sprintf("端口 %s 仅含已移除地区，已跳过", portsNorm))
			continue
		}
		plan.Rules = append(plan.Rules, models.SetipRuleSpec{
			Regions: csv,
			Ports:   portsNorm,
			Enabled: r.Enabled,
		})
	}

	// Migrate forwards
	for _, f := range rawForwards {
		if strings.TrimSpace(f.ListenPort) == "" || strings.TrimSpace(f.TargetHost) == "" {
			continue
		}
		plan.Forwards = append(plan.Forwards, f)
	}

	// Migrate NPM groups
	for _, g := range rawNPM {
		name, csv, enabled, sawCN, dropped, gErr := migrateNPMGroupEntryForV324(g)
		if sawCN {
			cnMigrated = true
		}
		if len(dropped) > 0 {
			dropMigrated = true
			droppedList = append(droppedList, dropped...)
		}
		if gErr != nil {
			skipped++
			plan.Warnings = appendUniqueWarning(plan.Warnings, fmt.Sprintf("跳过无效 NPM 组 %q", g))
			continue
		}
		if csv == "" {
			skipped++
			plan.Warnings = appendUniqueWarning(plan.Warnings, fmt.Sprintf("NPM 组 %s 无有效地区，已跳过", name))
			continue
		}
		plan.NPMGroups = append(plan.NPMGroups, models.SetipUpgradeNPMGroup{
			Name:    name,
			Regions: csv,
			Enabled: enabled,
		})
	}

	// Migrate Whitelist CIDRs
	cleanWL4, norm4, drop4 := migrateWhitelistForV324(rawWLv4)
	cleanWL6, norm6, drop6 := migrateWhitelistForV324(rawWLv6)
	plan.WhitelistV4 = cleanWL4
	plan.WhitelistV6 = cleanWL6
	if normAll := append(norm4, norm6...); len(normAll) > 0 {
		plan.Warnings = appendUniqueWarning(plan.Warnings, "白名单 CIDR 主机位已自动修正: "+strings.Join(normAll, ", "))
	}
	if dropAll := append(drop4, drop6...); len(dropAll) > 0 {
		plan.Warnings = appendUniqueWarning(plan.Warnings, "已移除无效/保留白名单项: "+strings.Join(dropAll, ", "))
	}

	if cnMigrated {
		plan.HasResiduals = true
		plan.Warnings = appendUniqueWarning(plan.Warnings, "规则中的 cn 已自动转换为 china")
	}
	if dropMigrated {
		plan.HasResiduals = true
		plan.Warnings = appendUniqueWarning(plan.Warnings, "已移除港澳台地区: "+strings.Join(uniqueStrings(droppedList), ","))
	}

	sshSet := map[int]bool{22: true}
	for _, tok := range strings.Fields(probe.sshPorts) {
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
				plan.Warnings = appendUniqueWarning(plan.Warnings, "规则涉及 SSH 端口，升级将保持连接并在确认后生效")
				break
			}
		}
	}

	baseTOML.fwEnabled = plan.EnableFW || len(plan.Rules) > 0
	baseTOML.pfEnabled = plan.EnablePF || len(plan.Forwards) > 0

	plan.NeedUpgrade = !probe.hasBin ||
		probe.oldVer == "" ||
		IsSetipVersionOutdated(probe.oldVer, LatestKnownSetipVersion) ||
		probe.hasConf ||
		probe.hasResiduals ||
		len(plan.Warnings) > 0

	return plan, baseTOML, skipped, nil
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func buildPlanFromPendingUpgradeSnapshot(
	snap upgradeSnapshotRecord,
	savedCfg models.SetipServerConfig,
	probe remoteUpgradeProbe,
) (models.SetipUpgradePlan, parsedConfigTOML, int, error) {
	if strings.TrimSpace(snap.RawTOML) != "" {
		mergedProbe := probe
		mergedProbe.rawTOML = snap.RawTOML
		mergedProbe.hasTOML = true
		if strings.TrimSpace(snap.OldVersion) != "" && mergedProbe.oldVer == "" {
			mergedProbe.oldVer = snap.OldVersion
		}
		return buildUpgradePlan(savedCfg, mergedProbe)
	}
	if strings.TrimSpace(snap.RawConf) != "" {
		mergedProbe := probe
		mergedProbe.rawConf = snap.RawConf
		mergedProbe.hasConf = true
		if strings.TrimSpace(snap.OldVersion) != "" && mergedProbe.oldVer == "" {
			mergedProbe.oldVer = snap.OldVersion
		}
		return buildUpgradePlan(savedCfg, mergedProbe)
	}
	normArch, err := NormalizeLinuxArch(probe.arch)
	if err != nil {
		return models.SetipUpgradePlan{}, parsedConfigTOML{}, 0, err
	}
	plan := snap.Plan
	plan.ServerID = savedCfg.ServerID
	plan.TargetVersion = LatestKnownSetipVersion
	plan.Arch = normArch
	plan.HasBinary = probe.hasBin
	plan.HasResiduals = probe.hasResiduals
	if savedCfg.Mode == models.SetipModeLocal || savedCfg.Mode == models.SetipModeServer {
		plan.Mode = savedCfg.Mode
	}
	if plan.Mode != models.SetipModeServer {
		plan.Mode = models.SetipModeLocal
	}
	if plan.Rules == nil {
		plan.Rules = []models.SetipRuleSpec{}
	}
	plan.NeedUpgrade = true
	baseTOML := defaultParsedConfigTOML()
	baseTOML.fwEnabled = plan.EnableFW || len(plan.Rules) > 0
	baseTOML.pfEnabled = plan.EnablePF || len(plan.Forwards) > 0
	return plan, baseTOML, 0, nil
}

// PreviewSetipUpgrade inspects a server and builds a rule-preserving upgrade plan to setip v3.2.4.
func PreviewSetipUpgrade(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	savedCfg models.SetipServerConfig,
) (models.SetipUpgradePlan, error) {
	return PreviewSetipUpgradeWithCache(ctx, exec, sessionID, "", savedCfg)
}

// PreviewSetipUpgradeWithCache inspects a server (with local pending snapshot fallback) and returns the upgrade plan.
func PreviewSetipUpgradeWithCache(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	cacheDir string,
	savedCfg models.SetipServerConfig,
) (models.SetipUpgradePlan, error) {
	if exec == nil {
		return models.SetipUpgradePlan{}, errors.New("SSH 会话执行器未就绪")
	}
	probe, err := probeRemoteForUpgrade(ctx, exec, sessionID)
	if err != nil {
		return models.SetipUpgradePlan{}, err
	}
	if !probe.hasConf && !probe.hasTOML {
		if snap, ok := loadPendingUpgradeSnapshot(cacheDir, savedCfg.ServerID); ok {
			plan, _, _, pErr := buildPlanFromPendingUpgradeSnapshot(snap, savedCfg, probe)
			if pErr != nil {
				return models.SetipUpgradePlan{}, pErr
			}
			plan.Warnings = append([]string{"检测到未完成的上次升级，将从本地备份恢复规则"}, plan.Warnings...)
			return plan, nil
		}
	}
	plan, _, _, err := buildUpgradePlan(savedCfg, probe)
	return plan, err
}

// RunSetipUpgrade backs up remote rules, cleanly purges old versions & residuals without SSH lockout,
// installs setip v3.2.4, writes migrated config.toml, safely applies rules, verifies version, and confirms SSH.
func RunSetipUpgrade(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	savedCfg models.SetipServerConfig,
	mode models.SetipRunMode,
	combos []models.SetipComboPreset,
	onProgress func(models.SetipUpgradeProgressEvent),
) (models.SetipUpgradeResult, error) {
	return RunSetipUpgradeWithSources(ctx, exec, sessionID, proxyCfg, cacheDir, savedCfg, mode, combos, defaultUpstreamSources(), onProgress)
}

// RunSetipUpgradeWithSources is the testable core of RunSetipUpgrade with configurable UpstreamSources.
func RunSetipUpgradeWithSources(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	savedCfg models.SetipServerConfig,
	mode models.SetipRunMode,
	combos []models.SetipComboPreset,
	sources UpstreamSources,
	onProgress func(models.SetipUpgradeProgressEvent),
) (models.SetipUpgradeResult, error) {
	if exec == nil {
		return models.SetipUpgradeResult{}, errors.New("SSH 会话执行器未就绪")
	}
	if strings.TrimSpace(cacheDir) == "" {
		return models.SetipUpgradeResult{}, errors.New("缓存目录不能为空")
	}
	emit := func(stage string, pct int, msg string, done bool, errMsg string) {
		if onProgress != nil {
			onProgress(models.SetipUpgradeProgressEvent{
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

	// Stage 1: Snapshot remote config/residuals + local backup BEFORE modifying server
	emit("snapshot", 10, "正在读取并备份现有规则...", false, "")
	probe, err := probeRemoteForUpgrade(ctx, exec, sessionID)
	if err != nil {
		emit("error", 0, "探测服务器状态失败", true, err.Error())
		return models.SetipUpgradeResult{}, err
	}
	if mode == models.SetipModeServer || mode == models.SetipModeLocal {
		savedCfg.Mode = mode
	}

	var (
		plan               models.SetipUpgradePlan
		baseTOML           parsedConfigTOML
		rulesSkipped       int
		backupPath         string
		resumedFromPending bool
	)
	pendingPath := pendingUpgradeBackupPath(cacheDir, savedCfg.ServerID)

	if probe.hasTOML || probe.hasConf {
		plan, baseTOML, rulesSkipped, err = buildUpgradePlan(savedCfg, probe)
		if err != nil {
			emit("error", 0, "解析现有规则失败", true, err.Error())
			return models.SetipUpgradeResult{}, err
		}
	} else if snap, hasPending := loadPendingUpgradeSnapshot(cacheDir, savedCfg.ServerID); hasPending {
		resumedFromPending = true
		plan, baseTOML, rulesSkipped, err = buildPlanFromPendingUpgradeSnapshot(snap, savedCfg, probe)
		if err != nil {
			emit("error", 0, "恢复本地备份规则失败", true, err.Error())
			return models.SetipUpgradeResult{}, err
		}
		backupPath = pendingPath
	} else {
		plan, baseTOML, rulesSkipped, err = buildUpgradePlan(savedCfg, probe)
		if err != nil {
			emit("error", 0, "构建升级计划失败", true, err.Error())
			return models.SetipUpgradeResult{}, err
		}
	}

	effectiveMode := plan.Mode
	if !resumedFromPending {
		backupName := fmt.Sprintf("%s-%s.json", sanitizeUpgradeID(savedCfg.ServerID), time.Now().UTC().Format("20060102T150405Z"))
		backupPath = filepath.Join(cacheDir, "upgrade-backups", backupName)
		snapRec := upgradeSnapshotRecord{
			ServerID:   savedCfg.ServerID,
			SavedAt:    time.Now().UTC().Format(time.RFC3339),
			OldVersion: plan.OldVersion,
			Arch:       plan.Arch,
			RawConf:    probe.rawConf,
			RawTOML:    probe.rawTOML,
			Plan:       plan,
		}
		b, mErr := json.MarshalIndent(snapRec, "", "  ")
		if mErr != nil {
			emit("error", 0, "序列化本地备份失败", true, mErr.Error())
			return models.SetipUpgradeResult{}, fmt.Errorf("序列化本地备份失败: %w", mErr)
		}
		if wErr := writeFileAtomic(backupPath, b, 0o600); wErr != nil {
			emit("error", 0, "保存本地备份失败", true, wErr.Error())
			return models.SetipUpgradeResult{}, fmt.Errorf("保存本地备份失败: %w", wErr)
		}
		hasPayload := probe.hasTOML || probe.hasConf || len(plan.Rules) > 0 || len(plan.Forwards) > 0 || len(plan.NPMGroups) > 0
		if hasPayload && pendingPath != "" {
			if wErr := writeFileAtomic(pendingPath, b, 0o600); wErr != nil {
				emit("error", 0, "保存断点续传备份失败", true, wErr.Error())
				return models.SetipUpgradeResult{}, fmt.Errorf("保存断点续传备份失败: %w", wErr)
			}
		}
	}

	// Stage 2: Pre-fetch v3.2.4 binary & clean 32-file metowolf lists BEFORE modifying server
	emit("prepare", 25, "正在准备新版程序与数据...", false, "")
	var pushedAt string
	var status models.SetipListCacheStatus
	var npmStrs []string
	for _, g := range plan.NPMGroups {
		entry := g.Name + "|" + g.Regions
		if !g.Enabled {
			entry += "|off"
		}
		npmStrs = append(npmStrs, entry)
	}
	migratedCfg := models.SetipServerConfig{
		ServerID:    savedCfg.ServerID,
		Mode:        effectiveMode,
		Rules:       plan.Rules,
		Forwards:    plan.Forwards,
		WhitelistV4: plan.WhitelistV4,
		WhitelistV6: plan.WhitelistV6,
		EnableNPM:   plan.EnableNPM,
		NPMGroups:   npmStrs,
	}

	if effectiveMode == models.SetipModeLocal {
		activeRegions := collectActiveRuleRegions(migratedCfg)
		status, err = RefreshLocalListsWithSources(ctx, proxyCfg, cacheDir, combos, activeRegions, sources)
		if err != nil {
			emit("error", 0, "下载新版 IP 数据失败（未改动服务器）", true, err.Error())
			return models.SetipUpgradeResult{}, err
		}
		if _, _, _, bErr := EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, plan.Arch, sources); bErr != nil {
			emit("error", 0, "下载新版程序失败（未改动服务器）", true, bErr.Error())
			return models.SetipUpgradeResult{}, bErr
		}
	} else {
		_, _, _, _ = EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, plan.Arch, sources)
	}

	// Generate target config.toml before touching the server so any validation failure aborts cleanly.
	enableCron := effectiveMode == models.SetipModeServer && (plan.EnableCron || !probe.hasTOML)
	tomlText, err := buildConfigTOML(migratedCfg, baseTOML, enableCron)
	if err != nil {
		emit("error", 0, "生成新版配置失败（未改动服务器）", true, err.Error())
		return models.SetipUpgradeResult{}, err
	}

	// Stage 3: Thorough zero-lockout cleanup of legacy + stale residuals on server
	emit("cleanup", 45, "正在清理旧版文件与残留...", false, "")
	remoteBakDir := "/tmp/setip-backup-" + time.Now().UTC().Format("20060102T150405Z")
	cleanupScript := `
set -eu
BAK_DIR=__REMOTE_BAK_DIR__
if [ -f /opt/geoip/config.toml ] || [ -f /opt/geoip/geoip.conf ]; then
  mkdir -p "$BAK_DIR"
  chmod 0700 "$BAK_DIR"
  [ -f /opt/geoip/config.toml ] && cp -a /opt/geoip/config.toml "$BAK_DIR/config.toml" || true
  [ -f /opt/geoip/geoip.conf ] && cp -a /opt/geoip/geoip.conf "$BAK_DIR/geoip.conf" || true
fi

# 1. Flush setip nftables tables first (default policy accept, zero SSH lockout)
if command -v nft >/dev/null 2>&1; then
  nft delete table inet setip_geoip 2>/dev/null || true
  nft delete table ip setip_forward 2>/dev/null || true
  nft delete table ip6 setip_geoip 2>/dev/null || true
fi

# 2. Remove legacy v1 iptables / ipset / firewalld leftover rules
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

# 3. Stop, disable, remove all old systemd units and stale wants symlinks
if command -v systemctl >/dev/null 2>&1; then
  for unit in setip-geoip.service setip-update.timer setip-update.service setip-pf-refresh.timer setip-pf-refresh.service geoip-firewall.service geoip-fw.service setip-forward.service; do
    systemctl disable --now "$unit" 2>/dev/null || true
    systemctl unmask "$unit" 2>/dev/null || true
    rm -f "/etc/systemd/system/${unit}"
  done
  rm -f /etc/systemd/system/*.wants/setip-* /etc/systemd/system/*.wants/geoip-* 2>/dev/null || true
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed 2>/dev/null || true
fi

# 4. Strip legacy crontab entries & cron.d files
if command -v crontab >/dev/null 2>&1; then
  CRON_TMP="$(mktemp)"
  crontab -l 2>/dev/null | grep -vE 'setip-geoip-auto-update|setip-pf-dns-refresh|/usr/local/bin/setip|/opt/geoip/' > "$CRON_TMP" || true
  crontab "$CRON_TMP" 2>/dev/null || true
  rm -f "$CRON_TMP"
fi
rm -f /etc/cron.d/setip* /etc/sysctl.d/99-zzz-setip-forward.conf

# 5. Remove old binary & entire /opt/geoip directory (including manifest, cn.txt, hk/mo/tw, state, watchdog logs)
rm -f /usr/local/bin/setip /usr/local/bin/setip.sh
rm -rf /opt/geoip

if [ -e /usr/local/bin/setip ] || [ -e /opt/geoip ]; then
  echo "旧版残留未完全清除" >&2
  exit 1
fi

# 6. Clean removed/legacy NPM geoip confs in out_dir
NPM_OUT_DIR=__NPM_OUT_DIR__
ENABLE_NPM=__ENABLE_NPM__
case "$NPM_OUT_DIR" in
  ""|"/"|"/etc"|"/opt"|"/usr"|"/var"|"/root"|"/home"|"/bin"|"/sbin"|"/lib")
    ;;
  *)
    if [ -d "$NPM_OUT_DIR" ]; then
      for obsolete in cn.conf CN.conf 710000.conf 810000.conf 820000.conf hk.conf mo.conf tw.conf; do
        ob="$NPM_OUT_DIR/$obsolete"
        if [ -f "$ob" ] && [ ! -L "$ob" ] && head -n 5 "$ob" 2>/dev/null | grep -qE '^# Generated by setip|^# GeoIP:'; then
          rm -f "$ob"
        fi
      done
      for f in "$NPM_OUT_DIR"/*.conf; do
        [ -f "$f" ] || continue
        [ ! -L "$f" ] || continue
        if [ "$ENABLE_NPM" = "0" ]; then
          if head -n 5 "$f" 2>/dev/null | grep -qE '^# Generated by setip|^# GeoIP:'; then
            rm -f "$f"
          fi
          continue
        fi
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
	npmOutDir := strings.TrimSpace(baseTOML.npmOutDir)
	if npmOutDir == "" {
		npmOutDir = "/opt/npm/data/geoip"
	}
	enableNPMFlag := "0"
	if plan.EnableNPM {
		enableNPMFlag = "1"
	}
	cleanupScript = strings.ReplaceAll(cleanupScript, "__REMOTE_BAK_DIR__", shellSingleQuote(remoteBakDir))
	cleanupScript = strings.ReplaceAll(cleanupScript, "__NPM_OUT_DIR__", shellSingleQuote(npmOutDir))
	cleanupScript = strings.ReplaceAll(cleanupScript, "__ENABLE_NPM__", enableNPMFlag)
	if out, cErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(cleanupScript)), nil, 90*time.Second); cErr != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			err = fmt.Errorf("清理旧版残留失败: %s (%w)", msg, cErr)
		} else {
			err = fmt.Errorf("清理旧版残留失败: %w", cErr)
		}
		emit("error", 0, "清理旧版残留失败", true, err.Error())
		return models.SetipUpgradeResult{}, err
	}

	// Stage 4: Install clean setip v3.2.4 binary (+ clean 32-file metowolf cache in Local mode)
	emit("install", 65, "正在安装新版 setip...", false, "")
	if effectiveMode == models.SetipModeLocal {
		pushedAt, err = pushCacheBundleToServerWithSources(ctx, exec, sessionID, proxyCfg, cacheDir, plan.Arch, sources)
		if err != nil {
			emit("error", 0, "安装新版程序失败", true, err.Error())
			return models.SetipUpgradeResult{}, err
		}
	} else {
		if iErr := installSetipV3OnServer(ctx, exec, sessionID, proxyCfg, cacheDir, plan.Arch, sources); iErr != nil {
			emit("error", 0, "安装新版程序失败", true, iErr.Error())
			return models.SetipUpgradeResult{}, iErr
		}
	}

	verOut, vErr := exec.ExecOnSession(ctx, sessionID, "/usr/local/bin/setip --version", nil, 10*time.Second)
	newVer := NormalizeSetipVersion(string(verOut))
	if vErr != nil || newVer == "" || isVersionMajorLessThan(newVer, 3) {
		err = fmt.Errorf("校验新版 setip 版本失败: %q (%v)", strings.TrimSpace(string(verOut)), vErr)
		emit("error", 0, "校验新版程序失败", true, err.Error())
		return models.SetipUpgradeResult{}, err
	}

	// Stage 5: Write migrated config.toml + apply without --force + verify + confirm
	emit("apply", 85, "正在应用保留的规则并校验连接...", false, "")
	applyCmd := "/usr/local/bin/setip apply --cache"
	if effectiveMode == models.SetipModeServer {
		applyCmd = "/usr/local/bin/setip update"
	}
	tomlB64 := base64.StdEncoding.EncodeToString([]byte(tomlText))
	applyScript := fmt.Sprintf(`
set -eu
mkdir -p /opt/geoip /opt/geoip/cache
TMP_CONF="/opt/geoip/.config.toml.gssh.$$"
printf '%%s' '%s' | base64 -d > "$TMP_CONF"
chmod 0600 "$TMP_CONF"
mv -f "$TMP_CONF" /opt/geoip/config.toml
rm -f /opt/geoip/.pause_fw /opt/geoip/.pause_pf /opt/geoip/.fw_unconfirmed
%s
`, tomlB64, applyCmd)

	if out, aErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(applyScript)), nil, 5*time.Minute); aErr != nil {
		msg := strings.TrimSpace(string(out))
		err = fmt.Errorf("应用升级后规则失败: %s (%w)", msg, aErr)
		emit("error", 0, "应用规则失败", true, err.Error())
		return models.SetipUpgradeResult{}, err
	}
	if out, sErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell("/usr/local/bin/setip status --json"), nil, 20*time.Second); sErr != nil {
		msg := strings.TrimSpace(string(out))
		err = fmt.Errorf("校验运行状态失败: %s (%w)", msg, sErr)
		emit("error", 0, "校验状态失败", true, err.Error())
		return models.SetipUpgradeResult{}, err
	}
	if out, cErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell("/usr/local/bin/setip confirm --json"), nil, 20*time.Second); cErr != nil {
		msg := strings.TrimSpace(string(out))
		err = fmt.Errorf("确认 SSH 防火墙变更失败: %s (%w)", msg, cErr)
		emit("error", 0, "确认防火墙变更失败", true, err.Error())
		return models.SetipUpgradeResult{}, err
	}

	if pendingPath != "" {
		_ = os.Remove(pendingPath)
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
	return models.SetipUpgradeResult{
		ServerID:          savedCfg.ServerID,
		OldVersion:        plan.OldVersion,
		NewVersion:        newVer,
		Mode:              effectiveMode,
		Arch:              plan.Arch,
		FWRulesMigrated:   len(plan.Rules),
		PFRulesMigrated:   len(plan.Forwards),
		NPMGroupsMigrated: len(plan.NPMGroups),
		RulesSkipped:      rulesSkipped,
		ResidualsCleaned:  true,
		BackupPath:        backupPath,
		Warnings:          plan.Warnings,
		Config:            finalCfg,
	}, nil
}
