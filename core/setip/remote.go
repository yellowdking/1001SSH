package setip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

// SessionExecutor executes a shell command on an established SSH session, optionally streaming stdin.
type SessionExecutor interface {
	ExecOnSession(ctx context.Context, sessionID, cmd string, stdin io.Reader, timeout time.Duration) ([]byte, error)
}

const (
	remoteSetipBin   = "/usr/local/bin/setip"
	remoteSetipDir   = "/opt/geoip"
	remoteCacheDir   = "/opt/geoip/cache"
	remoteConfigTOML = "/opt/geoip/config.toml"
	remoteConfFile   = "/opt/geoip/geoip.conf"
	remotePauseFile  = "/opt/geoip/.pause_fw"
	remotePushedFile = "/opt/geoip/cache/.gssh_pushed_at"
)

var (
	portTokenRe = regexp.MustCompile(`^([0-9]+)(-[0-9]+)?$`)
	npmGroupRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)
)

func wrapRootShell(script string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(script))
	return fmt.Sprintf(
		`if [ "$(id -u)" -eq 0 ]; then printf '%%s' '%s' | base64 -d | sh -s; elif command -v sudo >/dev/null 2>&1; then sudo -n sh -c "printf '%%s' '%s' | base64 -d | sh -s"; else echo "需要 root 或免密 sudo 权限" >&2; exit 1; fi`,
		b64, b64,
	)
}

func wrapRootShellWithStdin(script string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(script))
	return fmt.Sprintf(
		`if [ "$(id -u)" -eq 0 ]; then sh -c "$(printf '%%s' '%s' | base64 -d)"; elif command -v sudo >/dev/null 2>&1; then sudo -n sh -c "$(printf '%%s' '%s' | base64 -d)"; else echo "需要 root 或免密 sudo 权限" >&2; exit 1; fi`,
		b64, b64,
	)
}

type v3StatusJSON struct {
	OK            bool   `json:"ok"`
	Version       string `json:"version"`
	AppliedDataTS string `json:"applied_data_ts"`
	Modules       struct {
		FW struct {
			Enabled     bool `json:"enabled"`
			TableLoaded bool `json:"table_loaded"`
			Dirty       bool `json:"dirty"`
			Paused      bool `json:"paused"`
			Unconfirmed bool `json:"unconfirmed"`
		} `json:"fw"`
		PF struct {
			Enabled     bool `json:"enabled"`
			TableLoaded bool `json:"table_loaded"`
			Dirty       bool `json:"dirty"`
			Paused      bool `json:"paused"`
		} `json:"pf"`
		NPM struct {
			Enabled bool   `json:"enabled"`
			Dirty   bool   `json:"dirty"`
			Runtime string `json:"runtime"`
		} `json:"npm"`
	} `json:"modules"`
	FWRules []struct {
		Regions []string `json:"regions"`
		Ports   []string `json:"ports"`
		Enabled bool     `json:"enabled"`
	} `json:"fw_rules"`
	PFRules []struct {
		ListenPort string `json:"listen_port"`
		TargetHost string `json:"target_host"`
		TargetPort string `json:"target_port"`
		Proto      string `json:"proto"`
		Label      string `json:"label"`
		Enabled    bool   `json:"enabled"`
	} `json:"pf_rules"`
	NPMGroups []struct {
		Name    string   `json:"name"`
		Regions []string `json:"regions"`
		Enabled bool     `json:"enabled"`
	} `json:"npm_groups"`
}

// ProbeRemoteSetipVersion executes a fast single-command read-only check for /usr/local/bin/setip --version
// (falling back to /opt/geoip/cache/.gssh_setip_ver) and returns the normalized installed version (or "").
func ProbeRemoteSetipVersion(ctx context.Context, exec SessionExecutor, sessionID string, timeout time.Duration) (installed bool, version string, err error) {
	if exec == nil || strings.TrimSpace(sessionID) == "" {
		return false, "", errors.New("SSH 会话未就绪")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	probeCmd := `if [ -x /usr/local/bin/setip ]; then printf '1|'; /usr/local/bin/setip --version 2>/dev/null | head -n 1; elif [ -f /opt/geoip/cache/.gssh_setip_ver ]; then printf '0|'; head -n 1 /opt/geoip/cache/.gssh_setip_ver 2>/dev/null; else printf '0|\n'; fi`
	out, err := exec.ExecOnSession(ctx, sessionID, probeCmd, nil, timeout)
	if err != nil {
		return false, "", err
	}
	line, _, _ := strings.Cut(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	instFlag, rawVer, ok := strings.Cut(strings.TrimSpace(line), "|")
	if !ok {
		return false, "", nil
	}
	return strings.TrimSpace(instFlag) == "1", NormalizeSetipVersion(rawVer), nil
}

func probeRemoteArch(ctx context.Context, exec SessionExecutor, sessionID string) (string, error) {
	out, err := exec.ExecOnSession(ctx, sessionID, "uname -m", nil, 8*time.Second)
	if err != nil {
		return "", fmt.Errorf("检测服务器架构失败: %w", err)
	}
	return NormalizeLinuxArch(string(out))
}

// InspectRemote runs a fast single-roundtrip read-only inspection on the remote server.
func InspectRemote(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	savedCfg models.SetipServerConfig,
	localStatus models.SetipListCacheStatus,
) (models.SetipInspectResult, error) {
	if exec == nil {
		return models.SetipInspectResult{}, errors.New("SSH 会话执行器未就绪")
	}

	inspectScript := `
run_ro() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; elif command -v sudo >/dev/null 2>&1; then sudo -n "$@" 2>/dev/null || "$@"; else "$@"; fi
}
ARCH="$(uname -m 2>/dev/null || true)"
INSTALLED=0
IS_BASH=0
VER=""
if [ -x /usr/local/bin/setip ]; then
  INSTALLED=1
  if head -c 2 /usr/local/bin/setip 2>/dev/null | grep -q '^#!'; then
    IS_BASH=1
  fi
  VER="$(/usr/local/bin/setip --version 2>/dev/null | head -n 1 | sed 's/^setip[[:space:]]*//')"
fi
if [ -z "$VER" ]; then
  VER="$(run_ro cat /opt/geoip/cache/.gssh_setip_ver 2>/dev/null | head -n 1 | tr -d '\r')"
fi
HAS_TOML=0
HAS_LEGACY_CONF=0
if run_ro test -f /opt/geoip/config.toml 2>/dev/null; then
  HAS_TOML=1
fi
if run_ro test -f /opt/geoip/geoip.conf 2>/dev/null; then
  HAS_LEGACY_CONF=1
fi
PAUSED=0
if run_ro test -f /opt/geoip/.pause_fw 2>/dev/null; then
  PAUSED=1
fi
UNCONFIRMED=0
if run_ro test -s /opt/geoip/.fw_unconfirmed 2>/dev/null; then
  UNCONFIRMED=1
fi
HAS_RESIDUALS=0
for f in \
  /opt/geoip/cache/cn.txt \
  /opt/geoip/cache/CN.txt \
  /opt/geoip/cache/710000.txt \
  /opt/geoip/cache/810000.txt \
  /opt/geoip/cache/820000.txt \
  /opt/geoip/cache/manifest.json \
  /opt/geoip/cache/manifest.json.sig \
  /opt/geoip/geoip.conf \
  /opt/geoip/engine.py \
  /opt/geoip/setip.sh \
  /opt/geoip/lib \
  /opt/geoip/.setip.prev; do
  if run_ro test -e "$f" 2>/dev/null; then
    HAS_RESIDUALS=1
    break
  fi
done
if [ "$HAS_RESIDUALS" -eq 0 ] && command -v crontab >/dev/null 2>&1; then
  if run_ro test -e /etc/systemd/system/setip-update.timer 2>/dev/null || run_ro test -e /etc/systemd/system/setip-pf-refresh.timer 2>/dev/null; then
    HAS_RESIDUALS=1
  fi
fi
PUSHED_AT="$(run_ro cat /opt/geoip/cache/.gssh_pushed_at 2>/dev/null | head -n 1 | tr -d '\r')"
CACHE_CNT="$(run_ro sh -c 'ls -1 /opt/geoip/cache/*.txt 2>/dev/null | wc -l' | tr -d '[:space:]')"
printf '__GSSH_META__|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$INSTALLED" "$VER" "$PAUSED" "${CACHE_CNT:-0}" "$PUSHED_AT" "$ARCH" "$IS_BASH" "$HAS_TOML" "$HAS_LEGACY_CONF" "$UNCONFIRMED" "$HAS_RESIDUALS"
printf '__GSSH_STATUS_JSON_START__\n'
if [ "$INSTALLED" -eq 1 ] && [ "$IS_BASH" -eq 0 ]; then
  run_ro /usr/local/bin/setip status --json 2>/dev/null || true
fi
printf '\n__GSSH_STATUS_JSON_END__\n'
printf '__GSSH_TOML_START__\n'
if [ "$HAS_TOML" -eq 1 ]; then
  run_ro cat /opt/geoip/config.toml 2>/dev/null || true
fi
printf '\n__GSSH_TOML_END__\n'
printf '__GSSH_CONF_START__\n'
if [ "$HAS_LEGACY_CONF" -eq 1 ]; then
  run_ro cat /opt/geoip/geoip.conf 2>/dev/null || true
fi
printf '\n__GSSH_CONF_END__\n'
`
	outBytes, err := exec.ExecOnSession(ctx, sessionID, strings.TrimSpace(inspectScript), nil, 20*time.Second)
	if err != nil {
		return models.SetipInspectResult{}, fmt.Errorf("检查远程 setip 状态失败: %w", err)
	}
	outText := strings.ReplaceAll(string(outBytes), "\r\n", "\n")

	res := models.SetipInspectResult{
		ServerID:           savedCfg.ServerID,
		Mode:               savedCfg.Mode,
		LocalListUpdatedAt: localStatus.UpdatedAt,
	}
	if res.Mode != models.SetipModeServer && res.Mode != models.SetipModeLocal {
		res.Mode = models.SetipModeLocal
	}

	var isBash, hasTOML, hasLegacyConf, hasResiduals bool
	if idx := strings.Index(outText, "__GSSH_META__|"); idx >= 0 {
		line, _, _ := strings.Cut(outText[idx:], "\n")
		parts := strings.Split(line, "|")
		if len(parts) >= 12 {
			res.Installed = strings.TrimSpace(parts[1]) == "1"
			res.Version = NormalizeSetipVersion(parts[2])
			res.Paused = strings.TrimSpace(parts[3]) == "1"
			if cnt, cErr := strconv.Atoi(strings.TrimSpace(parts[4])); cErr == nil {
				res.CacheFileCount = cnt
			}
			res.ServerListUpdatedAt = strings.TrimSpace(parts[5])
			if normArch, aErr := NormalizeLinuxArch(parts[6]); aErr == nil {
				res.Arch = normArch
			} else {
				res.Arch = strings.TrimSpace(parts[6])
			}
			isBash = strings.TrimSpace(parts[7]) == "1"
			hasTOML = strings.TrimSpace(parts[8]) == "1"
			hasLegacyConf = strings.TrimSpace(parts[9]) == "1"
			res.Unconfirmed = strings.TrimSpace(parts[10]) == "1"
			hasResiduals = strings.TrimSpace(parts[11]) == "1"
		}
	}

	statusJSONRaw := extractSection(outText, "__GSSH_STATUS_JSON_START__", "__GSSH_STATUS_JSON_END__")
	tomlRaw := extractSection(outText, "__GSSH_TOML_START__", "__GSSH_TOML_END__")
	confRaw := extractSection(outText, "__GSSH_CONF_START__", "__GSSH_CONF_END__")

	// Detect legacy v1/v2 installation
	verOutdatedMajor := res.Installed && isVersionMajorLessThan(res.Version, 3)
	res.LegacyDetected = (res.Installed && (isBash || verOutdatedMajor)) || (hasLegacyConf && !hasTOML)

	tomlParsed := parseConfigTOML(tomlRaw)
	if tomlParsed.found {
		res.Mirror = tomlParsed.mirror
		res.EnableCron = tomlParsed.cronEnabled
		res.EnableNPM = tomlParsed.npmEnabled
		res.WhitelistV4 = tomlParsed.whitelistV4
		res.WhitelistV6 = tomlParsed.whitelistV6
		res.Rules = tomlParsed.rules
		res.Forwards = tomlParsed.forwards
		res.NPMGroups = tomlParsed.npmGroups
		if savedCfg.Mode == "" {
			if tomlParsed.cronEnabled {
				res.Mode = models.SetipModeServer
			} else {
				res.Mode = models.SetipModeLocal
			}
		}
	}

	if strings.TrimSpace(statusJSONRaw) != "" {
		var sj v3StatusJSON
		if json.Unmarshal([]byte(strings.TrimSpace(statusJSONRaw)), &sj) == nil && sj.OK {
			if v := NormalizeSetipVersion(sj.Version); v != "" {
				res.Version = v
			}
			if sj.Modules.FW.Paused || sj.Modules.PF.Paused {
				res.Paused = true
			}
			if sj.Modules.FW.Unconfirmed {
				res.Unconfirmed = true
			}
			res.EnableNPM = sj.Modules.NPM.Enabled
			if res.ServerListUpdatedAt == "" && strings.TrimSpace(sj.AppliedDataTS) != "" {
				res.ServerListUpdatedAt = strings.TrimSpace(sj.AppliedDataTS)
			}
			if len(sj.FWRules) > 0 {
				rules := make([]models.SetipRuleSpec, 0, len(sj.FWRules))
				for _, r := range sj.FWRules {
					rules = append(rules, models.SetipRuleSpec{
						Ports:   strings.Join(r.Ports, " "),
						Regions: strings.Join(r.Regions, ","),
						Enabled: r.Enabled,
					})
				}
				res.Rules = rules
			}
			if len(sj.PFRules) > 0 {
				fwds := make([]models.SetipPortForwardSpec, 0, len(sj.PFRules))
				for _, p := range sj.PFRules {
					fwds = append(fwds, models.SetipPortForwardSpec{
						ListenPort: p.ListenPort,
						TargetHost: p.TargetHost,
						TargetPort: p.TargetPort,
						Proto:      p.Proto,
						Label:      p.Label,
						Enabled:    p.Enabled,
					})
				}
				res.Forwards = fwds
			}
			if len(sj.NPMGroups) > 0 {
				grps := make([]string, 0, len(sj.NPMGroups))
				for _, g := range sj.NPMGroups {
					entry := g.Name + "|" + strings.Join(g.Regions, ",")
					if !g.Enabled {
						entry += "|off"
					}
					grps = append(grps, entry)
				}
				res.NPMGroups = grps
			}
		}
	}

	if res.LegacyDetected && hasLegacyConf {
		confParsed := parseGeoipConf(confRaw)
		if confParsed.found {
			if len(res.Rules) == 0 {
				res.Rules = confParsed.rules
			}
			if len(res.Forwards) == 0 {
				res.Forwards = confParsed.forwards
			}
			if len(res.NPMGroups) == 0 {
				res.NPMGroups = confParsed.npmGroups
			}
			if res.WhitelistV4 == "" {
				res.WhitelistV4 = confParsed.whitelistV4
			}
			if res.WhitelistV6 == "" {
				res.WhitelistV6 = confParsed.whitelistV6
			}
			res.EnableNPM = confParsed.enableNPM
			res.EnableCron = confParsed.enableCron
		}
	}

	if len(res.Rules) == 0 && len(savedCfg.Rules) > 0 {
		res.Rules = append([]models.SetipRuleSpec(nil), savedCfg.Rules...)
	} else if len(savedCfg.Rules) > 0 {
		labelByPorts := make(map[string]string, len(savedCfg.Rules))
		for _, sr := range savedCfg.Rules {
			if sr.Label != "" {
				labelByPorts[normalizeWhitespaceList(sr.Ports)] = sr.Label
			}
		}
		for i := range res.Rules {
			if res.Rules[i].Label == "" {
				res.Rules[i].Label = labelByPorts[normalizeWhitespaceList(res.Rules[i].Ports)]
			}
		}
	}
	if len(res.Forwards) == 0 && len(savedCfg.Forwards) > 0 {
		res.Forwards = append([]models.SetipPortForwardSpec(nil), savedCfg.Forwards...)
	}
	if !tomlParsed.found && !hasLegacyConf {
		res.WhitelistV4 = savedCfg.WhitelistV4
		res.WhitelistV6 = savedCfg.WhitelistV6
		res.EnableNPM = savedCfg.EnableNPM
		res.NPMGroups = append([]string(nil), savedCfg.NPMGroups...)
	}
	if res.Rules == nil {
		res.Rules = []models.SetipRuleSpec{}
	}
	if res.ServerListUpdatedAt == "" && savedCfg.LastPushedListAt != "" {
		res.ServerListUpdatedAt = savedCfg.LastPushedListAt
	}
	if res.Version == "" && savedCfg.LastPushedScriptVersion != "" {
		res.Version = NormalizeSetipVersion(savedCfg.LastPushedScriptVersion)
	}

	targetVer := NormalizeSetipVersion(localStatus.ScriptVersion)
	if IsSetipVersionOutdated(targetVer, LatestKnownSetipVersion) {
		targetVer = LatestKnownSetipVersion
	}
	res.LocalScriptVersion = targetVer

	if res.LegacyDetected {
		res.NeedsScriptUpgrade = true
	}
	if tomlParsed.found {
		if tomlParsed.baseURL != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(tomlParsed.baseURL)), "https://metowolf.github.io/") {
			hasResiduals = true
		}
	}
	for _, r := range res.Rules {
		if ruleContainsRemovedRegion(r.Regions) {
			hasResiduals = true
			break
		}
	}
	res.HasResiduals = hasResiduals
	if !res.Installed || IsSetipVersionOutdated(res.Version, targetVer) {
		res.NeedsScriptUpgrade = true
	}
	if res.Mode == models.SetipModeLocal {
		if res.NeedsScriptUpgrade {
			res.NeedsListPush = true
		}
		if res.CacheFileCount < 32 {
			res.NeedsListPush = true
		} else if isTimestampNewer(res.LocalListUpdatedAt, res.ServerListUpdatedAt) {
			res.NeedsListPush = true
		}
	}

	return res, nil
}

func isVersionMajorLessThan(ver string, wantMajor int) bool {
	nums, _, ok := parseSemverParts(ver)
	if !ok || len(nums) == 0 {
		return false
	}
	return nums[0] < wantMajor
}

// IsTimestampNewer reports whether newerTS is a strictly newer RFC3339 timestamp than olderTS.
func IsTimestampNewer(newerTS, olderTS string) bool {
	return isTimestampNewer(newerTS, olderTS)
}

func isTimestampNewer(localTS, serverTS string) bool {
	localTS = strings.TrimSpace(localTS)
	serverTS = strings.TrimSpace(serverTS)
	if localTS == "" {
		return false
	}
	if serverTS == "" {
		return true
	}
	lt, lErr := time.Parse(time.RFC3339Nano, localTS)
	st, sErr := time.Parse(time.RFC3339Nano, serverTS)
	if lErr == nil && sErr == nil {
		return lt.After(st)
	}
	return localTS > serverTS
}

func extractSection(text, startMarker, endMarker string) string {
	s := strings.Index(text, startMarker)
	if s < 0 {
		return ""
	}
	rest := text[s+len(startMarker):]
	e := strings.Index(rest, endMarker)
	if e < 0 {
		return strings.TrimSpace(rest)
	}
	return strings.TrimSpace(rest[:e])
}

type parsedConfigTOML struct {
	found          bool
	proxy          string
	mirror         string
	baseURL        string
	fwEnabled      bool
	localAllow     bool
	ipv6Mode       string
	whitelistV4    string
	whitelistV6    string
	sshRollback    bool
	sshTimeout     int
	pfEnabled      bool
	pfDNSCron      bool
	npmEnabled     bool
	npmRuntime     string
	npmContainer   string
	npmOutDir      string
	npmIncludePref string
	npmAllProv     bool
	cronEnabled    bool
	cronSchedule   string
	rules          []models.SetipRuleSpec
	forwards       []models.SetipPortForwardSpec
	npmGroups      []string
}

func defaultParsedConfigTOML() parsedConfigTOML {
	return parsedConfigTOML{
		baseURL:        DefaultIPListBaseURL,
		fwEnabled:      true,
		localAllow:     true,
		ipv6Mode:       "drop",
		sshRollback:    true,
		sshTimeout:     60,
		pfEnabled:      true,
		pfDNSCron:      true,
		npmRuntime:     "auto",
		npmContainer:   "npm",
		npmOutDir:      "/opt/npm/data/geoip",
		npmIncludePref: "/data/geoip",
		npmAllProv:     true,
		cronEnabled:    true,
		cronSchedule:   "30 4 * * 2",
	}
}

func parseConfigTOML(raw string) parsedConfigTOML {
	out := defaultParsedConfigTOML()
	if strings.TrimSpace(raw) == "" {
		return out
	}
	lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(raw, "\ufeff"), "\r\n", "\n"), "\n")
	section := ""
	var curFW *models.SetipRuleSpec
	var curPF *models.SetipPortForwardSpec
	type rawNPM struct {
		name    string
		regions string
		enabled bool
	}
	var npmList []rawNPM
	var curNPM *rawNPM

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			out.found = true
			name := strings.TrimSpace(line[2 : len(line)-2])
			curFW, curPF, curNPM = nil, nil, nil
			section = "[[" + name + "]]"
			switch name {
			case "fw_rules":
				out.rules = append(out.rules, models.SetipRuleSpec{Enabled: true})
				curFW = &out.rules[len(out.rules)-1]
			case "pf_rules":
				out.forwards = append(out.forwards, models.SetipPortForwardSpec{Proto: "tcp", Enabled: true})
				curPF = &out.forwards[len(out.forwards)-1]
			case "npm_groups":
				npmList = append(npmList, rawNPM{enabled: true})
				curNPM = &npmList[len(npmList)-1]
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			out.found = true
			section = strings.TrimSpace(line[1 : len(line)-1])
			curFW, curPF, curNPM = nil, nil, nil
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out.found = true
		k = strings.TrimSpace(k)
		v = stripTOMLInlineComment(strings.TrimSpace(v))
		switch section {
		case "general":
			switch k {
			case "proxy":
				out.proxy = unquoteTOMLStr(v)
			case "mirror":
				out.mirror = unquoteTOMLStr(v)
			case "base_url":
				if s := unquoteTOMLStr(v); s != "" {
					out.baseURL = s
				}
			}
		case "firewall":
			switch k {
			case "enabled":
				out.fwEnabled = v == "true"
			case "local_allow":
				out.localAllow = v == "true"
			case "ipv6_mode":
				if s := unquoteTOMLStr(v); s != "" {
					out.ipv6Mode = s
				}
			case "extra_allow":
				items := parseTOMLStrArray(v)
				v4, v6 := splitExtraAllowV4V6(strings.Join(items, " "))
				out.whitelistV4 = strings.Join(v4, " ")
				out.whitelistV6 = strings.Join(v6, " ")
			case "ssh_rollback":
				out.sshRollback = v == "true"
			case "ssh_rollback_timeout":
				if n, err := strconv.Atoi(v); err == nil && n >= 15 && n <= 600 {
					out.sshTimeout = n
				}
			}
		case "forward":
			switch k {
			case "enabled":
				out.pfEnabled = v == "true"
			case "dns_cron":
				out.pfDNSCron = v == "true"
			}
		case "npm":
			switch k {
			case "enabled":
				out.npmEnabled = v == "true"
			case "runtime":
				if s := unquoteTOMLStr(v); s != "" {
					out.npmRuntime = s
				}
			case "container":
				if s := unquoteTOMLStr(v); s != "" {
					out.npmContainer = s
				}
			case "out_dir":
				if s := unquoteTOMLStr(v); s != "" {
					out.npmOutDir = s
				}
			case "include_prefix":
				if s := unquoteTOMLStr(v); s != "" {
					out.npmIncludePref = s
				}
			case "all_provinces":
				out.npmAllProv = v == "true"
			}
		case "cron":
			switch k {
			case "enabled":
				out.cronEnabled = v == "true"
			case "schedule":
				if s := unquoteTOMLStr(v); s != "" {
					out.cronSchedule = s
				}
			}
		case "[[fw_rules]]":
			if curFW != nil {
				switch k {
				case "regions":
					curFW.Regions = strings.Join(parseTOMLStrArray(v), ",")
				case "ports":
					curFW.Ports = strings.Join(parseTOMLStrArray(v), " ")
				case "enabled":
					curFW.Enabled = v == "true"
				}
			}
		case "[[pf_rules]]":
			if curPF != nil {
				switch k {
				case "listen_port":
					curPF.ListenPort = unquoteTOMLStr(v)
				case "target_host":
					curPF.TargetHost = unquoteTOMLStr(v)
				case "target_port":
					curPF.TargetPort = unquoteTOMLStr(v)
				case "proto":
					curPF.Proto = unquoteTOMLStr(v)
				case "label":
					curPF.Label = unquoteTOMLStr(v)
				case "enabled":
					curPF.Enabled = v == "true"
				}
			}
		case "[[npm_groups]]":
			if curNPM != nil {
				switch k {
				case "name":
					curNPM.name = unquoteTOMLStr(v)
				case "regions":
					curNPM.regions = strings.Join(parseTOMLStrArray(v), ",")
				case "enabled":
					curNPM.enabled = v == "true"
				}
			}
		}
	}
	for _, g := range npmList {
		if g.name == "" || g.regions == "" {
			continue
		}
		entry := g.name + "|" + g.regions
		if !g.enabled {
			entry += "|off"
		}
		out.npmGroups = append(out.npmGroups, entry)
	}
	return out
}

func stripTOMLInlineComment(s string) string {
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			esc = false
			continue
		}
		if c == '\\' && inStr {
			esc = true
			continue
		}
		if c == '"' {
			inStr = !inStr
			continue
		}
		if c == '#' && !inStr {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func unquoteTOMLStr(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	return s
}

func parseTOMLStrArray(s string) []string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	inStr, esc := false, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if esc {
			cur.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' && inStr {
			cur.WriteByte(c)
			esc = true
			continue
		}
		if c == '"' {
			inStr = !inStr
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inStr {
			if tok := unquoteTOMLStr(cur.String()); tok != "" {
				out = append(out, tok)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if rem := strings.TrimSpace(cur.String()); rem != "" {
		if tok := unquoteTOMLStr(rem); tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func formatTOMLStringArray(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

var specialAllowCIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func validateAllowAddrForV3(addr netip.Addr, raw string) error {
	if addr.Is4In6() {
		return fmt.Errorf("禁止使用 IPv4 映射 IPv6 地址: %s", raw)
	}
	if !addr.IsGlobalUnicast() {
		return fmt.Errorf("禁止将特殊/保留地址加入白名单: %s", raw)
	}
	for _, sp := range specialAllowCIDRs {
		if addr.Is4() == sp.Addr().Is4() && sp.Contains(addr) {
			return fmt.Errorf("禁止将特殊/保留地址 (%s) 加入白名单: %s", sp.String(), raw)
		}
	}
	return nil
}

func validateExtraAllowForV3(rawList string) (string, error) {
	s := strings.TrimSpace(rawList)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", err
		}
		if p.Masked() != p {
			return "", fmt.Errorf("CIDR 网段不能包含主机位 (%s 应为 %s)", s, p.Masked().String())
		}
		if p.Bits() == 0 {
			return "", fmt.Errorf("禁止使用 /0 全网放行")
		}
		if p.Addr().Is4() && p.Bits() < 8 {
			return "", fmt.Errorf("禁止使用小于 /8 的超大 IPv4 网段")
		}
		if err := validateAllowAddrForV3(p.Addr(), s); err != nil {
			return "", err
		}
		for _, sp := range specialAllowCIDRs {
			if p.Addr().Is4() == sp.Addr().Is4() && p.Overlaps(sp) {
				return "", fmt.Errorf("禁止将特殊/保留网段 (%s) 加入白名单", sp.String())
			}
		}
		return s, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", err
	}
	if err := validateAllowAddrForV3(addr, s); err != nil {
		return "", err
	}
	return s, nil
}

func ruleContainsRemovedRegion(raw string) bool {
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '_' || r == ' ' || r == '\t' || r == ';' || r == '+' || r == '，' || r == '、'
	}) {
		switch strings.ToLower(strings.TrimSpace(tok)) {
		case "cn", "hk", "mo", "tw", "710000", "810000", "820000", "中国", "中国含港澳台", "全中国", "香港", "澳门", "台湾":
			return true
		}
	}
	return false
}

func buildConfigTOML(cfg models.SetipServerConfig, base parsedConfigTOML, enableCron bool) (string, error) {
	lowBaseURL := strings.ToLower(strings.TrimSpace(base.baseURL))
	if !strings.HasPrefix(lowBaseURL, "https://metowolf.github.io/") && !strings.HasPrefix(lowBaseURL, "https://raw.githubusercontent.com/metowolf/iplist/") {
		base.baseURL = DefaultIPListBaseURL
	}
	mirrorNorm, err := NormalizeMirrorURL(cfg.Mirror)
	if err != nil {
		return "", err
	}
	if base.ipv6Mode != "drop" && base.ipv6Mode != "ignore" && base.ipv6Mode != "allow" {
		base.ipv6Mode = "drop"
	}
	if base.sshTimeout < 15 || base.sshTimeout > 600 {
		base.sshTimeout = 60
	}
	if base.npmRuntime != "auto" && base.npmRuntime != "docker" && base.npmRuntime != "podman" && base.npmRuntime != "native" {
		base.npmRuntime = "auto"
	}
	if base.npmContainer == "" {
		base.npmContainer = "npm"
	}
	if base.npmOutDir == "" {
		base.npmOutDir = "/opt/npm/data/geoip"
	}
	if base.npmIncludePref == "" {
		base.npmIncludePref = "/data/geoip"
	}
	if base.cronSchedule == "" {
		base.cronSchedule = "30 4 * * 2"
	}

	var extraTokens []string
	for _, rawList := range []string{cfg.WhitelistV4, cfg.WhitelistV6} {
		for _, tok := range strings.FieldsFunc(rawList, func(r rune) bool {
			return r == ' ' || r == ',' || r == '\t' || r == '\r' || r == '\n' || r == ';' || r == '，'
		}) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			cleanTok, err := validateExtraAllowForV3(tok)
			if err != nil {
				return "", fmt.Errorf("白名单地址无效 %q: %w", tok, err)
			}
			extraTokens = append(extraTokens, cleanTok)
		}
	}

	type fwRuleTOML struct {
		regions []string
		ports   []string
		enabled bool
	}
	var fwRules []fwRuleTOML
	portCovered := make(map[string]bool)
	for _, r := range cfg.Rules {
		portsNorm := normalizeWhitespaceList(r.Ports)
		if portsNorm == "" {
			continue
		}
		if !isPortTargetSpec(portsNorm) {
			return "", fmt.Errorf("防火墙端口格式无效: %s", r.Ports)
		}
		tokens, _, err := NormalizeRegionTokens(r.Regions)
		if err != nil {
			return "", fmt.Errorf("防火墙规则 (%s) 地区无效: %w", portsNorm, err)
		}
		portList := strings.Fields(portsNorm)
		if r.Enabled {
			for _, pt := range portList {
				portCovered[pt] = true
			}
		}
		fwRules = append(fwRules, fwRuleTOML{regions: tokens, ports: portList, enabled: r.Enabled})
	}

	var pfRules []models.SetipPortForwardSpec
	for _, f := range cfg.Forwards {
		lp := strings.TrimSpace(f.ListenPort)
		th := strings.TrimSpace(f.TargetHost)
		if lp == "" || th == "" {
			continue
		}
		if !portTokenRe.MatchString(lp) {
			return "", fmt.Errorf("转发监听端口格式无效: %s", lp)
		}
		tp := strings.TrimSpace(f.TargetPort)
		if tp == "" {
			if strings.Contains(lp, "-") {
				tp = "same"
			} else {
				tp = lp
			}
		}
		proto := strings.ToLower(strings.TrimSpace(f.Proto))
		if proto != "udp" && proto != "both" {
			proto = "tcp"
		}
		label := strings.TrimSpace(f.Label)
		if label == "" {
			label = "pf_" + lp
		}
		if strings.TrimSpace(f.GeoIP) != "" {
			geoTokens, _, err := NormalizeRegionTokens(f.GeoIP)
			if err != nil {
				return "", fmt.Errorf("端口转发 (%s) 地区限制无效: %w", lp, err)
			}
			if !portCovered[lp] {
				if f.Enabled {
					portCovered[lp] = true
				}
				fwRules = append(fwRules, fwRuleTOML{
					regions: geoTokens,
					ports:   []string{lp},
					enabled: f.Enabled,
				})
			}
		}
		pfRules = append(pfRules, models.SetipPortForwardSpec{
			ListenPort: lp,
			TargetHost: th,
			TargetPort: tp,
			Proto:      proto,
			Label:      label,
			Enabled:    f.Enabled,
		})
	}

	type npmGroupTOML struct {
		name    string
		regions []string
		enabled bool
	}
	var npmGroups []npmGroupTOML
	for _, rawGrp := range cfg.NPMGroups {
		rawGrp = strings.TrimSpace(rawGrp)
		if rawGrp == "" {
			continue
		}
		gName, gRegionsCSV, gState, err := parseNPMGroupSpec(rawGrp)
		if err != nil {
			return "", err
		}
		npmGroups = append(npmGroups, npmGroupTOML{
			name:    gName,
			regions: strings.Split(gRegionsCSV, ","),
			enabled: gState != "off",
		})
	}

	enableFW := len(fwRules) > 0 || len(extraTokens) > 0 || (base.found && base.fwEnabled)
	enablePF := len(pfRules) > 0
	pfCron := enableCron && base.pfDNSCron

	var sb strings.Builder
	sb.WriteString("# setip v3 配置文件\n")
	sb.WriteString("schema_version = 3\n\n")

	sb.WriteString("[general]\n")
	fmt.Fprintf(&sb, "proxy = %s\n", strconv.Quote(base.proxy))
	fmt.Fprintf(&sb, "mirror = %s\n", strconv.Quote(mirrorNorm))
	fmt.Fprintf(&sb, "base_url = %s\n\n", strconv.Quote(base.baseURL))

	sb.WriteString("[firewall]\n")
	fmt.Fprintf(&sb, "enabled = %t\n", enableFW)
	fmt.Fprintf(&sb, "local_allow = %t\n", base.localAllow)
	fmt.Fprintf(&sb, "ipv6_mode = %s\n", strconv.Quote(base.ipv6Mode))
	fmt.Fprintf(&sb, "extra_allow = %s\n", formatTOMLStringArray(extraTokens))
	fmt.Fprintf(&sb, "ssh_rollback = %t\n", base.sshRollback)
	fmt.Fprintf(&sb, "ssh_rollback_timeout = %d\n\n", base.sshTimeout)

	sb.WriteString("[forward]\n")
	fmt.Fprintf(&sb, "enabled = %t\n", enablePF)
	fmt.Fprintf(&sb, "dns_cron = %t\n\n", pfCron)

	sb.WriteString("[npm]\n")
	fmt.Fprintf(&sb, "enabled = %t\n", cfg.EnableNPM)
	fmt.Fprintf(&sb, "runtime = %s\n", strconv.Quote(base.npmRuntime))
	fmt.Fprintf(&sb, "container = %s\n", strconv.Quote(base.npmContainer))
	fmt.Fprintf(&sb, "out_dir = %s\n", strconv.Quote(base.npmOutDir))
	fmt.Fprintf(&sb, "include_prefix = %s\n", strconv.Quote(base.npmIncludePref))
	fmt.Fprintf(&sb, "all_provinces = %t\n\n", base.npmAllProv)

	sb.WriteString("[cron]\n")
	fmt.Fprintf(&sb, "enabled = %t\n", enableCron)
	fmt.Fprintf(&sb, "schedule = %s\n", strconv.Quote(base.cronSchedule))

	for _, r := range fwRules {
		sb.WriteString("\n[[fw_rules]]\n")
		fmt.Fprintf(&sb, "regions = %s\n", formatTOMLStringArray(r.regions))
		fmt.Fprintf(&sb, "ports = %s\n", formatTOMLStringArray(r.ports))
		fmt.Fprintf(&sb, "enabled = %t\n", r.enabled)
	}
	for _, f := range pfRules {
		sb.WriteString("\n[[pf_rules]]\n")
		fmt.Fprintf(&sb, "listen_port = %s\n", strconv.Quote(f.ListenPort))
		fmt.Fprintf(&sb, "target_host = %s\n", strconv.Quote(f.TargetHost))
		fmt.Fprintf(&sb, "target_port = %s\n", strconv.Quote(f.TargetPort))
		fmt.Fprintf(&sb, "proto = %s\n", strconv.Quote(f.Proto))
		fmt.Fprintf(&sb, "label = %s\n", strconv.Quote(f.Label))
		fmt.Fprintf(&sb, "enabled = %t\n", f.Enabled)
	}
	for _, g := range npmGroups {
		sb.WriteString("\n[[npm_groups]]\n")
		fmt.Fprintf(&sb, "name = %s\n", strconv.Quote(g.name))
		fmt.Fprintf(&sb, "regions = %s\n", formatTOMLStringArray(g.regions))
		fmt.Fprintf(&sb, "enabled = %t\n", g.enabled)
	}
	return sb.String(), nil
}

// Legacy geoip.conf parser — kept for InspectRemote display & legacy upgrade helper.

type parsedGeoipConf struct {
	found          bool
	proxy          string
	baseURL        string
	enableNPM      bool
	npmRuntime     string
	npmContainer   string
	npmOutDir      string
	npmIncludePref string
	npmAllProv     string
	npmCFRealIP    bool
	enableFW       bool
	localAllow     string
	ipv6Mode       string
	whitelistV4    string
	whitelistV6    string
	sshRollback    string
	sshTimeout     string
	enablePF       bool
	pfDNSCron      bool
	enableCron     bool
	cronSchedule   string
	rules          []models.SetipRuleSpec
	npmGroups      []string
	forwards       []models.SetipPortForwardSpec
}

func parseGeoipConf(raw string) parsedGeoipConf {
	out := parsedGeoipConf{
		baseURL:        DefaultIPListBaseURL,
		npmRuntime:     "auto",
		npmContainer:   "npm",
		npmOutDir:      "/opt/npm/data/geoip",
		npmIncludePref: "/data/geoip",
		npmAllProv:     "yes",
		enableFW:       true,
		localAllow:     "yes",
		ipv6Mode:       "drop",
		sshRollback:    "yes",
		sshTimeout:     "60",
		enablePF:       true,
		pfDNSCron:      true,
		enableCron:     true,
		cronSchedule:   "30 4 * * 2",
	}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	inArray := ""
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if inArray != "" {
			if line == ")" || strings.HasPrefix(line, ")") {
				inArray = ""
				continue
			}
			val := unquoteBashString(strings.TrimSuffix(line, ")"))
			if val != "" {
				if inArray == "RULES" {
					parseConfRuleItem(val, &out)
				} else if inArray == "PF_RULES" {
					if pf, ok := parseConfPFRuleItem(val); ok {
						out.forwards = append(out.forwards, pf)
					}
				}
			}
			if strings.HasSuffix(line, ")") {
				inArray = ""
			}
			continue
		}
		if strings.HasPrefix(line, "RULES=(") {
			out.found = true
			rest := strings.TrimSpace(strings.TrimPrefix(line, "RULES=("))
			if strings.HasSuffix(rest, ")") {
				if item := unquoteBashString(strings.TrimSuffix(rest, ")")); item != "" {
					parseConfRuleItem(item, &out)
				}
			} else {
				inArray = "RULES"
			}
			continue
		}
		if strings.HasPrefix(line, "PF_RULES=(") {
			out.found = true
			rest := strings.TrimSpace(strings.TrimPrefix(line, "PF_RULES=("))
			if strings.HasSuffix(rest, ")") {
				if item := unquoteBashString(strings.TrimSuffix(rest, ")")); item != "" {
					if pf, ok := parseConfPFRuleItem(item); ok {
						out.forwards = append(out.forwards, pf)
					}
				}
			} else {
				inArray = "PF_RULES"
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		val := unquoteBashString(strings.TrimSpace(v))
		out.found = true
		switch k {
		case "PROXY":
			out.proxy = val
		case "BASE_URL":
			if val != "" {
				trimmedBase := strings.TrimRight(strings.TrimSpace(val), "/")
				if strings.HasPrefix(strings.ToLower(trimmedBase), "https://metowolf.github.io/") {
					out.baseURL = trimmedBase
				} else {
					out.baseURL = DefaultIPListBaseURL
				}
			}
		case "ENABLE_NPM":
			out.enableNPM = strings.EqualFold(val, "yes")
		case "NPM_RUNTIME":
			if val != "" {
				out.npmRuntime = val
			}
		case "NPM_CONTAINER":
			if val != "" {
				out.npmContainer = val
			}
		case "NPM_OUT_DIR":
			if val != "" {
				out.npmOutDir = val
			}
		case "NPM_INCLUDE_PREFIX":
			if val != "" {
				out.npmIncludePref = val
			}
		case "NPM_ALL_PROVINCES":
			if val != "" {
				out.npmAllProv = val
			}
		case "NPM_CF_REALIP":
			out.npmCFRealIP = strings.EqualFold(val, "yes")
		case "ENABLE_FW":
			out.enableFW = strings.EqualFold(val, "yes")
		case "LOCAL_ALLOW":
			if val != "" {
				out.localAllow = val
			}
		case "IPV6_MODE":
			if val != "" {
				out.ipv6Mode = val
			}
		case "EXTRA_ALLOW":
			v4s, v6s := splitExtraAllowV4V6(val)
			out.whitelistV4 = strings.Join(v4s, " ")
			out.whitelistV6 = strings.Join(v6s, " ")
		case "ENABLE_SSH_ROLLBACK":
			if val != "" {
				out.sshRollback = val
			}
		case "SSH_ROLLBACK_TIMEOUT":
			if val != "" {
				out.sshTimeout = val
			}
		case "ENABLE_PF":
			out.enablePF = strings.EqualFold(val, "yes")
		case "PF_DNS_CRON":
			out.pfDNSCron = strings.EqualFold(val, "yes")
		case "ENABLE_CRON":
			out.enableCron = strings.EqualFold(val, "yes")
		case "CRON_SCHEDULE":
			if val != "" {
				out.cronSchedule = val
			}
		}
	}
	return out
}

func unquoteBashString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		quote := s[0]
		s = s[1 : len(s)-1]
		if quote == '"' {
			var sb strings.Builder
			for i := 0; i < len(s); i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
					sb.WriteByte(s[i])
				} else {
					sb.WriteByte(s[i])
				}
			}
			return sb.String()
		}
	}
	return s
}

func isPortTargetSpec(target string) bool {
	toks := strings.FieldsFunc(target, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	})
	if len(toks) == 0 {
		return false
	}
	for _, t := range toks {
		if !portTokenRe.MatchString(t) {
			return false
		}
	}
	return true
}

func parseConfRuleItem(raw string, dst *parsedGeoipConf) {
	parts := strings.Split(raw, "|")
	if len(parts) < 2 || len(parts) > 3 {
		return
	}
	regions := strings.TrimSpace(parts[0])
	target := strings.TrimSpace(parts[1])
	if regions == "" || target == "" {
		return
	}
	enabled := true
	if len(parts) == 3 && strings.EqualFold(strings.TrimSpace(parts[2]), "off") {
		enabled = false
	}
	if isPortTargetSpec(target) {
		dst.rules = append(dst.rules, models.SetipRuleSpec{
			Ports:   normalizeWhitespaceList(target),
			Regions: regions,
			Enabled: enabled,
		})
	} else {
		entry := target + "|" + regions
		if !enabled {
			entry += "|off"
		}
		dst.npmGroups = append(dst.npmGroups, entry)
	}
}

func parseConfPFRuleItem(raw string) (models.SetipPortForwardSpec, bool) {
	parts := strings.Split(raw, "|")
	if len(parts) < 4 || len(parts) > 6 {
		return models.SetipPortForwardSpec{}, false
	}
	lp := strings.TrimSpace(parts[0])
	th := strings.TrimSpace(parts[1])
	tp := strings.TrimSpace(parts[2])
	pr := strings.ToLower(strings.TrimSpace(parts[3]))
	if lp == "" || th == "" || tp == "" || pr == "" {
		return models.SetipPortForwardSpec{}, false
	}
	label := ""
	if len(parts) >= 5 {
		label = strings.TrimSpace(parts[4])
	}
	enabled := true
	if len(parts) == 6 && strings.EqualFold(strings.TrimSpace(parts[5]), "off") {
		enabled = false
	}
	return models.SetipPortForwardSpec{
		ListenPort: lp,
		TargetHost: th,
		TargetPort: tp,
		Proto:      pr,
		Label:      label,
		Enabled:    enabled,
	}, true
}

func splitExtraAllowV4V6(raw string) ([]string, []string) {
	var v4, v6 []string
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t' || r == '\n' || r == ';'
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if p, err := parsePrefixOrAddr(tok); err == nil {
			if p.Addr().Is4() {
				v4 = append(v4, tok)
			} else {
				v6 = append(v6, tok)
			}
			continue
		}
		if strings.Contains(tok, ":") {
			v6 = append(v6, tok)
		} else {
			v4 = append(v4, tok)
		}
	}
	return v4, v6
}

func normalizeWhitespaceList(raw string) string {
	toks := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t' || r == '，' || r == ';'
	})
	return strings.Join(toks, " ")
}

func isReservedNPMGroupName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "china", "allow", "cloudflare-realip":
		return true
	}
	if _, ok := provShortToCode[low]; ok {
		return true
	}
	if _, ok := provCodeToShort[low]; ok {
		return true
	}
	return false
}

func parseNPMGroupSpec(raw string) (groupName, regionsCSV, state string, err error) {
	state = "on"
	parts := strings.Split(raw, "|")
	if len(parts) == 3 {
		st := strings.ToLower(strings.TrimSpace(parts[2]))
		if st == "off" {
			state = "off"
		}
		parts = parts[:2]
	}
	if len(parts) == 2 {
		a := strings.TrimSpace(parts[0])
		b := strings.TrimSpace(parts[1])
		aName := strings.TrimSuffix(a, ".conf")
		bName := strings.TrimSuffix(b, ".conf")
		toksB, _, errB := NormalizeRegionTokens(b)
		toksA, _, errA := NormalizeRegionTokens(a)
		aValidName := npmGroupRe.MatchString(aName)
		bValidName := npmGroupRe.MatchString(bName)

		switch {
		case errB == nil && aValidName && (!bValidName || errA != nil || isReservedNPMGroupName(aName) || strings.Contains(b, ",") || strings.Contains(aName, "_")):
			groupName = aName
			regionsCSV = strings.Join(toksB, ",")
		case errA == nil && bValidName:
			groupName = bName
			regionsCSV = strings.Join(toksA, ",")
		case errB == nil && aValidName:
			groupName = aName
			regionsCSV = strings.Join(toksB, ",")
		default:
			return "", "", "", fmt.Errorf("NPM 自定义组格式无效: %s", raw)
		}
	} else if len(parts) == 1 {
		toks, comboKey, e := NormalizeRegionTokens(parts[0])
		if e != nil {
			return "", "", "", fmt.Errorf("NPM 自定义组地区无效 (%s): %w", raw, e)
		}
		regionsCSV = strings.Join(toks, ",")
		groupName = comboKey
		if isReservedNPMGroupName(groupName) {
			groupName = "custom_" + groupName
		}
	} else {
		return "", "", "", fmt.Errorf("NPM 自定义组格式无效: %s", raw)
	}

	if !npmGroupRe.MatchString(groupName) || isReservedNPMGroupName(groupName) {
		if !isReservedNPMGroupName("custom_"+groupName) && npmGroupRe.MatchString("custom_"+groupName) {
			groupName = "custom_" + groupName
		} else {
			return "", "", "", fmt.Errorf("NPM 组名无效或为保留名: %s", groupName)
		}
	}
	return groupName, regionsCSV, state, nil
}

func collectActiveRuleRegions(cfg models.SetipServerConfig) []string {
	var out []string
	for _, r := range cfg.Rules {
		if strings.TrimSpace(r.Regions) != "" {
			out = append(out, r.Regions)
		}
	}
	for _, f := range cfg.Forwards {
		if strings.TrimSpace(f.GeoIP) != "" {
			out = append(out, f.GeoIP)
		}
	}
	for _, g := range cfg.NPMGroups {
		if _, regCSV, _, err := parseNPMGroupSpec(g); err == nil && regCSV != "" {
			out = append(out, regCSV)
		}
	}
	return out
}

// BuildCacheBundleTarGz builds an in-memory tar.gz archive containing the verified ELF binary
// for `arch`, all 32 unmodified raw .txt files, and metadata markers.
func BuildCacheBundleTarGz(cacheDir, arch, pushedAt string) ([]byte, error) {
	normArch, err := NormalizeLinuxArch(arch)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(pushedAt) == "" {
		pushedAt = time.Now().UTC().Format(time.RFC3339)
	}
	binBytes, err := os.ReadFile(cachedBinaryPath(cacheDir, normArch))
	if err != nil || !bytes.HasPrefix(binBytes, []byte{0x7f, 'E', 'L', 'F'}) {
		return nil, fmt.Errorf("读取本地缓存 setip-linux-%s 失败: %w", normArch, err)
	}

	rawDir := filepath.Join(cacheDir, "raw")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	now := time.Now().UTC()
	writeEntry := func(name string, mode int64, data []byte) error {
		hdr := &tar.Header{
			Name:    name,
			Mode:    mode,
			Size:    int64(len(data)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if err := writeEntry("setip", 0o755, binBytes); err != nil {
		return nil, err
	}

	baseFiles := requiredBaseListFiles()
	for _, fname := range baseFiles {
		data, rErr := os.ReadFile(filepath.Join(rawDir, fname))
		if rErr != nil || len(data) == 0 {
			return nil, fmt.Errorf("本地基础 IP 库缺失或为空: %s", fname)
		}
		if err := writeEntry("cache/"+fname, 0o644, data); err != nil {
			return nil, err
		}
	}

	if err := writeEntry("cache/.gssh_pushed_at", 0o644, []byte(pushedAt+"\n")); err != nil {
		return nil, err
	}
	binVer, _, _ := readCachedBinaryInfo(cacheDir, normArch)
	if binVer == "" {
		binVer = LatestKnownSetipVersion
	}
	if err := writeEntry("cache/.gssh_setip_ver", 0o644, []byte(binVer+"\n")); err != nil {
		return nil, err
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// PushCacheBundleToServer detects remote Linux arch, ensures the matching ELF binary is cached,
// and streams the signed tar.gz bundle over SSH stdin to install /usr/local/bin/setip and /opt/geoip/cache.
func PushCacheBundleToServer(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	cacheDir string,
) (string, error) {
	return pushCacheBundleToServerWithSources(ctx, exec, sessionID, models.ProxyConfig{}, cacheDir, "", defaultUpstreamSources())
}

func cachedBinaryNeedsSync(cacheDir, normArch string) (hasLocal bool, needSync bool) {
	cachedVer, _, has := readCachedBinaryInfo(cacheDir, normArch)
	if !has {
		return false, true
	}
	if cachedVer == "" || IsSetipVersionOutdated(cachedVer, LatestKnownSetipVersion) {
		return true, true
	}
	status := GetCacheStatus(cacheDir, nil)
	if status.ScriptVersion != "" && IsSetipVersionOutdated(cachedVer, status.ScriptVersion) {
		return true, true
	}
	return true, false
}

func pushCacheBundleToServerWithSources(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	arch string,
	sources UpstreamSources,
) (string, error) {
	if exec == nil {
		return "", errors.New("SSH 会话执行器未就绪")
	}
	if strings.TrimSpace(arch) == "" {
		detected, err := probeRemoteArch(ctx, exec, sessionID)
		if err != nil {
			return "", err
		}
		arch = detected
	}
	normArch, err := NormalizeLinuxArch(arch)
	if err != nil {
		return "", err
	}
	if hasLocal, needSync := cachedBinaryNeedsSync(cacheDir, normArch); needSync {
		if _, _, _, bErr := EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, normArch, sources); bErr != nil && !hasLocal {
			return "", fmt.Errorf("获取 %s 架构 setip 二进制失败: %w", normArch, bErr)
		}
	}

	pushedAt := time.Now().UTC().Format(time.RFC3339)
	bundleBytes, err := BuildCacheBundleTarGz(cacheDir, normArch, pushedAt)
	if err != nil {
		return "", err
	}

	installScript := `
set -eu
STAGE="/opt/geoip/.stage_$$"
rm -rf "$STAGE" /opt/geoip/cache.old /opt/geoip/cache.new
mkdir -p /opt/geoip /usr/local/bin "$STAGE"
tar -xzf - -C "$STAGE"
chmod 0755 "$STAGE/setip"
mv -f "$STAGE/setip" /usr/local/bin/.setip.gssh.tmp
mv -f /usr/local/bin/.setip.gssh.tmp /usr/local/bin/setip
mv -f "$STAGE/cache" /opt/geoip/cache.new
if [ -d /opt/geoip/cache ]; then
  mv -f /opt/geoip/cache /opt/geoip/cache.old
fi
mv -f /opt/geoip/cache.new /opt/geoip/cache
rm -rf /opt/geoip/cache.old "$STAGE" /opt/geoip/.setip.prev
`
	cmd := wrapRootShellWithStdin(strings.TrimSpace(installScript))
	if out, err := exec.ExecOnSession(ctx, sessionID, cmd, bytes.NewReader(bundleBytes), 3*time.Minute); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return "", fmt.Errorf("推送 IP 库至服务器失败: %s (%w)", msg, err)
		}
		return "", fmt.Errorf("推送 IP 库至服务器失败: %w", err)
	}
	return pushedAt, nil
}

func checkRemoteNotLegacy(ctx context.Context, exec SessionExecutor, sessionID string) error {
	probeCmd := `
if [ -f /opt/geoip/geoip.conf ] && [ ! -f /opt/geoip/config.toml ]; then
  echo "LEGACY_CONF"
elif [ -x /usr/local/bin/setip ] && head -c 2 /usr/local/bin/setip 2>/dev/null | grep -q '^#!'; then
  echo "LEGACY_BIN"
else
  echo "OK"
fi`
	out, err := exec.ExecOnSession(ctx, sessionID, strings.TrimSpace(probeCmd), nil, 10*time.Second)
	if err != nil {
		return nil
	}
	s := strings.TrimSpace(string(out))
	if strings.Contains(s, "LEGACY_CONF") || strings.Contains(s, "LEGACY_BIN") {
		return errors.New("检测到服务器仍为旧版 setip，请先手动升级至 v3")
	}
	return nil
}

// ApplyConfig applies cfg to the remote server according to cfg.Mode ("local" vs "server").
func ApplyConfig(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	cfg models.SetipServerConfig,
	combos []models.SetipComboPreset,
) (models.SetipServerConfig, error) {
	return ApplyConfigWithSources(ctx, exec, sessionID, proxyCfg, cacheDir, cfg, combos, defaultUpstreamSources())
}

// ApplyConfigWithSources performs ApplyConfig with customizable UpstreamSources for deterministic testing.
func ApplyConfigWithSources(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	cfg models.SetipServerConfig,
	combos []models.SetipComboPreset,
	sources UpstreamSources,
) (models.SetipServerConfig, error) {
	if exec == nil {
		return models.SetipServerConfig{}, errors.New("SSH 会话执行器未就绪")
	}
	if err := checkRemoteNotLegacy(ctx, exec, sessionID); err != nil {
		return models.SetipServerConfig{}, err
	}

	mode := models.SetipRunMode(strings.ToLower(strings.TrimSpace(string(cfg.Mode))))
	if mode != models.SetipModeServer {
		mode = models.SetipModeLocal
	}
	cfg.Mode = mode

	existingBase := readRemoteConfigTOML(ctx, exec, sessionID)

	if mode == models.SetipModeLocal {
		activeRegions := collectActiveRuleRegions(cfg)
		status := GetCacheStatus(cacheDir, combos)
		isCustomSource := (strings.TrimSpace(sources.IPListBaseURL) != "" && strings.TrimRight(strings.TrimSpace(sources.IPListBaseURL), "/") != strings.TrimRight(DefaultIPListBaseURL, "/")) ||
			(strings.TrimSpace(sources.ReleaseBaseURL) != "" && strings.TrimRight(strings.TrimSpace(sources.ReleaseBaseURL), "/") != DefaultSetipReleaseBaseURL) ||
			(strings.TrimSpace(sources.SetipScriptURL) != "")
		if isCustomSource || !status.Ready || status.ScriptVersion == "" || IsSetipVersionOutdated(status.ScriptVersion, LatestKnownSetipVersion) || CacheListsNeedUpgrade(cacheDir) {
			refreshed, rErr := RefreshLocalListsWithSources(ctx, proxyCfg, cacheDir, combos, activeRegions, sources)
			if rErr != nil {
				if !status.Ready {
					return models.SetipServerConfig{}, rErr
				}
			} else {
				status = refreshed
			}
		} else {
			_, _, _, _ = EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, "amd64", sources)
			status = GetCacheStatus(cacheDir, combos)
		}

		arch, err := probeRemoteArch(ctx, exec, sessionID)
		if err != nil {
			return models.SetipServerConfig{}, err
		}
		pushedAt, err := pushCacheBundleToServerWithSources(ctx, exec, sessionID, proxyCfg, cacheDir, arch, sources)
		if err != nil {
			return models.SetipServerConfig{}, err
		}
		tomlText, err := buildConfigTOML(cfg, existingBase, false)
		if err != nil {
			return models.SetipServerConfig{}, err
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
/usr/local/bin/setip apply --cache
`, tomlB64)

		if out, err := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(applyScript)), nil, 3*time.Minute); err != nil {
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				return models.SetipServerConfig{}, fmt.Errorf("应用本地模式规则失败: %s (%w)", msg, err)
			}
			return models.SetipServerConfig{}, fmt.Errorf("应用本地模式规则失败: %w", err)
		}
		// Second SSH roundtrip confirms live SSH connectivity and locks in watchdog
		if out, err := exec.ExecOnSession(ctx, sessionID, wrapRootShell("/usr/local/bin/setip confirm --json"), nil, 20*time.Second); err != nil {
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				return models.SetipServerConfig{}, fmt.Errorf("确认 SSH 防火墙变更失败: %s (%w)", msg, err)
			}
			return models.SetipServerConfig{}, fmt.Errorf("确认 SSH 防火墙变更失败: %w", err)
		}

		if status.UpdatedAt != "" {
			cfg.LastPushedListAt = status.UpdatedAt
		}
		if pushedAt > cfg.LastPushedListAt {
			cfg.LastPushedListAt = pushedAt
		}
		if status.ScriptVersion != "" {
			cfg.LastPushedScriptVersion = status.ScriptVersion
		} else {
			cfg.LastPushedScriptVersion = LatestKnownSetipVersion
		}
		cfg.LastAppliedAt = time.Now().UTC().Format(time.RFC3339)
		return cfg, nil
	}

	// Server mode: install/update verified v3 ELF binary on server (with local fallback), write config.toml, update + confirm.
	mirrorNorm, err := NormalizeMirrorURL(cfg.Mirror)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	cfg.Mirror = mirrorNorm

	tomlText, err := buildConfigTOML(cfg, existingBase, true)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	tomlB64 := base64.StdEncoding.EncodeToString([]byte(tomlText))

	if err := installSetipV3OnServer(ctx, exec, sessionID, proxyCfg, cacheDir, "", cfg.Mirror, sources); err != nil {
		return models.SetipServerConfig{}, err
	}

	serverApplyScript := fmt.Sprintf(`
set -eu
mkdir -p /opt/geoip /opt/geoip/cache
TMP_CONF="/opt/geoip/.config.toml.gssh.$$"
printf '%%s' '%s' | base64 -d > "$TMP_CONF"
chmod 0600 "$TMP_CONF"
mv -f "$TMP_CONF" /opt/geoip/config.toml
rm -f /opt/geoip/.pause_fw /opt/geoip/.pause_pf /opt/geoip/.fw_unconfirmed
/usr/local/bin/setip update
`, tomlB64)

	if out, err := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(serverApplyScript)), nil, 5*time.Minute); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return models.SetipServerConfig{}, fmt.Errorf("服务器更新并应用规则失败: %s (%w)", msg, err)
		}
		return models.SetipServerConfig{}, fmt.Errorf("服务器更新并应用规则失败: %w", err)
	}
	if out, err := exec.ExecOnSession(ctx, sessionID, wrapRootShell("/usr/local/bin/setip confirm --json"), nil, 20*time.Second); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return models.SetipServerConfig{}, fmt.Errorf("确认 SSH 防火墙变更失败: %s (%w)", msg, err)
		}
		return models.SetipServerConfig{}, fmt.Errorf("确认 SSH 防火墙变更失败: %w", err)
	}

	cfg.LastAppliedAt = time.Now().UTC().Format(time.RFC3339)
	return cfg, nil
}

func installSetipV3OnServer(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	arch string,
	mirror string,
	sources UpstreamSources,
) error {
	if strings.TrimSpace(arch) == "" {
		detected, err := probeRemoteArch(ctx, exec, sessionID)
		if err != nil {
			return err
		}
		arch = detected
	}
	normArch, err := NormalizeLinuxArch(arch)
	if err != nil {
		return err
	}

	relBase := strings.TrimRight(strings.TrimSpace(sources.ReleaseBaseURL), "/")
	if relBase == "" {
		relBase = DefaultSetipReleaseBaseURL
	}
	assetName := "setip-linux-" + normArch
	assetURL := ApplyMirrorURL(relBase+"/"+assetName, mirror)
	csURL := ApplyMirrorURL(relBase+"/checksums.txt", mirror)
	if strings.TrimSpace(sources.SetipScriptURL) != "" && normArch == "amd64" && strings.TrimSpace(sources.ReleaseBaseURL) == "" {
		assetURL = ApplyMirrorURL(strings.TrimSpace(sources.SetipScriptURL), mirror)
	}
	if strings.TrimSpace(sources.SetipSHA256URL) != "" && strings.TrimSpace(sources.ReleaseBaseURL) == "" {
		csURL = ApplyMirrorURL(strings.TrimSpace(sources.SetipSHA256URL), mirror)
	}

	dlScript := fmt.Sprintf(`
set -eu
mkdir -p /usr/local/bin /opt/geoip /opt/geoip/cache
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
ASSET='%s'
ASSET_URL='%s'
CS_URL='%s'
DL_OK=0
if command -v curl >/dev/null 2>&1; then
  if curl -fsSL --connect-timeout 10 --max-time 60 "$ASSET_URL" -o "$TMPD/$ASSET" 2>/dev/null && \
     curl -fsSL --connect-timeout 10 --max-time 30 "$CS_URL" -o "$TMPD/checksums.txt" 2>/dev/null; then
    DL_OK=1
  fi
fi
if [ "$DL_OK" -eq 0 ] && command -v wget >/dev/null 2>&1; then
  if wget -qO "$TMPD/$ASSET" --timeout=45 "$ASSET_URL" 2>/dev/null && \
     wget -qO "$TMPD/checksums.txt" --timeout=30 "$CS_URL" 2>/dev/null; then
    DL_OK=1
  fi
fi
if [ "$DL_OK" -ne 1 ]; then
  exit 42
fi
EXPECTED="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print $1; exit}' "$TMPD/checksums.txt")"
ACTUAL="$(sha256sum "$TMPD/$ASSET" | awk '{print $1}')"
if [ -z "$EXPECTED" ] || [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "SHA-256 校验失败" >&2
  exit 43
fi
chmod 0755 "$TMPD/$ASSET"
mv -f "$TMPD/$ASSET" /usr/local/bin/setip
`, assetName, strings.ReplaceAll(assetURL, "'", "'\\''"), strings.ReplaceAll(csURL, "'", "'\\''"))

	out, dlErr := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(dlScript)), nil, 2*time.Minute)
	if dlErr == nil {
		return nil
	}

	// Fallback: use local cached (or fetched via app proxy) ELF binary streamed over SSH stdin
	if strings.TrimSpace(cacheDir) == "" {
		return fmt.Errorf("服务器下载 setip 失败: %s (%w)", strings.TrimSpace(string(out)), dlErr)
	}
	if hasLocal, needSync := cachedBinaryNeedsSync(cacheDir, normArch); needSync {
		if _, _, _, bErr := EnsureLatestSetipBinary(ctx, proxyCfg, cacheDir, normArch, sources); bErr != nil && !hasLocal {
			return fmt.Errorf("服务器下载 setip 失败且本地缓存不可用: %s (%w)", strings.TrimSpace(string(out)), bErr)
		}
	}
	binBytes, rErr := os.ReadFile(cachedBinaryPath(cacheDir, normArch))
	if rErr != nil || !bytes.HasPrefix(binBytes, []byte{0x7f, 'E', 'L', 'F'}) {
		return fmt.Errorf("服务器下载 setip 失败: %s (%w)", strings.TrimSpace(string(out)), dlErr)
	}
	fbInstall := `
set -eu
mkdir -p /usr/local/bin /opt/geoip
TMP_BIN="/usr/local/bin/.setip.fb.$$"
cat > "$TMP_BIN"
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" /usr/local/bin/setip
`
	if fbOut, fbErr := exec.ExecOnSession(ctx, sessionID, wrapRootShellWithStdin(strings.TrimSpace(fbInstall)), bytes.NewReader(binBytes), 90*time.Second); fbErr != nil {
		return fmt.Errorf("服务器安装 setip 失败: %s (%w)", strings.TrimSpace(string(fbOut)), fbErr)
	}
	return nil
}

func readRemoteConfigTOML(ctx context.Context, exec SessionExecutor, sessionID string) parsedConfigTOML {
	readCmd := `if [ "$(id -u)" -eq 0 ]; then cat /opt/geoip/config.toml 2>/dev/null || true; elif command -v sudo >/dev/null 2>&1; then sudo -n cat /opt/geoip/config.toml 2>/dev/null || cat /opt/geoip/config.toml 2>/dev/null || true; else cat /opt/geoip/config.toml 2>/dev/null || true; fi`
	raw, err := exec.ExecOnSession(ctx, sessionID, readCmd, nil, 15*time.Second)
	if err != nil {
		return defaultParsedConfigTOML()
	}
	return parseConfigTOML(string(raw))
}

// PushLatestListsOnly refreshes signed local lists + matching arch v3 binary, pushes the bundle,
// ensures cron.enabled = false in /opt/geoip/config.toml, and runs `setip apply --cache --force`.
func PushLatestListsOnly(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	cfg models.SetipServerConfig,
	combos []models.SetipComboPreset,
) (models.SetipServerConfig, error) {
	return PushLatestListsOnlyWithSources(ctx, exec, sessionID, proxyCfg, cacheDir, cfg, combos, defaultUpstreamSources())
}

// PushLatestListsOnlyWithSources performs PushLatestListsOnly with customizable UpstreamSources.
func PushLatestListsOnlyWithSources(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	proxyCfg models.ProxyConfig,
	cacheDir string,
	cfg models.SetipServerConfig,
	combos []models.SetipComboPreset,
	sources UpstreamSources,
) (models.SetipServerConfig, error) {
	if exec == nil {
		return models.SetipServerConfig{}, errors.New("SSH 会话执行器未就绪")
	}
	if err := checkRemoteNotLegacy(ctx, exec, sessionID); err != nil {
		return models.SetipServerConfig{}, err
	}

	activeRegions := collectActiveRuleRegions(cfg)
	status, err := RefreshLocalListsWithSources(ctx, proxyCfg, cacheDir, combos, activeRegions, sources)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	arch, err := probeRemoteArch(ctx, exec, sessionID)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	pushedAt, err := pushCacheBundleToServerWithSources(ctx, exec, sessionID, proxyCfg, cacheDir, arch, sources)
	if err != nil {
		return models.SetipServerConfig{}, err
	}

	base := readRemoteConfigTOML(ctx, exec, sessionID)
	// Preserve exact remote config when /opt/geoip/config.toml already exists (including empty cleared rule lists)
	effectiveCfg := cfg
	if base.found {
		effectiveCfg.Mirror = base.mirror
		effectiveCfg.Rules = base.rules
		effectiveCfg.Forwards = base.forwards
		effectiveCfg.NPMGroups = base.npmGroups
		effectiveCfg.EnableNPM = base.npmEnabled
		effectiveCfg.WhitelistV4 = base.whitelistV4
		effectiveCfg.WhitelistV6 = base.whitelistV6
	}
	tomlText, cErr := buildConfigTOML(effectiveCfg, base, false)
	if cErr != nil {
		return models.SetipServerConfig{}, cErr
	}
	tomlB64 := base64.StdEncoding.EncodeToString([]byte(tomlText))
	syncScript := fmt.Sprintf(`
set -eu
mkdir -p /opt/geoip
TMP_CONF="/opt/geoip/.config.toml.gssh.$$"
printf '%%s' '%s' | base64 -d > "$TMP_CONF"
chmod 0600 "$TMP_CONF"
mv -f "$TMP_CONF" /opt/geoip/config.toml
/usr/local/bin/setip apply --cache --force
`, tomlB64)

	if out, err := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(syncScript)), nil, 3*time.Minute); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return models.SetipServerConfig{}, fmt.Errorf("同步最新 IP 库失败: %s (%w)", msg, err)
		}
		return models.SetipServerConfig{}, fmt.Errorf("同步最新 IP 库失败: %w", err)
	}

	cfg.Mode = models.SetipModeLocal
	if status.UpdatedAt != "" {
		cfg.LastPushedListAt = status.UpdatedAt
	}
	if pushedAt > cfg.LastPushedListAt {
		cfg.LastPushedListAt = pushedAt
	}
	if status.ScriptVersion != "" {
		cfg.LastPushedScriptVersion = status.ScriptVersion
	} else {
		cfg.LastPushedScriptVersion = LatestKnownSetipVersion
	}
	cfg.LastAppliedAt = time.Now().UTC().Format(time.RFC3339)
	return cfg, nil
}

// TogglePause runs `setip pause all` (when pause == true) or `setip resume all` (when pause == false).
func TogglePause(ctx context.Context, exec SessionExecutor, sessionID string, pause bool) error {
	if exec == nil {
		return errors.New("SSH 会话执行器未就绪")
	}
	sub := "resume all"
	if pause {
		sub = "pause all"
	}
	cmd := wrapRootShell("/usr/local/bin/setip " + sub)
	if out, err := exec.ExecOnSession(ctx, sessionID, cmd, nil, 30*time.Second); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("切换规则状态失败: %s (%w)", msg, err)
		}
		return fmt.Errorf("切换规则状态失败: %w", err)
	}
	return nil
}

// ValidateWhitelistAddr checks if a single IPv4/IPv6 address or CIDR is valid for setip whitelist.
func ValidateWhitelistAddr(raw string) (netip.Prefix, error) {
	return parsePrefixOrAddr(strings.TrimSpace(raw))
}
