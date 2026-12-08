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

	"github.com/yellowdking/GravitySSH/core/models"
)

// SessionExecutor executes a shell command on an established SSH session, optionally streaming stdin.
type SessionExecutor interface {
	ExecOnSession(ctx context.Context, sessionID, cmd string, stdin io.Reader, timeout time.Duration) ([]byte, error)
}

const (
	remoteSetipBin   = "/usr/local/bin/setip"
	remoteSetipDir   = "/opt/geoip"
	remoteCacheDir   = "/opt/geoip/cache"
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
	// Pass the script via -c (base64 decoded in subshell) while keeping stdin connected to the piped tar.gz stream!
	b64 := base64.StdEncoding.EncodeToString([]byte(script))
	return fmt.Sprintf(
		`if [ "$(id -u)" -eq 0 ]; then sh -c "$(printf '%%s' '%s' | base64 -d)"; elif command -v sudo >/dev/null 2>&1; then sudo -n sh -c "$(printf '%%s' '%s' | base64 -d)"; else echo "需要 root 或免密 sudo 权限" >&2; exit 1; fi`,
		b64, b64,
	)
}

type fwListJSON struct {
	EnableFW string `json:"enable_fw"`
	Paused   bool   `json:"paused"`
	Rules    []struct {
		Index   int    `json:"index"`
		Ports   string `json:"ports"`
		Regions string `json:"regions"`
		State   string `json:"state"`
	} `json:"rules"`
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
INSTALLED=0
VER=""
if [ -x /usr/local/bin/setip ]; then
  INSTALLED=1
  VER="$(/usr/local/bin/setip --version 2>/dev/null | head -n 1 | sed 's/^setip[[:space:]]*//')"
fi
if [ -z "$VER" ]; then
  VER="$(run_ro cat /opt/geoip/cache/.gssh_setip_ver 2>/dev/null | head -n 1 | tr -d '\r')"
fi
PAUSED=0
if run_ro test -f /opt/geoip/.pause_fw 2>/dev/null; then
  PAUSED=1
fi
PUSHED_AT="$(run_ro cat /opt/geoip/cache/.gssh_pushed_at 2>/dev/null | head -n 1 | tr -d '\r')"
CACHE_CNT="$(run_ro sh -c 'ls -1 /opt/geoip/cache/*.txt 2>/dev/null | wc -l' | tr -d '[:space:]')"
printf '__GSSH_META__|%s|%s|%s|%s|%s\n' "$INSTALLED" "$VER" "$PAUSED" "${CACHE_CNT:-0}" "$PUSHED_AT"
printf '__GSSH_FW_JSON_START__\n'
if [ "$INSTALLED" -eq 1 ]; then
  run_ro /usr/local/bin/setip fw list --json 2>/dev/null || true
fi
printf '\n__GSSH_FW_JSON_END__\n'
printf '__GSSH_CONF_START__\n'
run_ro cat /opt/geoip/geoip.conf 2>/dev/null || true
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

	var fwJSONRaw string
	var confRaw string

	if idx := strings.Index(outText, "__GSSH_META__|"); idx >= 0 {
		line, _, _ := strings.Cut(outText[idx:], "\n")
		parts := strings.Split(line, "|")
		if len(parts) >= 6 {
			res.Installed = strings.TrimSpace(parts[1]) == "1"
			res.Version = NormalizeSetipVersion(parts[2])
			res.Paused = strings.TrimSpace(parts[3]) == "1"
			if cnt, cErr := strconv.Atoi(strings.TrimSpace(parts[4])); cErr == nil {
				res.CacheFileCount = cnt
			}
			res.ServerListUpdatedAt = strings.TrimSpace(parts[5])
		}
	}
	fwJSONRaw = extractSection(outText, "__GSSH_FW_JSON_START__", "__GSSH_FW_JSON_END__")
	confRaw = extractSection(outText, "__GSSH_CONF_START__", "__GSSH_CONF_END__")

	confParsed := parseGeoipConf(confRaw)
	if confParsed.found {
		res.EnableCron = confParsed.enableCron
		res.EnableNPM = confParsed.enableNPM
		res.NPMCFRealIP = confParsed.npmCFRealIP
		res.WhitelistV4 = confParsed.whitelistV4
		res.WhitelistV6 = confParsed.whitelistV6
		res.Rules = confParsed.rules
		res.Forwards = confParsed.forwards
		res.NPMGroups = confParsed.npmGroups
		if savedCfg.Mode == "" {
			if confParsed.enableCron {
				res.Mode = models.SetipModeServer
			} else {
				res.Mode = models.SetipModeLocal
			}
		}
	}

	if strings.TrimSpace(fwJSONRaw) != "" {
		var fj fwListJSON
		if json.Unmarshal([]byte(strings.TrimSpace(fwJSONRaw)), &fj) == nil {
			if fj.Paused {
				res.Paused = true
			}
			if len(fj.Rules) > 0 && len(res.Rules) == 0 {
				rules := make([]models.SetipRuleSpec, 0, len(fj.Rules))
				for _, r := range fj.Rules {
					rules = append(rules, models.SetipRuleSpec{
						Ports:   strings.TrimSpace(r.Ports),
						Regions: strings.TrimSpace(r.Regions),
						Enabled: !strings.EqualFold(strings.TrimSpace(r.State), "off"),
					})
				}
				res.Rules = rules
			}
		}
	}

	// Merge labels or fall back to saved vault config if remote has no rules yet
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
	if !confParsed.found {
		res.WhitelistV4 = savedCfg.WhitelistV4
		res.WhitelistV6 = savedCfg.WhitelistV6
		res.EnableNPM = savedCfg.EnableNPM
		res.NPMGroups = append([]string(nil), savedCfg.NPMGroups...)
		res.NPMCFRealIP = savedCfg.NPMCFRealIP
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

	if res.Mode == models.SetipModeLocal {
		if !res.Installed || IsSetipVersionOutdated(res.Version, targetVer) {
			res.NeedsScriptUpgrade = true
			res.NeedsListPush = true
		}
		if res.CacheFileCount < 36 {
			res.NeedsListPush = true
		} else if isTimestampNewer(res.LocalListUpdatedAt, res.ServerListUpdatedAt) {
			res.NeedsListPush = true
		}
	}

	return res, nil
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
			val := unquoteBashString(line)
			if val == "" {
				continue
			}
			if inArray == "RULES" {
				parseConfRuleItem(val, &out)
			} else if inArray == "PF_RULES" {
				if pf, ok := parseConfPFRuleItem(val); ok {
					out.forwards = append(out.forwards, pf)
				}
			}
			continue
		}
		if strings.HasPrefix(line, "RULES=(") {
			out.found = true
			if !strings.HasSuffix(line, ")") {
				inArray = "RULES"
			}
			continue
		}
		if strings.HasPrefix(line, "PF_RULES=(") {
			out.found = true
			if !strings.HasSuffix(line, ")") {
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
				if trimmedBase == LegacyMetowolfBaseURL {
					out.baseURL = DefaultIPListBaseURL
				} else {
					out.baseURL = val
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

func escapeBashConfVal(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' || ch == '"' || ch == '$' || ch == '`' {
			sb.WriteByte('\\')
		}
		sb.WriteByte(ch)
	}
	return sb.String()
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

func buildGeoipConfText(cfg models.SetipServerConfig, base parsedGeoipConf, enableCron bool) (string, error) {
	yesNo := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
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
			if _, err := parsePrefixOrAddr(tok); err != nil {
				return "", fmt.Errorf("白名单地址格式无效 %q: %w", tok, err)
			}
			extraTokens = append(extraTokens, tok)
		}
	}

	var ruleLines []string
	portCovered := make(map[string]bool)
	for _, r := range cfg.Rules {
		ports := normalizeWhitespaceList(r.Ports)
		if ports == "" {
			continue
		}
		if !isPortTargetSpec(ports) {
			return "", fmt.Errorf("防火墙端口格式无效: %s", r.Ports)
		}
		tokens, _, err := NormalizeRegionTokens(r.Regions)
		if err != nil {
			return "", fmt.Errorf("防火墙规则 (%s) 地区无效: %w", ports, err)
		}
		line := strings.Join(tokens, ",") + "|" + ports
		if !r.Enabled {
			line += "|off"
		} else {
			for _, pt := range strings.Fields(ports) {
				portCovered[pt] = true
			}
		}
		ruleLines = append(ruleLines, line)
	}

	var pfLines []string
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
		label = strings.ReplaceAll(label, "|", "_")

		if strings.TrimSpace(f.GeoIP) != "" {
			geoTokens, _, err := NormalizeRegionTokens(f.GeoIP)
			if err != nil {
				return "", fmt.Errorf("端口转发 (%s) 地区限制无效: %w", lp, err)
			}
			if !portCovered[lp] {
				fwLine := strings.Join(geoTokens, ",") + "|" + lp
				if !f.Enabled {
					fwLine += "|off"
				} else {
					portCovered[lp] = true
				}
				ruleLines = append(ruleLines, fwLine)
			}
		}

		pfLine := fmt.Sprintf("%s|%s|%s|%s|%s", lp, th, tp, proto, label)
		if !f.Enabled {
			pfLine += "|off"
		}
		pfLines = append(pfLines, pfLine)
	}

	// NPM custom groups: accept "groupName|gx,gd", "gx,gd|groupName", or "gx,gd" / "gx_gd" (auto group name = comboKey).
	for _, rawGrp := range cfg.NPMGroups {
		rawGrp = strings.TrimSpace(rawGrp)
		if rawGrp == "" {
			continue
		}
		gName, gRegions, gState, err := parseNPMGroupSpec(rawGrp)
		if err != nil {
			return "", err
		}
		line := gRegions + "|" + gName
		if gState == "off" {
			line += "|off"
		}
		ruleLines = append(ruleLines, line)
	}

	enableFW := len(cfg.Rules) > 0 || len(extraTokens) > 0 || hasGeoIPForwards(cfg.Forwards)
	if !enableFW && base.found {
		enableFW = base.enableFW
	}
	if len(cfg.Rules) > 0 {
		enableFW = true
	}
	enablePF := len(pfLines) > 0

	var sb strings.Builder
	sb.WriteString("# =====================================================================\n")
	sb.WriteString("# setip 配置文件（由 GravitySSH 管理）\n")
	sb.WriteString("# =====================================================================\n")
	sb.WriteString(fmt.Sprintf("PROXY=\"%s\"\n", escapeBashConfVal(base.proxy)))
	sb.WriteString(fmt.Sprintf("BASE_URL=\"%s\"\n\n", escapeBashConfVal(base.baseURL)))

	sb.WriteString("# NPM 地区规则配置\n")
	sb.WriteString(fmt.Sprintf("ENABLE_NPM=\"%s\"\n", yesNo(cfg.EnableNPM)))
	sb.WriteString(fmt.Sprintf("NPM_RUNTIME=\"%s\"\n", escapeBashConfVal(base.npmRuntime)))
	sb.WriteString(fmt.Sprintf("NPM_CONTAINER=\"%s\"\n", escapeBashConfVal(base.npmContainer)))
	sb.WriteString(fmt.Sprintf("NPM_OUT_DIR=\"%s\"\n", escapeBashConfVal(base.npmOutDir)))
	sb.WriteString(fmt.Sprintf("NPM_INCLUDE_PREFIX=\"%s\"\n", escapeBashConfVal(base.npmIncludePref)))
	sb.WriteString(fmt.Sprintf("NPM_ALL_PROVINCES=\"%s\"\n", escapeBashConfVal(base.npmAllProv)))
	sb.WriteString(fmt.Sprintf("NPM_CF_REALIP=\"%s\"\n\n", yesNo(cfg.NPMCFRealIP)))

	sb.WriteString("# 防火墙配置\n")
	sb.WriteString(fmt.Sprintf("ENABLE_FW=\"%s\"\n", yesNo(enableFW)))
	sb.WriteString(fmt.Sprintf("LOCAL_ALLOW=\"%s\"\n", escapeBashConfVal(base.localAllow)))
	sb.WriteString(fmt.Sprintf("IPV6_MODE=\"%s\"\n", escapeBashConfVal(base.ipv6Mode)))
	sb.WriteString(fmt.Sprintf("EXTRA_ALLOW=\"%s\"\n", escapeBashConfVal(strings.Join(extraTokens, " "))))
	sb.WriteString(fmt.Sprintf("ENABLE_SSH_ROLLBACK=\"%s\"\n", escapeBashConfVal(base.sshRollback)))
	sb.WriteString(fmt.Sprintf("SSH_ROLLBACK_TIMEOUT=\"%s\"\n\n", escapeBashConfVal(base.sshTimeout)))

	sb.WriteString("# 端口转发配置\n")
	sb.WriteString(fmt.Sprintf("ENABLE_PF=\"%s\"\n", yesNo(enablePF)))
	// In local mode, BOTH ENABLE_CRON and PF_DNS_CRON are forced to "no" so the server never sets periodic cron/timers!
	pfCron := enableCron && base.pfDNSCron
	sb.WriteString(fmt.Sprintf("PF_DNS_CRON=\"%s\"\n\n", yesNo(pfCron)))

	sb.WriteString("# 定时自动更新\n")
	sb.WriteString(fmt.Sprintf("ENABLE_CRON=\"%s\"\n", yesNo(enableCron)))
	sb.WriteString(fmt.Sprintf("CRON_SCHEDULE=\"%s\"\n\n", escapeBashConfVal(base.cronSchedule)))

	sb.WriteString("RULES=(\n")
	for _, r := range ruleLines {
		sb.WriteString(fmt.Sprintf("    \"%s\"\n", escapeBashConfVal(r)))
	}
	sb.WriteString(")\n\n")

	sb.WriteString("PF_RULES=(\n")
	for _, p := range pfLines {
		sb.WriteString(fmt.Sprintf("    \"%s\"\n", escapeBashConfVal(p)))
	}
	sb.WriteString(")\n")

	return sb.String(), nil
}

func hasGeoIPForwards(fwds []models.SetipPortForwardSpec) bool {
	for _, f := range fwds {
		if strings.TrimSpace(f.GeoIP) != "" {
			return true
		}
	}
	return false
}

func isReservedNPMGroupName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "china", "cn", "allow", "cloudflare-realip":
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
		// Check whether format is "groupName|regions" or "regions|groupName"
		if toks, _, e := NormalizeRegionTokens(b); e == nil && (isReservedNPMGroupName(a) || !canParseAsRegions(a)) {
			groupName = strings.TrimSuffix(a, ".conf")
			regionsCSV = strings.Join(toks, ",")
		} else if toks2, _, e2 := NormalizeRegionTokens(a); e2 == nil {
			groupName = strings.TrimSuffix(b, ".conf")
			regionsCSV = strings.Join(toks2, ",")
		} else {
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

func canParseAsRegions(s string) bool {
	_, _, err := NormalizeRegionTokens(s)
	return err == nil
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

// BuildCacheBundleTarGz builds an in-memory tar.gz archive containing setip.sh,
// all raw/*.txt lists, all combos/*.txt combination lists, and .gssh_pushed_at (RFC3339 UTC).
func BuildCacheBundleTarGz(cacheDir string, pushedAt string) ([]byte, error) {
	if strings.TrimSpace(pushedAt) == "" {
		pushedAt = time.Now().UTC().Format(time.RFC3339)
	}
	scriptBytes, err := os.ReadFile(filepath.Join(cacheDir, "setip.sh"))
	if err != nil || len(scriptBytes) == 0 {
		return nil, fmt.Errorf("读取本地缓存 setip.sh 失败: %w", err)
	}
	// Ensure LF line endings on Linux target
	scriptBytes = bytes.ReplaceAll(scriptBytes, []byte("\r\n"), []byte("\n"))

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

	if err := writeEntry("setip.sh", 0o755, scriptBytes); err != nil {
		return nil, err
	}

	rawDir := filepath.Join(cacheDir, "raw")
	rawEnts, err := os.ReadDir(rawDir)
	if err != nil {
		return nil, fmt.Errorf("读取本地 IP 缓存目录失败: %w", err)
	}
	rawCount := 0
	for _, ent := range rawEnts {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".txt") {
			continue
		}
		data, rErr := os.ReadFile(filepath.Join(rawDir, ent.Name()))
		if rErr != nil || len(data) == 0 {
			continue
		}
		if err := writeEntry("cache/"+ent.Name(), 0o644, data); err != nil {
			return nil, err
		}
		rawCount++
	}
	if rawCount < 36 {
		return nil, fmt.Errorf("本地基础 IP 库数量不足 (%d/36)", rawCount)
	}

	combosDir := filepath.Join(cacheDir, "combos")
	if comboEnts, cErr := os.ReadDir(combosDir); cErr == nil {
		for _, ent := range comboEnts {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".txt") {
				continue
			}
			data, rErr := os.ReadFile(filepath.Join(combosDir, ent.Name()))
			if rErr != nil || len(data) == 0 {
				continue
			}
			if err := writeEntry("cache/combos/"+ent.Name(), 0o644, data); err != nil {
				return nil, err
			}
			// Also place at cache/<comboKey>.txt if not colliding with built-in base files so custom references work directly.
			if ent.Name() != "china.txt" && ent.Name() != "cn.txt" && !isSixDigitTxt(ent.Name()) {
				if err := writeEntry("cache/"+ent.Name(), 0o644, data); err != nil {
					return nil, err
				}
			}
		}
	}

	// Ensure cf-ips-v4.txt and cf-ips-v6.txt exist in bundle even if Cloudflare endpoint was unreachable during refresh.
	if _, err := os.Stat(filepath.Join(rawDir, "cf-ips-v4.txt")); err != nil {
		_ = writeEntry("cache/cf-ips-v4.txt", 0o644, defaultCloudflareV4Fallback())
	}
	if _, err := os.Stat(filepath.Join(rawDir, "cf-ips-v6.txt")); err != nil {
		_ = writeEntry("cache/cf-ips-v6.txt", 0o644, defaultCloudflareV6Fallback())
	}

	if err := writeEntry("cache/.gssh_pushed_at", 0o644, []byte(pushedAt+"\n")); err != nil {
		return nil, err
	}
	scriptVer := ParseSetipScriptVersion(scriptBytes)
	if scriptVer == "" {
		scriptVer = LatestKnownSetipVersion
	}
	if err := writeEntry("cache/.gssh_setip_ver", 0o644, []byte(scriptVer+"\n")); err != nil {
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

func isSixDigitTxt(name string) bool {
	base := strings.TrimSuffix(name, ".txt")
	return len(base) == 6 && isAllDigits(base)
}

func defaultCloudflareV4Fallback() []byte {
	return []byte(strings.Join([]string{
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
	}, "\n") + "\n")
}

func defaultCloudflareV6Fallback() []byte {
	return []byte(strings.Join([]string{
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	}, "\n") + "\n")
}

// PushCacheBundleToServer packs setip.sh, all raw lists, and all rebuilt combination lists into an in-memory tar.gz,
// streams it over SSH stdin, atomically installs /usr/local/bin/setip (0755), and swaps /opt/geoip/cache cleanly
// so stale lists are completely removed. Returns the RFC3339 UTC timestamp written to .gssh_pushed_at.
func PushCacheBundleToServer(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	cacheDir string,
) (string, error) {
	if exec == nil {
		return "", errors.New("SSH 会话执行器未就绪")
	}
	pushedAt := time.Now().UTC().Format(time.RFC3339)
	bundleBytes, err := BuildCacheBundleTarGz(cacheDir, pushedAt)
	if err != nil {
		return "", err
	}

	installScript := `
set -eu
STAGE="/opt/geoip/.stage_$$"
rm -rf "$STAGE" /opt/geoip/cache.old /opt/geoip/cache.new
mkdir -p /opt/geoip /usr/local/bin "$STAGE"
tar -xzf - -C "$STAGE"
chmod 0755 "$STAGE/setip.sh"
if [ -f /usr/local/bin/setip ]; then
  cp -f /usr/local/bin/setip /opt/geoip/.setip.prev && chmod 0700 /opt/geoip/.setip.prev
fi
mv -f "$STAGE/setip.sh" /usr/local/bin/.setip.gssh.tmp
mv -f /usr/local/bin/.setip.gssh.tmp /usr/local/bin/setip
mv -f "$STAGE/cache" /opt/geoip/cache.new
if [ -d /opt/geoip/cache ]; then
  mv -f /opt/geoip/cache /opt/geoip/cache.old
fi
mv -f /opt/geoip/cache.new /opt/geoip/cache
rm -rf /opt/geoip/cache.old "$STAGE"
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
	mode := models.SetipRunMode(strings.ToLower(strings.TrimSpace(string(cfg.Mode))))
	if mode != models.SetipModeServer {
		mode = models.SetipModeLocal
	}
	cfg.Mode = mode

	// Read existing geoip.conf (if any) to preserve runtime settings like NPM_OUT_DIR, SSH_ROLLBACK_TIMEOUT, etc.
	existingBase := readRemoteBaseConf(ctx, exec, sessionID)

	if mode == models.SetipModeLocal {
		activeRegions := collectActiveRuleRegions(cfg)
		status := GetCacheStatus(cacheDir, combos)
		isCustomSource := (strings.TrimSpace(sources.IPListBaseURL) != "" && strings.TrimRight(strings.TrimSpace(sources.IPListBaseURL), "/") != strings.TrimRight(DefaultIPListBaseURL, "/")) ||
			(strings.TrimSpace(sources.SetipScriptURL) != "" && strings.TrimSpace(sources.SetipScriptURL) != DefaultSetipScriptURL)
		if isCustomSource || !status.Ready || status.ScriptVersion == "" || IsSetipVersionOutdated(status.ScriptVersion, LatestKnownSetipVersion) || CacheListsNeedUpgrade(cacheDir) {
			refreshed, rErr := RefreshLocalListsWithSources(ctx, proxyCfg, cacheDir, combos, activeRegions, sources)
			if rErr != nil {
				if !status.Ready {
					return models.SetipServerConfig{}, rErr
				}
				// Best-effort offline apply when local cache is already ready
				if _, cErr := RebuildAllComboFiles(cacheDir, combos, activeRegions); cErr != nil {
					return models.SetipServerConfig{}, cErr
				}
			} else {
				status = refreshed
			}
		} else {
			// Best-effort script freshness check before rebuilding combos & pushing bundle
			_, _, _, _ = EnsureLatestSetipScript(ctx, proxyCfg, cacheDir, sources)
			if _, cErr := RebuildAllComboFiles(cacheDir, combos, activeRegions); cErr != nil {
				return models.SetipServerConfig{}, cErr
			}
			status = GetCacheStatus(cacheDir, combos)
		}
		pushedAt, err := PushCacheBundleToServer(ctx, exec, sessionID, cacheDir)
		if err != nil {
			return models.SetipServerConfig{}, err
		}
		confText, err := buildGeoipConfText(cfg, existingBase, false)
		if err != nil {
			return models.SetipServerConfig{}, err
		}
		confB64 := base64.StdEncoding.EncodeToString([]byte(confText))

		applyScript := fmt.Sprintf(`
set -eu
mkdir -p /opt/geoip /opt/geoip/cache
TMP_CONF="/opt/geoip/.geoip.conf.gssh.$$"
printf '%%s' '%s' | base64 -d > "$TMP_CONF"
chmod 0600 "$TMP_CONF"
mv -f "$TMP_CONF" /opt/geoip/geoip.conf
SETIP_SKIP_CRON=0 /usr/local/bin/setip apply --cache --force
`, confB64)

		if out, err := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(applyScript)), nil, 3*time.Minute); err != nil {
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				return models.SetipServerConfig{}, fmt.Errorf("应用本地模式规则失败: %s (%w)", msg, err)
			}
			return models.SetipServerConfig{}, fmt.Errorf("应用本地模式规则失败: %w", err)
		}
		if status.UpdatedAt != "" {
			cfg.LastPushedListAt = status.UpdatedAt
		}
		if pushedAt > cfg.LastPushedListAt {
			cfg.LastPushedListAt = pushedAt
		}
		if status.ScriptVersion != "" {
			cfg.LastPushedScriptVersion = status.ScriptVersion
		}
		cfg.LastAppliedAt = time.Now().UTC().Format(time.RFC3339)
		return cfg, nil
	}

	// Server mode: server downloads setip.sh (falling back to local cached setip.sh if server cannot reach GitHub),
	// sets ENABLE_CRON="yes", writes geoip.conf, and runs `setip update --force` directly on the server.
	confText, err := buildGeoipConfText(cfg, existingBase, true)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	confB64 := base64.StdEncoding.EncodeToString([]byte(confText))

	scriptURL := strings.TrimSpace(sources.SetipScriptURL)
	if scriptURL == "" {
		scriptURL = DefaultSetipScriptURL
	}

	var fallbackScript []byte
	if strings.TrimSpace(cacheDir) != "" {
		if raw, rErr := os.ReadFile(filepath.Join(cacheDir, "setip.sh")); rErr == nil && len(raw) > 0 {
			fallbackScript = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
		}
	}

	installSetipCmd := fmt.Sprintf(`
set -eu
mkdir -p /usr/local/bin /opt/geoip /opt/geoip/cache
DL_OK=0
TMP_BIN="/usr/local/bin/.setip.dl.$$"
if command -v curl >/dev/null 2>&1; then
  if curl -fsSL --connect-timeout 10 --max-time 45 '%s' -o "$TMP_BIN" 2>/dev/null && head -n 1 "$TMP_BIN" | grep -q '^#!'; then
    DL_OK=1
  fi
fi
if [ "$DL_OK" -eq 0 ] && command -v wget >/dev/null 2>&1; then
  if wget -qO "$TMP_BIN" --timeout=30 '%s' 2>/dev/null && head -n 1 "$TMP_BIN" | grep -q '^#!'; then
    DL_OK=1
  fi
fi
if [ "$DL_OK" -eq 1 ]; then
  chmod 0755 "$TMP_BIN"
  if [ -f /usr/local/bin/setip ]; then
    cp -f /usr/local/bin/setip /opt/geoip/.setip.prev && chmod 0700 /opt/geoip/.setip.prev
  fi
  mv -f "$TMP_BIN" /usr/local/bin/setip
else
  rm -f "$TMP_BIN"
  if [ ! -x /usr/local/bin/setip ]; then
    exit 42
  fi
fi
`, strings.ReplaceAll(scriptURL, "'", "'\\''"), strings.ReplaceAll(scriptURL, "'", "'\\''"))

	if out, err := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(installSetipCmd)), nil, 90*time.Second); err != nil {
		if strings.TrimSpace(cacheDir) != "" && (len(fallbackScript) == 0 || IsSetipVersionOutdated(ParseSetipScriptVersion(fallbackScript), LatestKnownSetipVersion)) {
			_, _, _, _ = EnsureLatestSetipScript(ctx, proxyCfg, cacheDir, sources)
			if raw, rErr := os.ReadFile(filepath.Join(cacheDir, "setip.sh")); rErr == nil && len(raw) > 0 {
				fallbackScript = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
			}
		}
		if len(fallbackScript) > 0 {
			fbInstall := `
set -eu
mkdir -p /usr/local/bin /opt/geoip
TMP_BIN="/usr/local/bin/.setip.fb.$$"
cat > "$TMP_BIN"
chmod 0755 "$TMP_BIN"
if [ -f /usr/local/bin/setip ]; then
  cp -f /usr/local/bin/setip /opt/geoip/.setip.prev && chmod 0700 /opt/geoip/.setip.prev
fi
mv -f "$TMP_BIN" /usr/local/bin/setip
`
			if fbOut, fbErr := exec.ExecOnSession(ctx, sessionID, wrapRootShellWithStdin(strings.TrimSpace(fbInstall)), bytes.NewReader(fallbackScript), 60*time.Second); fbErr != nil {
				msg := strings.TrimSpace(string(fbOut))
				return models.SetipServerConfig{}, fmt.Errorf("服务器安装 setip 失败: %s (%w)", msg, fbErr)
			}
		} else {
			msg := strings.TrimSpace(string(out))
			return models.SetipServerConfig{}, fmt.Errorf("服务器下载 setip.sh 失败: %s (%w)", msg, err)
		}
	}

	serverApplyScript := fmt.Sprintf(`
set -eu
mkdir -p /opt/geoip /opt/geoip/cache
TMP_CONF="/opt/geoip/.geoip.conf.gssh.$$"
printf '%%s' '%s' | base64 -d > "$TMP_CONF"
chmod 0600 "$TMP_CONF"
mv -f "$TMP_CONF" /opt/geoip/geoip.conf
SETIP_SKIP_CRON=0 /usr/local/bin/setip update --force
`, confB64)

	if out, err := exec.ExecOnSession(ctx, sessionID, wrapRootShell(strings.TrimSpace(serverApplyScript)), nil, 5*time.Minute); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return models.SetipServerConfig{}, fmt.Errorf("服务器更新并应用规则失败: %s (%w)", msg, err)
		}
		return models.SetipServerConfig{}, fmt.Errorf("服务器更新并应用规则失败: %w", err)
	}

	cfg.LastAppliedAt = time.Now().UTC().Format(time.RFC3339)
	return cfg, nil
}

func readRemoteBaseConf(ctx context.Context, exec SessionExecutor, sessionID string) parsedGeoipConf {
	readCmd := `if [ "$(id -u)" -eq 0 ]; then cat /opt/geoip/geoip.conf 2>/dev/null || true; elif command -v sudo >/dev/null 2>&1; then sudo -n cat /opt/geoip/geoip.conf 2>/dev/null || cat /opt/geoip/geoip.conf 2>/dev/null || true; else cat /opt/geoip/geoip.conf 2>/dev/null || true; fi`
	raw, err := exec.ExecOnSession(ctx, sessionID, readCmd, nil, 15*time.Second)
	if err != nil {
		return parseGeoipConf("")
	}
	return parseGeoipConf(string(raw))
}

// PushLatestListsOnly refreshes local lists + combination lists, pushes the fresh cache bundle to replace old lists
// on the remote server, ensures ENABLE_CRON="no" & PF_DNS_CRON="no", and runs `setip apply --cache --force`.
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
	activeRegions := collectActiveRuleRegions(cfg)
	status, err := RefreshLocalListsWithSources(ctx, proxyCfg, cacheDir, combos, activeRegions, sources)
	if err != nil {
		return models.SetipServerConfig{}, err
	}
	pushedAt, err := PushCacheBundleToServer(ctx, exec, sessionID, cacheDir)
	if err != nil {
		return models.SetipServerConfig{}, err
	}

	// Ensure ENABLE_CRON="no", PF_DNS_CRON="no", and migrate legacy metowolf BASE_URL in existing /opt/geoip/geoip.conf (or write from cfg if missing), then apply from cache.
	base := readRemoteBaseConf(ctx, exec, sessionID)
	var syncScript string
	if !base.found && (len(cfg.Rules) > 0 || len(cfg.Forwards) > 0 || cfg.EnableNPM) {
		confText, cErr := buildGeoipConfText(cfg, base, false)
		if cErr != nil {
			return models.SetipServerConfig{}, cErr
		}
		confB64 := base64.StdEncoding.EncodeToString([]byte(confText))
		syncScript = fmt.Sprintf(`
set -eu
mkdir -p /opt/geoip
TMP_CONF="/opt/geoip/.geoip.conf.gssh.$$"
printf '%%s' '%s' | base64 -d > "$TMP_CONF"
chmod 0600 "$TMP_CONF"
mv -f "$TMP_CONF" /opt/geoip/geoip.conf
SETIP_SKIP_CRON=0 /usr/local/bin/setip apply --cache --force
`, confB64)
	} else {
		syncScript = `
set -eu
if [ -f /opt/geoip/geoip.conf ]; then
  TMP_CONF="/opt/geoip/.geoip.conf.gssh.$$"
  sed -e 's/^ENABLE_CRON=.*/ENABLE_CRON="no"/' \
      -e 's/^PF_DNS_CRON=.*/PF_DNS_CRON="no"/' \
      -e 's|^BASE_URL=.*metowolf\.github\.io/iplist/data.*|BASE_URL="https://raw.githubusercontent.com/yellowdking/setip/ip-data"|' \
      /opt/geoip/geoip.conf > "$TMP_CONF"
  grep -q '^BASE_URL=' "$TMP_CONF" || printf '\nBASE_URL="https://raw.githubusercontent.com/yellowdking/setip/ip-data"\n' >> "$TMP_CONF"
  grep -q '^ENABLE_CRON=' "$TMP_CONF" || printf '\nENABLE_CRON="no"\n' >> "$TMP_CONF"
  grep -q '^PF_DNS_CRON=' "$TMP_CONF" || printf '\nPF_DNS_CRON="no"\n' >> "$TMP_CONF"
  chmod 0600 "$TMP_CONF"
  mv -f "$TMP_CONF" /opt/geoip/geoip.conf
fi
SETIP_SKIP_CRON=0 /usr/local/bin/setip apply --cache --force
`
	}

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
