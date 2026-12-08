package schema

import (
	"fmt"
	"strings"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
)

func invalid(field, msg string) error {
	return diag.New(diag.ErrSchemaInvalid, "schema", field, msg)
}

func spec(entity, name string) FieldSpec {
	f, _ := Lookup(entity, name)
	return f
}

func checkRange(entity, name string, v int) error {
	f := spec(entity, name)
	if f.Min != nil && v < *f.Min || f.Max != nil && v > *f.Max {
		return invalid(name, fmt.Sprintf("%s 超出范围 %d-%d", name, *f.Min, *f.Max))
	}
	return nil
}

func inEnum(entity, name, v string) bool {
	for _, e := range spec(entity, name).EnumValues {
		if e == v {
			return true
		}
	}
	return false
}

// NormalizeAndValidateServer trims fields, applies defaults and rejects invalid
// values with diag.ErrSchemaInvalid. Zero values select defaults; negative
// keep-alive means "inherit global default" and is left for the vault.
func NormalizeAndValidateServer(req *models.ServerSaveRequest) error {
	if req == nil {
		return invalid("request", "请求为空")
	}
	req.Host = strings.TrimSpace(req.Host)
	req.Name = strings.TrimSpace(req.Name)
	req.Group = strings.TrimSpace(req.Group)
	req.Username = strings.TrimSpace(req.Username)
	req.SSHKeyID = strings.TrimSpace(req.SSHKeyID)
	req.DefaultRemotePath = strings.TrimSpace(req.DefaultRemotePath)
	req.StartupCommand = strings.TrimSpace(req.StartupCommand)
	req.TmuxSessionName = SanitizeTmuxSessionName(req.TmuxSessionName, req.TmuxAutoAttach)
	req.Proxy.Host = strings.TrimSpace(req.Proxy.Host)
	req.Proxy.Username = strings.TrimSpace(req.Proxy.Username)
	if req.Host == "" {
		return invalid("host", "主机地址不能为空")
	}
	if strings.ContainsAny(req.Host, " \t\r\n/\\") {
		return invalid("host", "主机地址无效")
	}
	if req.Port == 0 {
		req.Port = 22
	}
	if err := checkRange("Server", "port", req.Port); err != nil {
		return err
	}
	if req.Username == "" {
		req.Username = "root"
	}
	at := strings.ToLower(strings.TrimSpace(string(req.AuthType)))
	if at != "" && !inEnum("Server", "authType", at) {
		return invalid("authType", "认证方式无效")
	}
	req.AuthType = models.AuthType(at)
	pt := strings.ToLower(strings.TrimSpace(string(req.Proxy.Type)))
	if pt == "" {
		pt = "none"
	}
	if !inEnum("Server", "proxyType", pt) {
		return invalid("proxyType", "代理类型无效")
	}
	req.Proxy.Type = models.ProxyType(pt)
	if err := checkRange("Server", "proxyPort", req.Proxy.Port); err != nil {
		return err
	}
	jm := strings.ToLower(strings.TrimSpace(string(req.JumpHost.Mode)))
	if jm != "" && !inEnum("Server", "jumpMode", jm) {
		return invalid("jumpMode", "跳板机模式无效")
	}
	req.JumpHost.Mode = models.JumpMode(jm)
	if req.JumpHost.Port < 0 || req.JumpHost.Port > 65535 {
		return invalid("jumpPort", "跳板机端口无效")
	}
	if req.TimeoutSeconds != 0 {
		if err := checkRange("Server", "connectTimeoutSec", req.TimeoutSeconds); err != nil {
			return err
		}
	}
	if req.KeepAliveSeconds >= 0 {
		if err := checkRange("Server", "keepAliveSec", req.KeepAliveSeconds); err != nil {
			return err
		}
	}
	return nil
}

func clamp(v, def int, f FieldSpec) int {
	if v == 0 && def != 0 {
		return def
	}
	if f.Min != nil && v < *f.Min {
		return *f.Min
	}
	if f.Max != nil && v > *f.Max {
		return *f.Max
	}
	return v
}

// SanitizeSettings clamps numeric ranges and fills empty values with defaults.
func SanitizeSettings(in models.AppSettings) models.AppSettings {
	d := models.DefaultSettings()
	out := in
	t := strings.ToLower(strings.TrimSpace(out.Theme))
	if t == "liquid_glass" {
		t = models.ThemeAppleGlass
	}
	if !inEnum("AppSettings", "theme", t) {
		out.Theme = models.ThemeDark
	} else {
		out.Theme = t
	}
	out.TerminalFontFamily = strings.TrimSpace(out.TerminalFontFamily)
	if out.TerminalFontFamily == "" {
		out.TerminalFontFamily = d.TerminalFontFamily
	}
	out.SyncRelayURL = strings.TrimSpace(out.SyncRelayURL)
	out.TerminalFontSize = clamp(out.TerminalFontSize, d.TerminalFontSize, spec("AppSettings", "terminalFontSize"))
	f := spec("AppSettings", "defaultKeepAliveSeconds")
	if out.DefaultKeepAliveSeconds < 0 {
		out.DefaultKeepAliveSeconds = d.DefaultKeepAliveSeconds
	} else {
		out.DefaultKeepAliveSeconds = clamp(out.DefaultKeepAliveSeconds, 0, f)
	}
	out.MaxHistoryEntries = clamp(out.MaxHistoryEntries, d.MaxHistoryEntries, spec("AppSettings", "maxHistoryEntries"))
	out.ScrollbackLines = clamp(out.ScrollbackLines, d.ScrollbackLines, spec("AppSettings", "scrollbackLines"))
	alSpec := spec("AppSettings", "autoLockMinutes")
	if out.AutoLockMinutes < 0 {
		out.AutoLockMinutes = 0
	} else {
		out.AutoLockMinutes = clamp(out.AutoLockMinutes, 0, alSpec)
	}
	out.AppProxyHost = strings.TrimSpace(out.AppProxyHost)
	out.AppProxyUsername = strings.TrimSpace(out.AppProxyUsername)
	pt := strings.ToLower(strings.TrimSpace(string(out.AppProxyType)))
	switch models.ProxyType(pt) {
	case models.ProxyHTTP, models.ProxySOCKS5, models.ProxyNone:
		out.AppProxyType = models.ProxyType(pt)
	default:
		out.AppProxyType = models.ProxyHTTP
	}
	ppSpec := spec("AppSettings", "appProxyPort")
	if out.AppProxyPort < 0 {
		out.AppProxyPort = 0
	} else {
		out.AppProxyPort = clamp(out.AppProxyPort, 0, ppSpec)
	}
	return out
}

// SanitizeTmuxSessionName filters raw to safe [a-zA-Z0-9_-]{1,32}, defaulting to
// "gssh" when autoAttach is true and the sanitized name is empty.
func SanitizeTmuxSessionName(raw string, autoAttach bool) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
			if b.Len() >= 32 {
				break
			}
		}
	}
	clean := b.String()
	if clean == "" && autoAttach {
		return "gssh"
	}
	return clean
}

// NormalizeAndValidateTunnel trims fields, applies defaults, and rejects invalid
// mode, host, or port ranges with diag.ErrSchemaInvalid.
func NormalizeAndValidateTunnel(rule *models.TunnelRule) error {
	if rule == nil {
		return invalid("tunnel", "隧道规则为空")
	}
	rule.ID = strings.TrimSpace(rule.ID)
	rule.ServerID = strings.TrimSpace(rule.ServerID)
	rule.Name = strings.TrimSpace(rule.Name)
	rule.Mode = strings.ToLower(strings.TrimSpace(rule.Mode))
	rule.BindHost = strings.TrimSpace(rule.BindHost)
	rule.TargetHost = strings.TrimSpace(rule.TargetHost)
	rule.CreatedAt = strings.TrimSpace(rule.CreatedAt)
	rule.UpdatedAt = strings.TrimSpace(rule.UpdatedAt)

	if rule.ServerID == "" {
		return invalid("serverId", "关联服务器不能为空")
	}
	if !inEnum("Tunnel", "mode", rule.Mode) {
		return invalid("mode", "转发模式无效")
	}
	if rule.BindHost == "" {
		rule.BindHost = "127.0.0.1"
	}
	if strings.ContainsAny(rule.BindHost, " \t\r\n/\\") {
		return invalid("bindHost", "监听地址无效")
	}
	if err := checkRange("Tunnel", "listenPort", rule.ListenPort); err != nil {
		return err
	}
	if rule.Mode == models.TunnelModeRemote && rule.ListenPort < 1 {
		return invalid("listenPort", "listenPort 超出范围 1-65535")
	}

	switch rule.Mode {
	case models.TunnelModeLocal, models.TunnelModeRemote:
		if rule.TargetHost == "" {
			return invalid("targetHost", "目标主机不能为空")
		}
		if strings.ContainsAny(rule.TargetHost, " \t\r\n/\\") {
			return invalid("targetHost", "目标主机无效")
		}
		if rule.TargetPort < 1 || rule.TargetPort > 65535 {
			return invalid("targetPort", "targetPort 超出范围 1-65535")
		}
	case models.TunnelModeDynamic:
		rule.TargetHost = ""
		rule.TargetPort = 0
	}

	if rule.Name == "" {
		switch rule.Mode {
		case models.TunnelModeDynamic:
			rule.Name = fmt.Sprintf("SOCKS5 :%d", rule.ListenPort)
		case models.TunnelModeRemote:
			rule.Name = fmt.Sprintf("R :%d -> %s:%d", rule.ListenPort, rule.TargetHost, rule.TargetPort)
		default:
			rule.Name = fmt.Sprintf("L :%d -> %s:%d", rule.ListenPort, rule.TargetHost, rule.TargetPort)
		}
	}
	return nil
}
