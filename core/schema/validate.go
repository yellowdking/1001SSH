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
	return out
}
