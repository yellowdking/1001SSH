package schema

import (
	"encoding/json"
	"testing"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
)

func TestValidateServer(t *testing.T) {
	req := models.ServerSaveRequest{Host: " h.example ", KeepAliveSeconds: 30}
	if err := NormalizeAndValidateServer(&req); err != nil {
		t.Fatal(err)
	}
	if req.Port != 22 || req.Username != "root" || req.Host != "h.example" || req.Proxy.Type != models.ProxyNone {
		t.Fatalf("defaults not applied: %+v", req)
	}
	bad := []models.ServerSaveRequest{
		{},
		{Host: "h", Port: 70000},
		{Host: "h", AuthType: "magic"},
		{Host: "h", Proxy: models.ProxySaveReq{Type: "ftp"}},
		{Host: "h", TimeoutSeconds: 1},
		{Host: "h", KeepAliveSeconds: 5000},
	}
	for i, b := range bad {
		b := b
		if err := NormalizeAndValidateServer(&b); diag.CodeOf(err) != diag.ErrSchemaInvalid {
			t.Fatalf("case %d: code=%v err=%v", i, diag.CodeOf(err), err)
		}
	}
}

func TestSanitizeSettings(t *testing.T) {
	s := SanitizeSettings(models.AppSettings{
		TerminalFontSize:        99,
		MaxHistoryEntries:       1,
		ScrollbackLines:         250000,
		AutoLockMinutes:         5000,
		DefaultKeepAliveSeconds: -1,
	})
	if s.TerminalFontSize != 32 || s.MaxHistoryEntries != 50 || s.ScrollbackLines != 100000 || s.AutoLockMinutes != 1440 || s.DefaultKeepAliveSeconds != 30 || s.TerminalFontFamily == "" {
		t.Fatalf("%+v", s)
	}
	sLow := SanitizeSettings(models.AppSettings{TerminalFontSize: 6, ScrollbackLines: 10, AutoLockMinutes: -5})
	if sLow.TerminalFontSize != 10 || sLow.ScrollbackLines != 500 || sLow.AutoLockMinutes != 0 {
		t.Fatalf("low clamp failed: %+v", sLow)
	}
	d := models.DefaultSettings()
	if got := SanitizeSettings(d); got != d {
		t.Fatalf("default not stable: %+v", got)
	}
	if eff := d.EffectiveAppProxy(); eff.Type != models.ProxyNone {
		t.Fatalf("expected disabled app proxy to resolve to ProxyNone, got %+v", eff)
	}
	sProxy := SanitizeSettings(models.AppSettings{
		AppProxyEnabled:  true,
		AppProxyType:     " SOCKS5 ",
		AppProxyHost:     " 127.0.0.1 ",
		AppProxyPort:     99999,
		AppProxyUsername: " user1 ",
		AppProxyPassword: "pw1",
	})
	if sProxy.AppProxyType != models.ProxySOCKS5 || sProxy.AppProxyHost != "127.0.0.1" || sProxy.AppProxyPort != 65535 || sProxy.AppProxyUsername != "user1" {
		t.Fatalf("app proxy sanitize failed: %+v", sProxy)
	}
	if eff := sProxy.EffectiveAppProxy(); eff.Type != models.ProxySOCKS5 || eff.Host != "127.0.0.1" || eff.Port != 65535 || eff.Username != "user1" || eff.Password != "pw1" {
		t.Fatalf("effective app proxy mismatch: %+v", eff)
	}
	sProxyFallback := SanitizeSettings(models.AppSettings{
		AppProxyEnabled: true,
		AppProxyType:    "unknown",
		AppProxyHost:    "proxy.local",
		AppProxyPort:    -5,
	})
	if sProxyFallback.AppProxyType != models.ProxyHTTP || sProxyFallback.AppProxyPort != 0 {
		t.Fatalf("app proxy fallback failed: %+v", sProxyFallback)
	}
	sNoneEnabled := models.AppSettings{
		AppProxyEnabled: true,
		AppProxyType:    models.ProxyNone,
		AppProxyHost:    "127.0.0.1",
		AppProxyPort:    7890,
	}
	if eff := sNoneEnabled.EffectiveAppProxy(); eff.Type != models.ProxyHTTP {
		t.Fatalf("expected none type when enabled to normalize to ProxyHTTP, got %+v", eff)
	}

	// Verify all 4 Theme enum values and unknown/empty normalization
	themeSpec, ok := Lookup("AppSettings", "theme")
	if !ok || themeSpec.Type != TypeEnum || themeSpec.Default != models.ThemeDark || len(themeSpec.EnumValues) != 4 {
		t.Fatalf("unexpected AppSettings.theme schema spec: ok=%v spec=%+v", ok, themeSpec)
	}
	validThemes := []struct {
		raw  string
		want string
	}{
		{"dark", models.ThemeDark},
		{"  DARK  ", models.ThemeDark},
		{"minimal_light", models.ThemeMinimalLight},
		{" MINIMAL_LIGHT ", models.ThemeMinimalLight},
		{"apple_glass", models.ThemeAppleGlass},
		{" Apple_Glass ", models.ThemeAppleGlass},
		{"liquid_glass", models.ThemeAppleGlass},
		{" LIQUID_GLASS ", models.ThemeAppleGlass},
		{"celadon_jade", models.ThemeCeladonJade},
		{" CELADON_JADE ", models.ThemeCeladonJade},
		{"", models.ThemeDark},
		{"   ", models.ThemeDark},
		{"neon_cyberpunk", models.ThemeDark},
	}
	for _, tc := range validThemes {
		got := SanitizeSettings(models.AppSettings{Theme: tc.raw})
		if got.Theme != tc.want {
			t.Fatalf("SanitizeSettings(Theme=%q) = %q, want %q", tc.raw, got.Theme, tc.want)
		}
	}
}

func TestListSchemasJSON(t *testing.T) {
	b, err := json.Marshal(ListSchemas())
	if err != nil || len(ListSchemas()) != 6 {
		t.Fatal(err, len(ListSchemas()))
	}
	if len(b) < 100 {
		t.Fatal("too small")
	}
}

func TestValidateTunnelAndTmuxSanitize(t *testing.T) {
	if got := SanitizeTmuxSessionName("  ops;rm -rf /_01  ", true); got != "opsrm-rf_01" {
		t.Fatalf("unexpected sanitized tmux name: %q", got)
	}
	if got := SanitizeTmuxSessionName(" !@# ", true); got != "gssh" {
		t.Fatalf("expected default gssh when autoAttach=true, got %q", got)
	}
	if got := SanitizeTmuxSessionName("", false); got != "" {
		t.Fatalf("expected empty when autoAttach=false, got %q", got)
	}

	dyn := models.TunnelRule{ServerID: "srv-1", Mode: "DYNAMIC", ListenPort: 1080, TargetHost: "ignored", TargetPort: 80}
	if err := NormalizeAndValidateTunnel(&dyn); err != nil {
		t.Fatal(err)
	}
	if dyn.Mode != "dynamic" || dyn.BindHost != "127.0.0.1" || dyn.TargetHost != "" || dyn.TargetPort != 0 || dyn.Name == "" {
		t.Fatalf("unexpected dynamic tunnel normalization: %+v", dyn)
	}

	// ListenPort == 0 allowed for local and dynamic (OS ephemeral port), rejected for remote
	ephemLocal := models.TunnelRule{ServerID: "srv-1", Mode: "local", ListenPort: 0, TargetHost: "127.0.0.1", TargetPort: 80}
	if err := NormalizeAndValidateTunnel(&ephemLocal); err != nil {
		t.Fatalf("expected listenPort=0 allowed for local tunnel, got %v", err)
	}
	ephemDyn := models.TunnelRule{ServerID: "srv-1", Mode: "dynamic", ListenPort: 0}
	if err := NormalizeAndValidateTunnel(&ephemDyn); err != nil {
		t.Fatalf("expected listenPort=0 allowed for dynamic tunnel, got %v", err)
	}

	bad := []models.TunnelRule{
		{Mode: "local", ListenPort: 8080, TargetHost: "127.0.0.1", TargetPort: 80},
		{ServerID: "s1", Mode: "udp", ListenPort: 8080, TargetHost: "127.0.0.1", TargetPort: 80},
		{ServerID: "s1", Mode: "remote", ListenPort: 0, TargetHost: "127.0.0.1", TargetPort: 80},
		{ServerID: "s1", Mode: "local", ListenPort: -1, TargetHost: "127.0.0.1", TargetPort: 80},
		{ServerID: "s1", Mode: "local", ListenPort: 8080, TargetHost: "", TargetPort: 80},
		{ServerID: "s1", Mode: "remote", ListenPort: 8080, TargetHost: "127.0.0.1", TargetPort: 70000},
	}
	for i, tc := range bad {
		tc := tc
		if err := NormalizeAndValidateTunnel(&tc); diag.CodeOf(err) != diag.ErrSchemaInvalid {
			t.Fatalf("case %d: expected ErrSchemaInvalid, got %v (%v)", i, diag.CodeOf(err), err)
		}
	}
}
