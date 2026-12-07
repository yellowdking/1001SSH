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
	s := SanitizeSettings(models.AppSettings{TerminalFontSize: 99, MaxHistoryEntries: 1, ScrollbackLines: 10, DefaultKeepAliveSeconds: -1})
	if s.TerminalFontSize != 36 || s.MaxHistoryEntries != 50 || s.ScrollbackLines != 500 || s.DefaultKeepAliveSeconds != 30 || s.TerminalFontFamily == "" {
		t.Fatalf("%+v", s)
	}
	d := models.DefaultSettings()
	if got := SanitizeSettings(d); got != d {
		t.Fatalf("default not stable: %+v", got)
	}
}

func TestListSchemasJSON(t *testing.T) {
	b, err := json.Marshal(ListSchemas())
	if err != nil || len(ListSchemas()) != 5 {
		t.Fatal(err, len(ListSchemas()))
	}
	if len(b) < 100 {
		t.Fatal("too small")
	}
}
