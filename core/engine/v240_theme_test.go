package engine

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
)

func TestV240ThemeSettingsPersistenceAndNormalization(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "Windows", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}
	if gotVer := eng.getAppVersion(); gotVer != "2.6.12" {
		t.Fatalf("expected defaultAppVersion 2.6.12, got %q", gotVer)
	}

	// Default theme on fresh vault must be "dark"
	initial := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
	if initial.Theme != models.ThemeDark {
		t.Fatalf("expected default theme %q, got %q", models.ThemeDark, initial.Theme)
	}

	// Verify all 4 theme enum values persist via saveSettings / getSettings (and across vault reopen)
	allThemes := []string{
		models.ThemeDark,
		models.ThemeMinimalLight,
		models.ThemeAppleGlass,
		models.ThemeCeladonJade,
	}
	for _, th := range allThemes {
		req := initial
		req.Theme = "  " + strings.ToUpper(th) + "  "
		payload, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		saved := callRPC[models.AppSettings](t, eng, "saveSettings", string(payload))
		if saved.Theme != th {
			t.Fatalf("saveSettings(%q) returned theme %q, want %q", req.Theme, saved.Theme, th)
		}
		fetched := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
		if fetched.Theme != th {
			t.Fatalf("getSettings() after saving %q returned %q", th, fetched.Theme)
		}
	}

	// Also verify "liquid_glass" alias normalizes to "apple_glass"
	aliasReq := initial
	aliasReq.Theme = "  LIQUID_GLASS  "
	aliasPayload, _ := json.Marshal(aliasReq)
	aliasSaved := callRPC[models.AppSettings](t, eng, "saveSettings", string(aliasPayload))
	if aliasSaved.Theme != models.ThemeAppleGlass {
		t.Fatalf("saveSettings(LIQUID_GLASS) = %q, want %q", aliasSaved.Theme, models.ThemeAppleGlass)
	}

	// Re-open vault from disk to verify persisted "apple_glass" survives reload
	eng.Shutdown()
	if raw := eng.InitSimple(dataDir, tempDir, "Windows", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Re-init failed: %s", raw)
	}
	reloaded := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
	if reloaded.Theme != models.ThemeAppleGlass {
		t.Fatalf("expected persisted theme %q after reload, got %q", models.ThemeAppleGlass, reloaded.Theme)
	}

	// Unknown and empty theme values normalize cleanly to "dark"
	for _, bad := range []string{"", "   ", "unknown_theme", "light"} {
		req := reloaded
		req.Theme = bad
		payload, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		saved := callRPC[models.AppSettings](t, eng, "saveSettings", string(payload))
		if saved.Theme != models.ThemeDark {
			t.Fatalf("saveSettings(Theme=%q) = %q, want %q", bad, saved.Theme, models.ThemeDark)
		}
		fetched := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
		if fetched.Theme != models.ThemeDark {
			t.Fatalf("getSettings() after bad theme %q = %q, want %q", bad, fetched.Theme, models.ThemeDark)
		}
	}
}
