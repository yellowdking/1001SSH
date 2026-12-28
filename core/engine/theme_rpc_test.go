package engine

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestThemeSettingsPersistenceAndNormalization(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "Windows", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}
	if gotVer := eng.getAppVersion(); gotVer != defaultAppVersion {
		t.Fatalf("expected defaultAppVersion %s, got %q", defaultAppVersion, gotVer)
	}

	// Default theme on fresh vault must be "jade_ice"
	initial := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
	if initial.Theme != models.ThemeJadeIce {
		t.Fatalf("expected default theme %q, got %q", models.ThemeJadeIce, initial.Theme)
	}

	// Verify all legacy/unknown theme values normalize cleanly to "jade_ice"
	for _, raw := range []string{
		models.ThemeJadeIce,
		"  JADE_ICE  ",
		"dark",
		"minimal_light",
		"apple_glass",
		"  LIQUID_GLASS  ",
		"celadon_jade",
		"",
		"   ",
		"unknown_theme",
		"light",
	} {
		req := initial
		req.Theme = raw
		payload, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		saved := callRPC[models.AppSettings](t, eng, "saveSettings", string(payload))
		if saved.Theme != models.ThemeJadeIce {
			t.Fatalf("saveSettings(%q) returned theme %q, want %q", raw, saved.Theme, models.ThemeJadeIce)
		}
		fetched := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
		if fetched.Theme != models.ThemeJadeIce {
			t.Fatalf("getSettings() after saving %q returned %q", raw, fetched.Theme)
		}
	}

	// Re-open vault from disk to verify persisted "jade_ice" survives reload
	eng.Shutdown()
	if raw := eng.InitSimple(dataDir, tempDir, "Windows", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Re-init failed: %s", raw)
	}
	reloaded := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
	if reloaded.Theme != models.ThemeJadeIce {
		t.Fatalf("expected persisted theme %q after reload, got %q", models.ThemeJadeIce, reloaded.Theme)
	}
}
