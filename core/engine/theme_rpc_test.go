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

	// Default theme on fresh vault must be "obsidian"
	initial := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
	if initial.Theme != models.ThemeObsidian {
		t.Fatalf("expected default theme %q, got %q", models.ThemeObsidian, initial.Theme)
	}

	cases := []struct {
		raw  string
		want string
	}{
		{models.ThemeObsidian, models.ThemeObsidian},
		{models.ThemeDaylight, models.ThemeDaylight},
		{"  DAYLIGHT  ", models.ThemeDaylight},
		{"light", models.ThemeDaylight},
		{"jade_ice", models.ThemeObsidian},
		{"dark", models.ThemeObsidian},
		{"", models.ThemeObsidian},
		{"unknown_theme", models.ThemeObsidian},
	}
	for _, tc := range cases {
		req := initial
		req.Theme = tc.raw
		payload, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		saved := callRPC[models.AppSettings](t, eng, "saveSettings", string(payload))
		if saved.Theme != tc.want {
			t.Fatalf("saveSettings(%q) returned theme %q, want %q", tc.raw, saved.Theme, tc.want)
		}
		fetched := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
		if fetched.Theme != tc.want {
			t.Fatalf("getSettings() after saving %q returned %q, want %q", tc.raw, fetched.Theme, tc.want)
		}
	}

	// Last saved was obsidian (from unknown_theme); set daylight and verify persistence across reload
	req := initial
	req.Theme = models.ThemeDaylight
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	callRPC[models.AppSettings](t, eng, "saveSettings", string(payload))

	eng.Shutdown()
	if raw := eng.InitSimple(dataDir, tempDir, "Windows", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Re-init failed: %s", raw)
	}
	reloaded := callRPC[models.AppSettings](t, eng, "getSettings", `{}`)
	if reloaded.Theme != models.ThemeDaylight {
		t.Fatalf("expected persisted theme %q after reload, got %q", models.ThemeDaylight, reloaded.Theme)
	}
}
