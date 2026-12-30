package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestDesktopBuiltinSkinsPersistenceNormalizationAndReleaseWorkflowRetention(t *testing.T) {
	app, _ := newTestAppWithVault(t)

	if got := app.GetAppVersion(); got != AppVersion {
		t.Fatalf("expected desktop AppVersion=%s, got %q", AppVersion, got)
	}

	initial, err := app.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings failed: %v", err)
	}
	if initial.Theme != models.ThemeObsidian {
		t.Fatalf("expected default theme %q, got %q", models.ThemeObsidian, initial.Theme)
	}

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{models.ThemeObsidian, models.ThemeObsidian},
		{models.ThemeDaylight, models.ThemeDaylight},
		{"  DAYLIGHT ", models.ThemeDaylight},
		{"light", models.ThemeDaylight},
		{"jade_ice", models.ThemeObsidian},
		{"dark", models.ThemeObsidian},
		{"", models.ThemeObsidian},
		{"neon_cyberpunk", models.ThemeObsidian},
	} {
		next := initial
		next.Theme = tc.raw
		saved, sErr := app.SaveSettings(next)
		if sErr != nil {
			t.Fatalf("SaveSettings(theme=%q) failed: %v", tc.raw, sErr)
		}
		if saved.Theme != tc.want {
			t.Fatalf("expected saved theme %q for %q, got %q", tc.want, tc.raw, saved.Theme)
		}
		loaded, lErr := app.GetSettings()
		if lErr != nil {
			t.Fatalf("GetSettings after %q failed: %v", tc.raw, lErr)
		}
		if loaded.Theme != tc.want {
			t.Fatalf("expected persisted theme %q, got %q", tc.want, loaded.Theme)
		}
	}

	// Ensure CI release workflow permanently preserves releases (no legacy purge step)
	workflowPath := filepath.Join(".", ".github", "workflows", "ci-release.yml")
	rawWorkflow, err := os.ReadFile(workflowPath)
	if err != nil {
		t.Fatalf("read %s failed: %v", workflowPath, err)
	}
	wfText := string(rawWorkflow)
	if strings.Contains(wfText, "Purge Legacy Pre-Current Releases and Tags") || strings.Contains(wfText, "LEGACY_TAG_REGEX") {
		t.Fatalf("expected ci-release.yml to have no legacy release purging step")
	}
}
