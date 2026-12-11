package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
)

func TestDesktopV240BuiltinSkinsPersistenceNormalizationAndReleaseWorkflowRetention(t *testing.T) {
	app, _ := newTestAppWithVault(t)

	if got := app.GetAppVersion(); got != "2.7.0" {
		t.Fatalf("expected desktop AppVersion=2.7.0, got %q", got)
	}

	initial, err := app.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings failed: %v", err)
	}
	if initial.Theme != models.ThemeJadeIce {
		t.Fatalf("expected default theme %q, got %q", models.ThemeJadeIce, initial.Theme)
	}

	for _, raw := range []string{
		models.ThemeJadeIce,
		"dark",
		"minimal_light",
		"apple_glass",
		" LIQUID_GLASS ",
		"celadon_jade",
		"",
		"   ",
		"neon_cyberpunk",
	} {
		next := initial
		next.Theme = raw
		saved, sErr := app.SaveSettings(next)
		if sErr != nil {
			t.Fatalf("SaveSettings(theme=%q) failed: %v", raw, sErr)
		}
		if saved.Theme != models.ThemeJadeIce {
			t.Fatalf("expected saved theme %q for %q, got %q", models.ThemeJadeIce, raw, saved.Theme)
		}
		loaded, lErr := app.GetSettings()
		if lErr != nil {
			t.Fatalf("GetSettings after %q failed: %v", raw, lErr)
		}
		if loaded.Theme != models.ThemeJadeIce {
			t.Fatalf("expected persisted theme %q, got %q", models.ThemeJadeIce, loaded.Theme)
		}
	}

	// Ensure CI release workflow permanently preserves v2.3.0+ releases (no legacy purge step)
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
