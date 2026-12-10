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

	if got := app.GetAppVersion(); got != "2.6.11" {
		t.Fatalf("expected desktop AppVersion=2.6.11, got %q", got)
	}

	initial, err := app.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings failed: %v", err)
	}
	if initial.Theme != models.ThemeDark {
		t.Fatalf("expected default theme %q, got %q", models.ThemeDark, initial.Theme)
	}

	allSkins := []string{
		models.ThemeDark,
		models.ThemeMinimalLight,
		models.ThemeAppleGlass,
		models.ThemeCeladonJade,
	}
	for _, skin := range allSkins {
		next := initial
		next.Theme = skin
		saved, sErr := app.SaveSettings(next)
		if sErr != nil {
			t.Fatalf("SaveSettings(theme=%q) failed: %v", skin, sErr)
		}
		if saved.Theme != skin {
			t.Fatalf("expected saved theme %q, got %q", skin, saved.Theme)
		}
		loaded, lErr := app.GetSettings()
		if lErr != nil {
			t.Fatalf("GetSettings after %q failed: %v", skin, lErr)
		}
		if loaded.Theme != skin {
			t.Fatalf("expected persisted theme %q, got %q", skin, loaded.Theme)
		}
	}

	// Verify "liquid_glass" alias normalizes cleanly to "apple_glass"
	aliasNext := initial
	aliasNext.Theme = " LIQUID_GLASS "
	aliasSaved, aErr := app.SaveSettings(aliasNext)
	if aErr != nil {
		t.Fatalf("SaveSettings(theme=LIQUID_GLASS) failed: %v", aErr)
	}
	if aliasSaved.Theme != models.ThemeAppleGlass {
		t.Fatalf("expected LIQUID_GLASS alias normalized to %q, got %q", models.ThemeAppleGlass, aliasSaved.Theme)
	}

	// Empty or unknown theme values normalize cleanly to "dark"
	for _, invalid := range []string{"", "   ", "neon_cyberpunk"} {
		next := initial
		next.Theme = invalid
		saved, sErr := app.SaveSettings(next)
		if sErr != nil {
			t.Fatalf("SaveSettings(theme=%q) failed: %v", invalid, sErr)
		}
		if saved.Theme != models.ThemeDark {
			t.Fatalf("expected normalized theme %q for %q, got %q", models.ThemeDark, invalid, saved.Theme)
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
