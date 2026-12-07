package vault

import (
	"path/filepath"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
)

func TestVaultSetipConfigAndCombosPersistence(t *testing.T) {
	dir := t.TempDir()
	vpath := filepath.Join(dir, "vault.gsv")
	s, err := Open(vpath, nil)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}

	srv, err := s.SaveServer(models.ServerSaveRequest{
		Name:     "HK-Node",
		Host:     "10.0.0.10",
		Port:     22,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}

	if _, ok := s.GetSetipConfig(srv.ID); ok {
		t.Fatal("expected no setip config initially")
	}

	saved, err := s.SaveSetipConfig(models.SetipServerConfig{
		ServerID: srv.ID,
		Mode:     models.SetipModeLocal,
		Rules: []models.SetipRuleSpec{
			{Ports: "22 8080", Regions: "gd,gx,hb", Enabled: true},
		},
		Forwards: []models.SetipPortForwardSpec{
			{ListenPort: "9000", TargetHost: "10.0.0.2", TargetPort: "9000", Proto: "both", Enabled: true},
		},
		WhitelistV4: "1.2.3.4/32",
		EnableNPM:   true,
		NPMGroups:   []string{"south_cn|gd,gx"},
		NPMCFRealIP: true,
	})
	if err != nil {
		t.Fatalf("SaveSetipConfig failed: %v", err)
	}
	if saved.Mode != models.SetipModeLocal || len(saved.Rules) != 1 || len(saved.Forwards) != 1 {
		t.Fatalf("unexpected saved config: %+v", saved)
	}

	combo, err := s.SaveSetipCombo(models.SetipComboPreset{
		Name:    "华南华中",
		Regions: []string{"gd", "gx", "hb"},
	})
	if err != nil {
		t.Fatalf("SaveSetipCombo failed: %v", err)
	}
	if combo.ID == "" || combo.ComboKey != "gd_gx_hb" {
		t.Fatalf("unexpected combo: %+v", combo)
	}

	_ = s.Close()

	// Reopen and verify persistence
	s2, err := Open(vpath, nil)
	if err != nil {
		t.Fatalf("Reopen failed: %v", err)
	}
	defer s2.Close()

	gotCfg, ok := s2.GetSetipConfig(srv.ID)
	if !ok || gotCfg.WhitelistV4 != "1.2.3.4/32" || !gotCfg.EnableNPM || !gotCfg.NPMCFRealIP {
		t.Fatalf("expected persisted setip config, got ok=%v cfg=%+v", ok, gotCfg)
	}

	combos := s2.ListSetipCombos()
	if len(combos) != 1 || combos[0].ComboKey != "gd_gx_hb" {
		t.Fatalf("expected 1 persisted combo, got %+v", combos)
	}

	if err := s2.DeleteSetipCombo(combo.ID); err != nil {
		t.Fatalf("DeleteSetipCombo failed: %v", err)
	}
	if len(s2.ListSetipCombos()) != 0 {
		t.Fatal("expected combos empty after delete")
	}

	// Deleting server must clean up SetipProfiles[srv.ID]
	if err := s2.DeleteServer(srv.ID); err != nil {
		t.Fatalf("DeleteServer failed: %v", err)
	}
	if _, ok := s2.GetSetipConfig(srv.ID); ok {
		t.Fatal("expected setip profile cleaned up when server is deleted")
	}
}
