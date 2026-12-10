package setip

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
)

func TestPreviewSetipUpgradeMigratesLegacyAndV3Rules(t *testing.T) {
	t.Run("legacy geoip.conf with cn/tw/host-bit cidr/foreign base_url", func(t *testing.T) {
		rawConf := `
BASE_URL="https://mirror.example.com/ip-data"
ENABLE_NPM="yes"
NPM_OUT_DIR="/opt/npm/data/geoip"
ENABLE_FW="yes"
ENABLE_PF="yes"
ENABLE_CRON="yes"
EXTRA_ALLOW="1.2.3.4/24 127.0.0.1 8.8.8.8"
RULES=(
  "cn,tw|22,443|on"
  "tw|8080|on"
  "gd,hk|8443|off"
  "cn,tw,gd|site|on"
)
PF_RULES=(
  "9000|10.0.0.2|9000|tcp|relay|on"
)
`
		exec := &mockSessionExecutor{
			handler: func(cmd string, stdin []byte) ([]byte, error) {
				out := "__UPG_META__|x86_64|2.4.1|1|1|0|1|22 55822\n" +
					"__UPG_CONF_START__\n" + rawConf + "\n__UPG_CONF_END__\n" +
					"__UPG_TOML_START__\n\n__UPG_TOML_END__\n"
				return []byte(out), nil
			},
		}
		plan, err := PreviewSetipUpgrade(context.Background(), exec, "sess-leg", models.SetipServerConfig{ServerID: "srv-leg"})
		if err != nil {
			t.Fatalf("PreviewSetipUpgrade failed: %v", err)
		}
		if plan.OldVersion != "2.4.1" || plan.TargetVersion != LatestKnownSetipVersion || plan.Arch != "amd64" {
			t.Fatalf("unexpected version/arch plan: %+v", plan)
		}
		if !plan.NeedUpgrade || !plan.HasLegacyConf || !plan.HasResiduals {
			t.Fatalf("expected NeedUpgrade/HasLegacyConf/HasResiduals true: %+v", plan)
		}
		if len(plan.Rules) != 2 {
			t.Fatalf("expected 2 migrated fw rules (tw-only skipped), got %+v", plan.Rules)
		}
		if plan.Rules[0].Regions != "china" || plan.Rules[0].Ports != "22 443" || !plan.Rules[0].Enabled {
			t.Fatalf("expected rule 0 cn,tw -> china on ports 22 443, got %+v", plan.Rules[0])
		}
		if plan.Rules[1].Regions != "gd" || plan.Rules[1].Ports != "8443" || plan.Rules[1].Enabled {
			t.Fatalf("expected rule 1 gd,hk -> gd disabled, got %+v", plan.Rules[1])
		}
		if plan.WhitelistV4 != "1.2.3.0/24 8.8.8.8" {
			t.Fatalf("expected masked & filtered whitelistV4 '1.2.3.0/24 8.8.8.8', got %q", plan.WhitelistV4)
		}
		if len(plan.Forwards) != 1 || plan.Forwards[0].ListenPort != "9000" {
			t.Fatalf("expected PF rule preserved, got %+v", plan.Forwards)
		}
		if len(plan.NPMGroups) != 1 || plan.NPMGroups[0].Regions != "china,gd" {
			t.Fatalf("expected NPM group site -> china,gd, got %+v", plan.NPMGroups)
		}
		if len(plan.Warnings) < 4 {
			t.Fatalf("expected migration warnings, got %+v", plan.Warnings)
		}
	})

	t.Run("v3.1.0 config.toml with cn and residuals", func(t *testing.T) {
		rawTOML := `
[general]
base_url = "https://fast.cdn.test/iplist"

[firewall]
enabled = true
extra_allow = ["203.0.113.9/24"]

[[fw_rules]]
regions = ["cn"]
ports = ["55822"]
enabled = true
`
		exec := &mockSessionExecutor{
			handler: func(cmd string, stdin []byte) ([]byte, error) {
				out := "__UPG_META__|aarch64|3.1.0|1|0|1|1|55822\n" +
					"__UPG_CONF_START__\n\n__UPG_CONF_END__\n" +
					"__UPG_TOML_START__\n" + rawTOML + "\n__UPG_TOML_END__\n"
				return []byte(out), nil
			},
		}
		plan, err := PreviewSetipUpgrade(context.Background(), exec, "sess-v3", models.SetipServerConfig{ServerID: "srv-v3"})
		if err != nil {
			t.Fatalf("PreviewSetipUpgrade v3 failed: %v", err)
		}
		if plan.Arch != "arm64" || plan.OldVersion != "3.1.0" || !plan.HasTOMLConf || !plan.NeedUpgrade {
			t.Fatalf("unexpected v3 plan meta: %+v", plan)
		}
		if len(plan.Rules) != 1 || plan.Rules[0].Regions != "china" {
			t.Fatalf("expected v3 rule cn -> china, got %+v", plan.Rules)
		}
		if plan.WhitelistV4 != "203.0.113.0/24" {
			t.Fatalf("expected masked whitelist 203.0.113.0/24, got %q", plan.WhitelistV4)
		}
	})
}

func TestRunSetipUpgradeLocalModeZeroLockoutAndCleansResiduals(t *testing.T) {
	sources := startMockSetipV3Upstream(t, "116.1.0.0/24", "3.2.5")
	cacheDir := t.TempDir()

	rawTOML := `
[general]
base_url = "https://legacy-mirror.invalid/ip-data"

[firewall]
enabled = true
extra_allow = ["198.51.100.42/24"]

[npm]
enabled = true
out_dir = "/opt/npm/data/geoip"

[[fw_rules]]
regions = ["cn", "tw"]
ports = ["22", "443"]
enabled = true

[[fw_rules]]
regions = ["gd", "hk"]
ports = ["8443"]
enabled = false

[[pf_rules]]
listen_port = "9000"
target_host = "10.0.0.2"
target_port = "9000"
proto = "tcp"
label = "relay"
enabled = true

[[npm_groups]]
name = "site"
regions = ["cn", "gd", "mo"]
enabled = true
`

	var scripts []string
	var bundleBytes []byte
	exec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			decoded := decodeWrappedScript(cmd)
			scripts = append(scripts, decoded)
			switch {
			case strings.Contains(cmd, "__UPG_META__"):
				out := "__UPG_META__|x86_64|3.1.0|1|0|1|1|22\n" +
					"__UPG_CONF_START__\n\n__UPG_CONF_END__\n" +
					"__UPG_TOML_START__\n" + rawTOML + "\n__UPG_TOML_END__\n"
				return []byte(out), nil
			case strings.Contains(decoded, "tar -xzf - -C"):
				bundleBytes = append([]byte(nil), stdin...)
				return []byte("OK\n"), nil
			case strings.Contains(cmd, "/usr/local/bin/setip --version"):
				return []byte("setip 3.2.5\n"), nil
			case strings.Contains(decoded, "/usr/local/bin/setip status --json"):
				return []byte(`{"firewall":{"active":true}}`), nil
			case strings.Contains(decoded, "/usr/local/bin/setip confirm --json"):
				return []byte(`{"confirmed":true}`), nil
			default:
				return []byte("OK\n"), nil
			}
		},
	}

	var stages []string
	res, err := RunSetipUpgradeWithSources(
		context.Background(),
		exec,
		"sess-upg-1",
		models.ProxyConfig{},
		cacheDir,
		models.SetipServerConfig{ServerID: "srv-upg-1", Mode: models.SetipModeLocal},
		models.SetipModeLocal,
		nil,
		sources,
		func(ev models.SetipUpgradeProgressEvent) {
			stages = append(stages, ev.Stage)
		},
	)
	if err != nil {
		t.Fatalf("RunSetipUpgradeWithSources failed: %v", err)
	}
	if res.OldVersion != "3.1.0" || res.NewVersion != "3.2.5" || !res.ResidualsCleaned {
		t.Fatalf("unexpected upgrade result: %+v", res)
	}
	if res.FWRulesMigrated != 2 || res.PFRulesMigrated != 1 || res.NPMGroupsMigrated != 1 {
		t.Fatalf("unexpected migrated counts: %+v", res)
	}
	if HasPendingSetipUpgrade(cacheDir, "srv-upg-1") {
		t.Fatalf("pending upgrade snapshot should be removed after completion")
	}
	if _, statErr := os.Stat(res.BackupPath); statErr != nil {
		t.Fatalf("expected backup file at %s: %v", res.BackupPath, statErr)
	}
	if len(stages) == 0 || stages[len(stages)-1] != "done" {
		t.Fatalf("expected progress events ending in done, got %v", stages)
	}

	var sawCleanup, sawApply, sawBundlePush bool
	for _, sc := range scripts {
		if strings.Contains(sc, "tar -xzf - -C") {
			sawBundlePush = true
			if strings.Contains(sc, "cp -f /usr/local/bin/setip /opt/geoip/.setip.prev") {
				t.Fatalf("bundle push script must not create residual .setip.prev")
			}
			if !strings.Contains(sc, "rm -rf /opt/geoip/cache.old \"$STAGE\" /opt/geoip/.setip.prev") {
				t.Fatalf("bundle push script should clean any existing .setip.prev")
			}
		}
		if strings.Contains(sc, "if [ -e /usr/local/bin/setip ] || [ -e /opt/geoip ]") {
			sawCleanup = true
			for _, mustContain := range []string{
				"nft delete table inet setip_geoip",
				"rm -f /etc/cron.d/setip*",
				"/etc/systemd/system/*.wants/setip-*",
				"cn.conf CN.conf 710000.conf 810000.conf 820000.conf hk.conf mo.conf tw.conf",
			} {
				if !strings.Contains(sc, mustContain) {
					t.Fatalf("cleanup script missing %q", mustContain)
				}
			}
		}
		if strings.Contains(sc, "/usr/local/bin/setip apply --cache") {
			sawApply = true
			if strings.Contains(sc, "--force") {
				t.Fatalf("upgrade apply must NOT bypass SSH guard with --force")
			}
			tomlStr := decodeEmbeddedConfigTOML(sc)
			if !strings.Contains(tomlStr, DefaultIPListBaseURL) {
				t.Fatalf("upgraded config.toml must reset base_url to metowolf, got:\n%s", tomlStr)
			}
			if !strings.Contains(tomlStr, `regions = ["china"]`) {
				t.Fatalf("expected cn -> china in config.toml, got:\n%s", tomlStr)
			}
			if !strings.Contains(tomlStr, `extra_allow = ["198.51.100.0/24"]`) {
				t.Fatalf("expected masked CIDR in config.toml, got:\n%s", tomlStr)
			}
		}
	}
	if !sawCleanup || !sawApply || !sawBundlePush {
		t.Fatalf("expected cleanup (%v), bundlePush (%v), and apply (%v) scripts to execute", sawCleanup, sawBundlePush, sawApply)
	}
	if len(bundleBytes) == 0 {
		t.Fatalf("expected 32-file cache bundle tar.gz upload in local mode")
	}
}

func TestPreviewAndResumeFromPendingUpgradeSnapshot(t *testing.T) {
	cacheDir := t.TempDir()
	pendingPath := pendingUpgradeBackupPath(cacheDir, "srv-resume")
	snap := upgradeSnapshotRecord{
		ServerID:   "srv-resume",
		SavedAt:    "2026-12-10T00:00:00Z",
		OldVersion: "2.3.0",
		Arch:       "amd64",
		RawConf: `
ENABLE_FW="yes"
RULES=("cn|443|on")
`,
		Plan: models.SetipUpgradePlan{
			ServerID:      "srv-resume",
			OldVersion:    "2.3.0",
			HasLegacyConf: true,
		},
	}
	raw, _ := json.Marshal(snap)
	if err := writeFileAtomic(pendingPath, raw, 0o600); err != nil {
		t.Fatalf("write pending snapshot: %v", err)
	}
	if !HasPendingSetipUpgrade(cacheDir, "srv-resume") {
		t.Fatalf("expected HasPendingSetipUpgrade to return true")
	}

	exec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			out := "__UPG_META__|x86_64||0|0|0|0|22\n__UPG_CONF_START__\n\n__UPG_CONF_END__\n__UPG_TOML_START__\n\n__UPG_TOML_END__\n"
			return []byte(out), nil
		},
	}
	plan, err := PreviewSetipUpgradeWithCache(context.Background(), exec, "sess-res", cacheDir, models.SetipServerConfig{ServerID: "srv-resume"})
	if err != nil {
		t.Fatalf("PreviewSetipUpgradeWithCache failed: %v", err)
	}
	if len(plan.Rules) != 1 || plan.Rules[0].Regions != "china" || plan.Rules[0].Ports != "443" {
		t.Fatalf("expected resumed rule china:443, got %+v", plan.Rules)
	}
}
