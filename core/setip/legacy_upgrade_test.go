package setip

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/yellowdking/GravitySSH/core/models"
)

func TestLegacyUpgradePrefetchFailureAbortsBeforeCleanup(t *testing.T) {
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	t.Cleanup(deadSrv.Close)

	cleanupRan := false
	exec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.Contains(cmd, "__LEG_META__") {
				return []byte("__LEG_META__|x86_64|2.1.2|1|1|22\n__LEG_CONF_START__\nENABLE_FW=\"yes\"\nRULES=(\n\"gx|22|on\"\n)\n__LEG_CONF_END__\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if strings.Contains(script, "rm -rf /opt/geoip") {
				cleanupRan = true
			}
			return []byte("OK\n"), nil
		},
	}

	cacheDir := setipTestTempDir(t)
	badSources := UpstreamSources{
		ReleaseBaseURL: deadSrv.URL + "/rel",
		IPListBaseURL:  deadSrv.URL + "/iplist",
	}
	_, err := RunLegacyUpgradeWithSources(
		context.Background(),
		exec,
		"sess-fail",
		models.ProxyConfig{Type: models.ProxyNone},
		cacheDir,
		models.SetipServerConfig{ServerID: "srv-fail", Mode: models.SetipModeLocal},
		models.SetipModeLocal,
		nil,
		badSources,
		nil,
	)
	if err == nil {
		t.Fatal("expected prefetch failure to abort upgrade")
	}
	if cleanupRan {
		t.Fatal("cleanup must NOT run on server when v3 prefetch fails!")
	}
}

func TestLegacyUpgradeFullWorkflowSnapshotCleanupReplayApplyConfirm(t *testing.T) {
	sources := startMockSetipV3Upstream(t, "14.20.0.128/25", "3.0.1")
	cacheDir := setipTestTempDir(t)

	legacyConf := `
BASE_URL="https://metowolf.github.io/iplist/data"
PROXY="http://127.0.0.1:7890"
ENABLE_FW="yes"
LOCAL_ALLOW="yes"
IPV6_MODE="drop"
EXTRA_ALLOW="203.0.113.9 2001:db8::/32"
ENABLE_SSH_ROLLBACK="yes"
SSH_ROLLBACK_TIMEOUT="45"
ENABLE_PF="yes"
PF_DNS_CRON="yes"
ENABLE_NPM="yes"
NPM_RUNTIME="docker"
NPM_CONTAINER="npm"
NPM_OUT_DIR="/opt/npm/data/geoip"
NPM_INCLUDE_PREFIX="/data/geoip"
NPM_ALL_PROVINCES="yes"
ENABLE_CRON="yes"
RULES=(
    "gx,gd|22,443|on"
    "china|8443|off"
    "gx,gd|south_group|on"
)
PF_RULES=(
    "40588|192.168.5.14|same|both|nas|on"
)
`

	var (
		sawCleanup         bool
		cleanupScriptBody  string
		sawBundleInstall   bool
		replayScript       string
		sawSafeApply       bool
		sawStatusCheck     bool
		sawConfirm         bool
		stages             []string
	)

	exec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.Contains(cmd, "__LEG_META__") {
				return []byte("__LEG_META__|x86_64|2.1.2|1|1|22\n__LEG_CONF_START__\n" + legacyConf + "\n__LEG_CONF_END__\n"), nil
			}
			if strings.TrimSpace(cmd) == "/usr/local/bin/setip --version" {
				return []byte("setip v3.0.1\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if strings.Contains(script, "rm -rf /opt/geoip") && strings.Contains(script, "nft delete table inet setip_geoip") {
				sawCleanup = true
				cleanupScriptBody = script
				return []byte("OK\n"), nil
			}
			if len(stdin) > 0 && strings.Contains(script, "tar -xzf -") {
				sawBundleInstall = true
				return []byte("OK\n"), nil
			}
			if strings.Contains(script, "/usr/local/bin/setip fw add") {
				replayScript = script
				return []byte("OK\n"), nil
			}
			if strings.TrimSpace(script) == "/usr/local/bin/setip apply --cache" {
				sawSafeApply = true
				return []byte("OK\n"), nil
			}
			if strings.TrimSpace(script) == "/usr/local/bin/setip status --json" {
				sawStatusCheck = true
				return []byte(`{"ok":true,"version":"3.0.1"}`), nil
			}
			if strings.TrimSpace(script) == "/usr/local/bin/setip confirm --json" {
				sawConfirm = true
				return []byte(`{"ok":true,"confirmed":true}`), nil
			}
			return []byte("OK\n"), nil
		},
	}

	res, err := RunLegacyUpgradeWithSources(
		context.Background(),
		exec,
		"sess-up",
		models.ProxyConfig{Type: models.ProxyNone},
		cacheDir,
		models.SetipServerConfig{ServerID: "srv-up-1", Mode: models.SetipModeLocal},
		models.SetipModeLocal,
		nil,
		sources,
		func(ev models.SetipLegacyUpgradeProgressEvent) {
			stages = append(stages, ev.Stage)
		},
	)
	if err != nil {
		t.Fatalf("RunLegacyUpgradeWithSources failed: %v", err)
	}

	if !sawCleanup || !sawBundleInstall || !sawSafeApply || !sawStatusCheck || !sawConfirm {
		t.Fatalf("missing upgrade phase: cleanup=%v install=%v apply=%v status=%v confirm=%v",
			sawCleanup, sawBundleInstall, sawSafeApply, sawStatusCheck, sawConfirm)
	}
	if !strings.Contains(cleanupScriptBody, `"$bin" -D $DEL_ARGS`) || strings.Contains(cleanupScriptBody, `#-A /-D `) {
		t.Fatalf("cleanup script must use POSIX -D deletion, got:\n%s", cleanupScriptBody)
	}
	if !strings.Contains(cleanupScriptBody, `--remove-rule ipv4 filter FORWARD 0 -m connmark`) || strings.Contains(cleanupScriptBody, `--remove-rules ipv4 filter FORWARD`) {
		t.Fatalf("cleanup script must only remove setip connmark rule from firewalld, got:\n%s", cleanupScriptBody)
	}
	if res.OldVersion != "2.1.2" || res.NewVersion != "3.0.1" || res.FWRulesMigrated != 2 || res.PFRulesMigrated != 1 || res.NPMGroupsMigrated != 1 {
		t.Fatalf("unexpected upgrade result counts: %+v", res)
	}

	// Verify local backup JSON was written before touching server
	rawBackup, err := os.ReadFile(res.BackupPath)
	if err != nil {
		t.Fatalf("expected backup file at %s: %v", res.BackupPath, err)
	}
	var snap legacySnapshotRecord
	if err := json.Unmarshal(rawBackup, &snap); err != nil || !strings.Contains(snap.RawConf, "40588|192.168.5.14") {
		t.Fatalf("invalid backup snapshot: %v", err)
	}

	// Verify one-by-one CLI replay commands and disabled rule preservation
	if !strings.Contains(replayScript, `/usr/local/bin/setip fw add 'gx,gd' '22,443' --json`) ||
		!strings.Contains(replayScript, `/usr/local/bin/setip pf add '40588' '192.168.5.14' 'same' --proto 'both' --label 'nas' --json`) ||
		!strings.Contains(replayScript, `/usr/local/bin/setip npm add 'south_group' 'gx,gd' --json`) {
		t.Fatalf("unexpected replay CLI commands:\n%s", replayScript)
	}
	if len(stages) == 0 || stages[len(stages)-1] != "done" {
		t.Fatalf("expected final progress stage done, got %v", stages)
	}
}

func TestParseNPMGroupSpecWithUnderscoreRegionNames(t *testing.T) {
	cases := []struct {
		raw        string
		wantName   string
		wantRegion string
		wantState  string
	}{
		{"gx_hb_gd|gx,hb,gd", "gx_hb_gd", "gx,hb,gd", "on"},
		{"gx,hb,gd|gx_hb_gd", "gx_hb_gd", "gx,hb,gd", "on"},
		{"gx_hb|gx,hb", "gx_hb", "gx,hb", "on"},
		{"gx_gd|gx,gd", "gx_gd", "gx,gd", "on"},
		{"gx_hb|gx", "gx_hb", "gx", "on"},
		{"south_group|gx,gd", "south_group", "gx,gd", "on"},
		{"gx,gd|south_group", "south_group", "gx,gd", "on"},
		{"gx_hb_gd|gx,hb,gd|off", "gx_hb_gd", "gx,hb,gd", "off"},
		{"gx,hb,gd|gx_hb_gd|off", "gx_hb_gd", "gx,hb,gd", "off"},
	}
	for _, tc := range cases {
		name, regs, st, err := parseNPMGroupSpec(tc.raw)
		if err != nil {
			t.Fatalf("parseNPMGroupSpec(%q) unexpected error: %v", tc.raw, err)
		}
		if name != tc.wantName || regs != tc.wantRegion || st != tc.wantState {
			t.Fatalf("parseNPMGroupSpec(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.raw, name, regs, st, tc.wantName, tc.wantRegion, tc.wantState)
		}
	}
}

const realServerLegacyConf = `
PROXY=""
BASE_URL="https://metowolf.github.io/iplist/data"
ENABLE_NPM="yes"
NPM_RUNTIME="docker"
NPM_CONTAINER="npm"
NPM_OUT_DIR="/opt/npm/data/geoip"
NPM_INCLUDE_PREFIX="/data/geoip"
NPM_ALL_PROVINCES="yes"
ENABLE_FW="yes"
LOCAL_ALLOW="yes"
IPV6_MODE="drop"
EXTRA_ALLOW=""
ENABLE_SSH_ROLLBACK="yes"
SSH_ROLLBACK_TIMEOUT="60"
ENABLE_PF="yes"
PF_DNS_CRON="yes"
ENABLE_CRON="yes"
CRON_SCHEDULE="30 4 * * 2"
RULES=(
    "gx|55822"
    "gx,hb,gd|gx_hb_gd"
    "gx,hb|gx_hb"
    "gx,gd|gx_gd"
    "china|54843"
    "china|18620"
)
PF_RULES=(
)
`

func TestLegacyUpgradeRealConfWithNPMGroupsAndHeaderMigration(t *testing.T) {
	sources := startMockSetipV3Upstream(t, "14.20.0.128/25", "3.0.1")
	cacheDir := setipTestTempDir(t)

	var (
		cleanupScriptBody string
		replayScript      string
	)
	exec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.Contains(cmd, "__LEG_META__") {
				return []byte("__LEG_META__|x86_64|2.1.1|1|1|55822|0\n__LEG_CONF_START__\n" + realServerLegacyConf + "\n__LEG_CONF_END__\n"), nil
			}
			if strings.TrimSpace(cmd) == "/usr/local/bin/setip --version" {
				return []byte("setip v3.0.1\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if strings.Contains(script, "rm -rf /opt/geoip") && strings.Contains(script, "# Generated by setip") {
				cleanupScriptBody = script
				return []byte("OK\n"), nil
			}
			if strings.Contains(script, "/usr/local/bin/setip fw add") {
				replayScript = script
				return []byte("OK\n"), nil
			}
			if strings.TrimSpace(script) == "/usr/local/bin/setip status --json" {
				return []byte(`{"ok":true,"version":"3.0.1"}`), nil
			}
			if strings.TrimSpace(script) == "/usr/local/bin/setip confirm --json" {
				return []byte(`{"ok":true,"confirmed":true}`), nil
			}
			return []byte("OK\n"), nil
		},
	}

	res, err := RunLegacyUpgradeWithSources(
		context.Background(),
		exec,
		"sess-real",
		models.ProxyConfig{Type: models.ProxyNone},
		cacheDir,
		models.SetipServerConfig{ServerID: "srv-real-1", Mode: models.SetipModeServer},
		models.SetipModeServer,
		nil,
		sources,
		nil,
	)
	if err != nil {
		t.Fatalf("RunLegacyUpgradeWithSources failed: %v", err)
	}
	if res.FWRulesMigrated != 3 || res.PFRulesMigrated != 0 || res.NPMGroupsMigrated != 3 {
		t.Fatalf("expected 3 FW + 0 PF + 3 NPM migrated, got: %+v", res)
	}
	if HasPendingLegacyUpgrade(cacheDir, "srv-real-1") {
		t.Fatal("pending backup should be cleared after successful upgrade")
	}
	if !strings.Contains(cleanupScriptBody, `NPM_OUT_DIR='/opt/npm/data/geoip'`) ||
		!strings.Contains(cleanupScriptBody, `grep -q '^# GeoIP:'`) ||
		!strings.Contains(cleanupScriptBody, `printf '# Generated by setip\n'`) {
		t.Fatalf("cleanup script missing legacy NPM header migration:\n%s", cleanupScriptBody)
	}
	for _, wantCmd := range []string{
		`/usr/local/bin/setip fw add 'gx' '55822' --json`,
		`/usr/local/bin/setip fw add 'china' '54843' --json`,
		`/usr/local/bin/setip fw add 'china' '18620' --json`,
		`/usr/local/bin/setip npm add 'gx_hb_gd' 'gx,hb,gd' --json`,
		`/usr/local/bin/setip npm add 'gx_hb' 'gx,hb' --json`,
		`/usr/local/bin/setip npm add 'gx_gd' 'gx,gd' --json`,
	} {
		if !strings.Contains(replayScript, wantCmd) {
			t.Fatalf("missing replay command %s in:\n%s", wantCmd, replayScript)
		}
	}
}

func TestLegacyUpgradeRetryResumesPendingSnapshotAfterMidFailure(t *testing.T) {
	sources := startMockSetipV3Upstream(t, "14.20.0.128/25", "3.0.1")
	cacheDir := setipTestTempDir(t)

	// Simulate server state transitions across Attempt 1 (fail at Stage 6) and Attempt 2 (already v3.0.1, no geoip.conf)
	serverCleaned := false
	failUpdate := true
	var secondReplayScript string

	exec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.Contains(cmd, "__LEG_META__") {
				if !serverCleaned {
					return []byte("__LEG_META__|x86_64|2.1.1|1|1|55822|0\n__LEG_CONF_START__\n" + realServerLegacyConf + "\n__LEG_CONF_END__\n"), nil
				}
				return []byte("__LEG_META__|x86_64|3.0.1|1|0|55822|1\n__LEG_CONF_START__\n\n__LEG_CONF_END__\n"), nil
			}
			if strings.TrimSpace(cmd) == "/usr/local/bin/setip --version" {
				return []byte("setip v3.0.1\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if strings.Contains(script, "rm -rf /opt/geoip") {
				serverCleaned = true
				return []byte("OK\n"), nil
			}
			if strings.Contains(script, "/usr/local/bin/setip fw add") {
				if !failUpdate {
					secondReplayScript = script
				}
				return []byte("OK\n"), nil
			}
			if strings.TrimSpace(script) == "/usr/local/bin/setip update" {
				if failUpdate {
					return []byte("拒绝覆盖非受管同名文件"), errors.New("exit status 1")
				}
				return []byte("OK\n"), nil
			}
			if strings.TrimSpace(script) == "/usr/local/bin/setip status --json" {
				return []byte(`{"ok":true,"version":"3.0.1"}`), nil
			}
			if strings.TrimSpace(script) == "/usr/local/bin/setip confirm --json" {
				return []byte(`{"ok":true,"confirmed":true}`), nil
			}
			return []byte("OK\n"), nil
		},
	}

	// Attempt 1: fails at `setip update`
	_, err := RunLegacyUpgradeWithSources(
		context.Background(),
		exec,
		"sess-retry-1",
		models.ProxyConfig{Type: models.ProxyNone},
		cacheDir,
		models.SetipServerConfig{ServerID: "srv-retry-1", Mode: models.SetipModeServer},
		models.SetipModeServer,
		nil,
		sources,
		nil,
	)
	if err == nil {
		t.Fatal("expected attempt 1 to fail at setip update")
	}
	if !HasPendingLegacyUpgrade(cacheDir, "srv-retry-1") {
		t.Fatal("expected HasPendingLegacyUpgrade == true after mid-flight failure")
	}

	// Preview on second attempt (empty local savedCfg) must recover all 3 FW + 3 NPM rules
	previewPlan, err := PreviewLegacyUpgradeWithCache(context.Background(), exec, "sess-retry-2", cacheDir, models.SetipServerConfig{ServerID: "srv-retry-1"})
	if err != nil {
		t.Fatalf("PreviewLegacyUpgradeWithCache failed: %v", err)
	}
	if len(previewPlan.Rules) != 3 || len(previewPlan.NPMGroups) != 3 {
		t.Fatalf("expected preview to recover 3 rules + 3 NPM groups, got %d rules + %d groups", len(previewPlan.Rules), len(previewPlan.NPMGroups))
	}

	// Attempt 2: succeeds and clears pending backup
	failUpdate = false
	res2, err := RunLegacyUpgradeWithSources(
		context.Background(),
		exec,
		"sess-retry-2",
		models.ProxyConfig{Type: models.ProxyNone},
		cacheDir,
		models.SetipServerConfig{ServerID: "srv-retry-1", Mode: models.SetipModeServer},
		models.SetipModeServer,
		nil,
		sources,
		nil,
	)
	if err != nil {
		t.Fatalf("Attempt 2 RunLegacyUpgradeWithSources failed: %v", err)
	}
	if res2.FWRulesMigrated != 3 || res2.NPMGroupsMigrated != 3 {
		t.Fatalf("Attempt 2 expected 3 FW + 3 NPM migrated, got: %+v", res2)
	}
	if !strings.Contains(secondReplayScript, `/usr/local/bin/setip fw add 'gx' '55822' --json`) ||
		!strings.Contains(secondReplayScript, `/usr/local/bin/setip npm add 'gx_hb_gd' 'gx,hb,gd' --json`) {
		t.Fatalf("Attempt 2 did not replay recovered rules:\n%s", secondReplayScript)
	}
	if HasPendingLegacyUpgrade(cacheDir, "srv-retry-1") {
		t.Fatal("pending backup should be removed after Attempt 2 completes")
	}
}

func TestLegacyUpgradeRefusesAlreadyV3WithoutPendingBackup(t *testing.T) {
	sources := startMockSetipV3Upstream(t, "14.20.0.128/25", "3.0.1")
	cacheDir := setipTestTempDir(t)

	cleanupRan := false
	exec := &mockSessionExecutor{
		handler: func(cmd string, stdin []byte) ([]byte, error) {
			if strings.Contains(cmd, "__LEG_META__") {
				return []byte("__LEG_META__|x86_64|3.0.1|1|0|22|1\n__LEG_CONF_START__\n\n__LEG_CONF_END__\n"), nil
			}
			script := decodeWrappedScript(cmd)
			if strings.Contains(script, "rm -rf /opt/geoip") {
				cleanupRan = true
			}
			return []byte("OK\n"), nil
		},
	}

	_, err := RunLegacyUpgradeWithSources(
		context.Background(),
		exec,
		"sess-already-v3",
		models.ProxyConfig{Type: models.ProxyNone},
		cacheDir,
		models.SetipServerConfig{ServerID: "srv-already-v3", Mode: models.SetipModeServer},
		models.SetipModeServer,
		nil,
		sources,
		nil,
	)
	if err == nil {
		t.Fatal("expected already-v3 server without pending backup to be rejected")
	}
	if cleanupRan {
		t.Fatal("cleanup must NOT run when aborting already-v3 upgrade without pending backup")
	}
}
