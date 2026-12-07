package autocomplete

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
)

func buildHeavyHistory(serverID string, prefixes ...string) []models.CommandRecord {
	now := time.Now()
	var hist []models.CommandRecord
	for _, pref := range prefixes {
		for i := 0; i < 20; i++ {
			hist = append(hist, models.CommandRecord{
				Command:    fmt.Sprintf("%s-legacy-history-cmd-%02d --flag=%d", pref, i, i),
				ServerID:   serverID,
				ServerName: "Prod-VPS",
				ExecutedAt: now.Add(-time.Duration(i) * time.Minute),
			})
		}
	}
	return hist
}

func TestV230SmartCompletionsAlwaysOutrankHistoryAndEnforceDiversityQuota(t *testing.T) {
	now := time.Now()
	hist := make([]models.CommandRecord, 0, 80)
	for i := 0; i < 20; i++ {
		hist = append(hist,
			models.CommandRecord{Command: fmt.Sprintf("docker run --rm custom/job-%02d:latest", i), ServerID: "srv-1", ExecutedAt: now.Add(-time.Duration(i)*time.Minute)},
			models.CommandRecord{Command: fmt.Sprintf("cd /var/tmp/old-release-%02d", i), ServerID: "srv-1", ExecutedAt: now.Add(-time.Duration(i)*time.Minute)},
			models.CommandRecord{Command: fmt.Sprintf("systemctl status legacy-worker-%02d", i), ServerID: "srv-1", ExecutedAt: now.Add(-time.Duration(i)*time.Minute)},
		)
	}

	cwdEntries := []models.SFTPFileEntry{
		{Name: "app", IsDir: true},
		{Name: "backups", IsDir: true},
		{Name: "configs", IsDir: true},
		{Name: "docker-compose.yml", IsDir: false, Size: 640},
	}

	// Default Limit (0 -> 8): history capped to <= 2 when >= 3 smart completions exist, and smart completions ALWAYS rank #1!
	for _, q := range []string{"do", "docker ", "cd ", "sy"} {
		res := SuggestWithContext(SuggestRequest{
			Input:          q,
			CWD:            "/opt/stack",
			HomeDir:        "/root",
			ServerID:       "srv-1",
			CWDEntries:     cwdEntries,
			TargetEntries:  cwdEntries,
			History:        hist,
			IncludeHistory: true,
			// Limit: 0 -> tests default Limit = 8!
		})
		if len(res) == 0 || len(res) > 8 {
			t.Fatalf("query %q expected 1..8 items (default Limit=8), got %d: %+v", q, len(res), res)
		}
		if res[0].Source == "history" || res[0].Source == "history_local" {
			t.Fatalf("query %q top item WAS MONOPOLIZED BY HISTORY: %+v", q, res[0])
		}
		histCount := 0
		smartCount := 0
		for _, it := range res {
			if it.Source == "history" || it.Source == "history_local" {
				histCount++
			} else {
				smartCount++
			}
		}
		if smartCount < 3 {
			t.Fatalf("query %q expected >= 3 smart items, got %d: %+v", q, smartCount, res)
		}
		if histCount > 2 {
			t.Fatalf("query %q exceeded maxHist=2 diversity cap (got %d history items): %+v", q, histCount, res)
		}
	}

	// Limit=5: history capped to <= 1 when >= 3 smart completions exist!
	res5 := SuggestWithContext(SuggestRequest{
		Input:          "do",
		CWD:            "/opt/stack",
		ServerID:       "srv-1",
		CWDEntries:     cwdEntries,
		History:        hist,
		IncludeHistory: true,
		Limit:          5,
	})
	hist5 := 0
	for _, it := range res5 {
		if it.Source == "history" || it.Source == "history_local" {
			hist5++
		}
	}
	if len(res5) != 5 || hist5 > 1 {
		t.Fatalf("Limit=5 query 'do' expected 5 items with <=1 history item, got hist=%d items=%+v", hist5, res5)
	}

	// History deduplication boost: if user previously ran `docker ps -a`, it boosts the smart builtin (+25)
	// WITHOUT overwriting its smart Source ("builtin") / Category / Description with "history_local"!
	dupHist := []models.CommandRecord{
		{Command: "docker ps -a", ServerID: "srv-1", ServerName: "Prod", ExecutedAt: now},
	}
	withoutHist := SuggestWithContext(SuggestRequest{Input: "docker ps", Limit: 8})
	withHist := SuggestWithContext(SuggestRequest{Input: "docker ps", ServerID: "srv-1", History: dupHist, IncludeHistory: true, Limit: 8})

	var baseScore, boostedScore int
	var boostedItem models.CompletionItem
	for _, it := range withoutHist {
		if it.Command == "ps -a" {
			baseScore = it.Score
		}
	}
	for _, it := range withHist {
		if it.Command == "ps -a" {
			boostedScore = it.Score
			boostedItem = it
		}
	}
	if baseScore == 0 || boostedScore != baseScore+25 || boostedItem.Source != "subcmd" {
		t.Fatalf("expected smart candidate 'ps -a' to keep Source='subcmd' and gain +25 history boost (base=%d boosted=%d item=%+v)",
			baseScore, boostedScore, boostedItem)
	}
}

func TestV230LiveSemanticArgumentsSetipEnvVarsPipesShortcutsPathBinsAndFuzzy(t *testing.T) {
	liveEnv := models.SessionAutocompleteEnv{
		PathBins: []string{"btop-custom", "lazydocker", "docker", "git"},
		Containers: []models.ContainerHint{
			{Name: "caddy-proxy", State: "running", Image: "caddy:2-alpine"},
			{Name: "postgres-main", State: "exited", Image: "postgres:16"},
		},
		Images:          []string{"caddy:2-alpine", "ghcr.io/acme/api:v2.3.0"},
		Services:        []string{"caddy", "nginx", "fail2ban", "tailscaled"},
		TmuxSessions:    []string{"prod-ops", "deploy-watch"},
		ListenPorts:     []string{"443", "8443", "5432"},
		Processes:       []string{"caddy", " beam.smp", "redis-server"},
		EnvVars:         []string{"PATH", "DOCKER_HOST", "PASS_THROUGH_MODE"},
		ComposeServices: []string{"api-gateway", "worker", "redis"},
		GitBranches:     []string{"main", "feat/smart-ac", "origin/release-2.3"},
	}
	hist := buildHeavyHistory("srv-1", "systemctl", "journalctl", "docker", "git", "tmux", "ufw", "setip")

	ask := func(in string) []models.CompletionItem {
		return SuggestWithContext(SuggestRequest{
			Input:          in,
			CWD:            "/opt/app",
			HomeDir:        "/root",
			ServerID:       "srv-1",
			Env:            liveEnv,
			ServerHosts:    []string{"root@10.0.0.12", "hk-edge.example.com"},
			Shortcuts:      []models.CommandShortcut{{ID: "sc1", Name: "一键巡检", Command: "check-node --all", Description: "节点全量体检", Pinned: true}},
			History:        hist,
			IncludeHistory: true,
			Limit:          8,
		})
	}

	assertContainsInsert := func(query, wantInsertPrefix string) {
		t.Helper()
		items := ask(query)
		if len(items) == 0 {
			t.Fatalf("query %q returned 0 items", query)
		}
		for _, it := range items {
			if strings.HasPrefix(it.InsertText, wantInsertPrefix) {
				if it.Source == "history" || it.Source == "history_local" {
					t.Fatalf("query %q matched %q via history instead of smart source: %+v", query, wantInsertPrefix, it)
				}
				return
			}
		}
		t.Fatalf("query %q did not produce expected InsertText %q; got %+v", query, wantInsertPrefix, items)
	}

	// 1. systemd & journalctl live services
	assertContainsInsert("systemctl restart ", "systemctl restart nginx")
	assertContainsInsert("systemctl restart ca", "systemctl restart caddy")
	assertContainsInsert("journalctl -u ", "journalctl -u caddy")
	assertContainsInsert("journalctl -xeu f", "journalctl -xeu fail2ban")

	// 2. Docker containers, images, and Compose services
	assertContainsInsert("docker logs ", "docker logs caddy-proxy")
	assertContainsInsert("docker start ", "docker start postgres-main")
	assertContainsInsert("docker rmi ", "docker rmi caddy:2-alpine")
	assertContainsInsert("docker rmi gh", "docker rmi ghcr.io/acme/api:v2.3.0")
	assertContainsInsert("docker compose logs ", "docker compose logs api-gateway")
	assertContainsInsert("docker compose restart w", "docker compose restart worker")

	// 3. Git branches
	assertContainsInsert("git checkout ", "git checkout main")
	assertContainsInsert("git checkout feat/", "git checkout feat/smart-ac")

	// 4. tmux sessions & UFW listening ports & processes & SSH hosts
	assertContainsInsert("tmux attach -t ", "tmux attach -t prod-ops")
	assertContainsInsert("ufw allow ", "ufw allow 443")
	assertContainsInsert("pkill r", "pkill redis-server")
	assertContainsInsert("ssh hk", "ssh hk-edge.example.com ")
	assertContainsInsert("scp root@10", "scp root@10.0.0.12:")

	// 5. Full yellowdking/setip grammar + ports + 34-province / china / cn + comma multi-province continuation!
	assertContainsInsert("set", "setip ")
	assertContainsInsert("setip ", "setip status")
	assertContainsInsert("setip fw ", "setip fw add ")
	assertContainsInsert("setip fw add ", "setip fw add 443 ")
	assertContainsInsert("setip fw add 443 ", "setip fw add 443 china")
	assertContainsInsert("setip fw add 443 g", "setip fw add 443 gd")
	assertContainsInsert("setip fw add 443 m", "setip fw add 443 mo")

	// Multi-province comma continuation: `setip fw add 443 gx,` -> `gx,gd`, `gx,hb`, `gx,hn`, and NEVER re-suggests `gx,gx`!
	comboItems := ask("setip fw add 443 gx,")
	if len(comboItems) < 3 {
		t.Fatalf("expected multi-province continuations for 'setip fw add 443 gx,', got %+v", comboItems)
	}
	sawGD, sawHB := false, false
	for _, it := range comboItems {
		if it.Command == "gx,gx" {
			t.Fatalf("multi-province continuation must deduplicate already-selected province 'gx': %+v", it)
		}
		if it.InsertText == "setip fw add 443 gx,gd" {
			sawGD = true
		}
		if it.InsertText == "setip fw add 443 gx,hb" {
			sawHB = true
		}
	}
	if !sawGD || !sawHB {
		t.Fatalf("expected gx,gd and gx,hb in multi-province suggestions, got %+v", comboItems)
	}

	// 6. Environment variables (`$PA`, `echo $PA`, `${DO`)
	assertContainsInsert("$PA", "$PATH")
	assertContainsInsert("echo $PA", "echo $PATH")
	assertContainsInsert("echo ${DO", "echo ${DOCKER_HOST}")

	// 7. Pipe & Chain next-stage suggestions (`| `, `&& `)
	assertContainsInsert("docker ps | ", "docker ps | grep ")
	assertContainsInsert("cat data.json | j", "cat data.json | jq .")
	assertContainsInsert("apt update && ", "apt update && ")

	// 8. Multi-word abbreviation & subsequence fuzzy matching (`dcu`, `sysr`, `jxe`, `gst`, `gco`, `ngrel`)
	assertContainsInsert("dcu", "docker compose up -d")
	assertContainsInsert("dcl", "docker compose logs -f --tail 100")
	assertContainsInsert("sysr", "systemctl restart ")
	assertContainsInsert("jxe", "journalctl -xeu ")
	assertContainsInsert("gst", "git status")
	assertContainsInsert("ngrel", "nginx -s reload")

	// 9. User shortcuts & remote $PATH binaries
	scRes := ask("check-")
	if len(scRes) == 0 || scRes[0].Source != "shortcut" || scRes[0].Category != "快捷" || scRes[0].InsertText != "check-node --all" {
		t.Fatalf("expected user shortcut completion for 'check-', got %+v", scRes)
	}
	binRes := ask("lazy")
	if len(binRes) == 0 || binRes[0].Command != "lazydocker" || binRes[0].Category != "远端命令" || binRes[0].Description != "服务器已装命令" {
		t.Fatalf("expected remote $PATH binary completion for 'lazy', got %+v", binRes)
	}
}

func TestV230UniversalFileDirFallbackForUnknownAndUtilityCommands(t *testing.T) {
	cwdEntries := []models.SFTPFileEntry{
		{Name: "config.json", Size: 512},
		{Name: "cert.pem", Size: 1024},
		{Name: "release.tar.gz", Size: 8192},
		{Name: "scripts", IsDir: true},
	}

	// Unknown scripts/binaries & file-taking utilities MUST activate PathActive=true even when cur == ""!
	mustBePathActive := []string{
		"./run.sh ",
		"./deploy.sh ",
		"jq ",
		"sha256sum ",
		"openssl x509 -in ",
		"python3 ",
		"docker cp foo ",
		"custom-cli ",
	}
	for _, q := range mustBePathActive {
		p := ParseLine(q, "/srv/app", "/root")
		if !p.PathActive {
			t.Fatalf("expected PathActive=true for %q, got false (%+v)", q, p)
		}
		items := SuggestWithContext(SuggestRequest{
			Input:         q,
			CWD:           "/srv/app",
			HomeDir:       "/root",
			CWDEntries:    cwdEntries,
			TargetEntries: cwdEntries,
			Limit:         8,
		})
		sawFS := false
		for _, it := range items {
			if it.Source == "file" || it.Source == "dir" {
				sawFS = true
				break
			}
		}
		if !sawFS {
			t.Fatalf("expected CWD file/dir suggestions for %q, got %+v", q, items)
		}
	}

	// Dedicated subcommand trees and non-file semantic slots MUST keep PathActive=false so files don't pollute them!
	mustNotBePathActive := []string{
		"docker ",
		"systemctl ",
		"systemctl status ",
		"docker logs ",
		"docker rmi ",
		"docker compose logs ",
		"journalctl -u ",
		"tmux attach -t ",
		"ufw allow ",
		"setip ",
		"setip fw add ",
		"setip fw add 443 ",
	}
	for _, q := range mustNotBePathActive {
		p := ParseLine(q, "/srv/app", "/root")
		if p.PathActive {
			t.Fatalf("expected PathActive=false for semantic/subcommand slot %q, got true (%+v)", q, p)
		}
	}
}
