package engine

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestSuggestCommandsLimit8DiversityShortcutsAndServerHosts(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "Mac", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}

	// Save two servers: one with space-free name (included in ServerHosts), one with spaces (only Host included)
	srv1 := callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"edge-hk-01","host":"203.0.113.10","port":22,"username":"root","authType":"password","password":"pw"
	}`)
	_ = callRPC[models.ServerView](t, eng, "saveServer", `{
		"name":"Prod With Spaces","host":"198.51.100.88","port":22,"username":"root","authType":"password","password":"pw"
	}`)

	// Save a user shortcut starting with "dcleanup"
	sc := callRPC[models.CommandShortcut](t, eng, "saveShortcut", `{
		"name":"DockerPruneAll","command":"dcleanup --all --volumes","description":"清理无用容器镜像","pinned":true
	}`)
	if sc.ID == "" {
		t.Fatal("expected saved shortcut ID")
	}

	// Verify shortcut surfaces in suggestCommands with Source == "shortcut"
	scItems := callRPC[[]models.CompletionItem](t, eng, "suggestCommands", `{"input":"dclean","serverId":"","sessionId":""}`)
	foundShortcut := false
	for _, it := range scItems {
		if it.Source == "shortcut" && strings.Contains(it.Command, "dcleanup --all --volumes") {
			foundShortcut = true
			break
		}
	}
	if !foundShortcut {
		t.Fatalf("expected user shortcut in suggestCommands('dclean'), got %+v", scItems)
	}

	// Seed 10 distinct history entries for "docker " on srv1 to verify Limit=8 + Source Diversity (at most 2 history items!)
	store, _, err := eng.unlockedDeps()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		cmd := fmt.Sprintf("docker custom-hist-cmd-%02d --flag", i)
		for rep := 0; rep < 3; rep++ {
			if _, rErr := store.RecordCommand(srv1.ID, srv1.Name, "sess-1", cmd); rErr != nil {
				t.Fatal(rErr)
			}
		}
	}

	dockerItems := callRPC[[]models.CompletionItem](t, eng, "suggestCommands", `{"input":"docker ","serverId":"`+srv1.ID+`","sessionId":""}`)
	if len(dockerItems) != 8 {
		t.Fatalf("expected Limit=8 suggestions for 'docker ', got %d: %+v", len(dockerItems), dockerItems)
	}
	histCount := 0
	smartCount := 0
	for _, it := range dockerItems {
		if it.Source == "history" || it.Source == "history_local" {
			histCount++
		} else {
			smartCount++
		}
	}
	if histCount > 2 || smartCount < 6 {
		t.Fatalf("expected diversity guard (hist<=2, smart>=6 out of 8), got hist=%d smart=%d: %+v", histCount, smartCount, dockerItems)
	}

	// Verify ServerHosts semantic completion on `ping ` includes space-free server Name & Host, excluding spaced Name
	pingItems := callRPC[[]models.CompletionItem](t, eng, "suggestCommands", `{"input":"ping edge-","serverId":"","sessionId":""}`)
	foundEdgeName := false
	for _, it := range pingItems {
		if strings.Contains(it.InsertText, "edge-hk-01") {
			foundEdgeName = true
		}
		if strings.Contains(it.InsertText, "Prod With Spaces") {
			t.Fatalf("unexpected spaced server name in ServerHosts completion: %+v", it)
		}
	}
	if !foundEdgeName {
		t.Fatalf("expected space-free server name 'edge-hk-01' in ping completion, got %+v", pingItems)
	}
}
