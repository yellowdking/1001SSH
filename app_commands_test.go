package main

import (
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/testkit"
	"github.com/yellowdking/1001SSH/core/vault"
)

// Compile-time verification that exported Wails signature stays intact.
var _ func(*App, string, string, bool) error = (*App).RunShortcut

func TestFormatShortcutFillInputSafety(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{
			name: "single_line_no_newline",
			raw:  "ls -la",
			want: "ls -la",
		},
		{
			name: "single_line_trailing_crlf_stripped",
			raw:  "rm -rf /tmp/test\r\n\r\n",
			want: "rm -rf /tmp/test",
		},
		{
			name: "single_line_nested_breakout_stripped_iteratively",
			raw:  "echo safe\x1b[20\x1b[201~1~\x9b201~",
			want: "echo safe",
		},
		{
			name:    "multiline_rejected_on_raw_pty_fill",
			raw:     "echo one\r\necho two\n",
			wantErr: true,
		},
		{
			name: "only_newlines_becomes_empty",
			raw:  "\r\n\n\r",
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := formatShortcutFillInput(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected formatShortcutFillInput(%q) to fail, got %q", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("formatShortcutFillInput(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			if strings.ContainsAny(got, "\r\n") {
				t.Fatalf("fill input must never contain CR/LF: %q", got)
			}
		})
	}
}

func runShortcutPayload(
	ctxDone <-chan struct{},
	getStopCh func() <-chan struct{},
	command string,
	execute bool,
	writeInput func(string) error,
) error {
	var runner sessionShortcutRunner
	return runner.run(ctxDone, getStopCh, command, execute, writeInput)
}

func TestRunShortcutPayloadFillVsExecute(t *testing.T) {
	// Single-line execute=false writes plain command without CR/LF.
	var writes []string
	err := runShortcutPayload(nil, nil, "echo single\r\n", false, func(s string) error {
		writes = append(writes, s)
		return nil
	})
	if err != nil {
		t.Fatalf("single-line fill runShortcutPayload failed: %v", err)
	}
	if len(writes) != 1 || writes[0] != "echo single" {
		t.Fatalf("unexpected single-line fill writes: %#v", writes)
	}

	// Multi-line execute=false must NOT blindly send \x1b[200~ or \n to raw PTY stdin.
	var multiWrites []string
	if err := runShortcutPayload(nil, nil, "echo a\necho b\n", false, func(s string) error {
		multiWrites = append(multiWrites, s)
		return nil
	}); err == nil || len(multiWrites) != 0 {
		t.Fatalf("expected multi-line execute=false rejected without writing, err=%v writes=%#v", err, multiWrites)
	}

	// execute=true sends first line immediately with \r and subsequent lines paced.
	var mu sync.Mutex
	var execWrites []string
	done := make(chan struct{})
	err = runShortcutPayload(nil, nil, "echo first\n\necho second\n", true, func(s string) error {
		mu.Lock()
		execWrites = append(execWrites, s)
		n := len(execWrites)
		mu.Unlock()
		if n == 2 {
			close(done)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("execute runShortcutPayload failed: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for second executed line; got %#v", execWrites)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(execWrites) != 2 || execWrites[0] != "echo first\r" || execWrites[1] != "echo second\r" {
		t.Fatalf("unexpected execute writes: %#v", execWrites)
	}
}

func TestSplitShortcutExecLinesPreservesHeredocBlankLines(t *testing.T) {
	script := strings.Join([]string{
		"",
		"cat <<'EOF' > /tmp/app.conf",
		"key1=val1",
		"",
		"key2=val2",
		"EOF",
		"",
		"cat <<-END",
		"\tlineA",
		"",
		"\tEND",
		"grep foo <<< \"bar\"",
		"",
		"echo done",
	}, "\n")

	got := splitShortcutExecLines(script)
	want := []string{
		"cat <<'EOF' > /tmp/app.conf",
		"key1=val1",
		"",
		"key2=val2",
		"EOF",
		"cat <<-END",
		"\tlineA",
		"",
		"\tEND",
		"grep foo <<< \"bar\"",
		"echo done",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("splitShortcutExecLines mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestSessionShortcutRunnerCancelsPriorRunWithoutInterleaving(t *testing.T) {
	var (
		mu      sync.Mutex
		written []string
	)
	writeFn := func(s string) error {
		mu.Lock()
		written = append(written, s)
		mu.Unlock()
		return nil
	}

	var runner sessionShortcutRunner
	// Start run 1 (5 lines, paced at 35ms each).
	if err := runner.run(nil, nil, "r1-1\nr1-2\nr1-3\nr1-4\nr1-5", true, writeFn); err != nil {
		t.Fatalf("run 1 failed: %v", err)
	}
	// Immediately start run 2 on the same session: must cancel run 1 cleanly before writing r2-1.
	if err := runner.run(nil, nil, "r2-1\nr2-2", true, writeFn); err != nil {
		t.Fatalf("run 2 failed: %v", err)
	}
	// Wait for run 2 to finish.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(written) >= 3 && written[len(written)-1] == "r2-2\r"
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Extra wait to ensure no leaked r1 lines arrive after r2 finishes.
	time.Sleep(100 * time.Millisecond)
	runner.cancelAndWait()

	mu.Lock()
	defer mu.Unlock()
	r2Start := -1
	for i, line := range written {
		if line == "r2-1\r" {
			r2Start = i
			break
		}
	}
	if r2Start < 0 {
		t.Fatalf("expected r2-1 to be written, got %#v", written)
	}
	// After r2-1 starts, NO r1-* line may appear.
	for _, line := range written[r2Start:] {
		if strings.HasPrefix(line, "r1-") {
			t.Fatalf("run 1 interleaved after run 2 started: %#v", written)
		}
	}
	if written[len(written)-1] != "r2-2\r" {
		t.Fatalf("expected r2-2 as final line, got %#v", written)
	}
}

func TestRunShortcutDeadSessionDoesNotIncrementUseAndLockedAutocompleteEmpty(t *testing.T) {
	app, store := newTestAppWithVault(t)
	scs := store.ListShortcuts()
	if len(scs) == 0 {
		t.Fatal("expected default shortcuts")
	}
	scID := scs[0].ID

	// Running on a non-existent session must fail WITHOUT bumping UseCount or leaking a runner.
	if err := app.RunShortcut("dead-session", scID, true); err == nil {
		t.Fatal("expected error for non-existent session")
	}
	if got, ok := store.GetShortcut(scID); !ok || got.UseCount != 0 {
		t.Fatalf("expected UseCount=0 on failed RunShortcut, got %+v", got)
	}
	app.shortcutMu.Lock()
	runnerCount := len(app.shortcutRunners)
	app.shortcutMu.Unlock()
	if runnerCount != 0 {
		t.Fatalf("expected 0 allocated shortcutRunners for dead session, got %d", runnerCount)
	}

	// Verify idle runner pruning when > 16 sessions have completed.
	for i := 0; i < 17; i++ {
		_ = app.getShortcutRunner(fmt.Sprintf("idle-%d", i))
	}
	_ = app.getShortcutRunner("active-now")
	app.shortcutMu.Lock()
	afterPrune := len(app.shortcutRunners)
	app.shortcutMu.Unlock()
	if afterPrune != 1 {
		t.Fatalf("expected idle runners pruned down to 1, got %d", afterPrune)
	}

	// SuggestCommandsForSession must return empty slice when vault is locked.
	if err := store.SetPassword("", "pw-lock"); err != nil {
		t.Fatal(err)
	}
	vPath := store.LockState().VaultPath
	_ = store.Close()

	lockedStore, err := vault.Open(vPath, nil)
	if err != nil || !lockedStore.IsLocked() {
		t.Fatalf("expected locked store, err=%v", err)
	}
	defer lockedStore.Close()
	app.mu.Lock()
	app.store = lockedStore
	app.mu.Unlock()

	items, err := app.SuggestCommandsForSession("dock", "", "")
	if err != nil || len(items) != 0 {
		t.Fatalf("expected empty completions while locked, got %d err=%v", len(items), err)
	}
	_ = filepath.Clean(vPath)
}

func TestSuggestCommandsForSessionContainerNamesAndDirWait(t *testing.T) {
	app, _ := newTestAppWithVault(t)
	khPath := filepath.Join(testAppTempDir(t), "known_hosts")
	app.sshMgr.SetKnownHostsPath(khPath)

	mock := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw"})
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "AC-Node",
		Host:     mock.Host,
		Port:     mock.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	sess, err := app.ConnectServer(srv.ID, 120, 32)
	if err != nil {
		t.Fatalf("ConnectServer failed: %v", err)
	}
	defer app.DisconnectSession(sess.SessionID)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, lErr := app.SFTPList(sess.SessionID, "/"); lErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := app.SFTPMkdir(sess.SessionID, "/ac_warm_dir"); err != nil {
		t.Fatalf("SFTPMkdir failed: %v", err)
	}

	// SuggestCommandsForSession must wait up to 180ms for cold directory warmup on path completion.
	dirItems, err := app.SuggestCommandsForSession("cd /ac_wa", srv.ID, sess.SessionID)
	if err != nil {
		t.Fatalf("SuggestCommandsForSession path failed: %v", err)
	}
	foundDir := false
	for _, it := range dirItems {
		if it.Source == "dir" && it.Command == "ac_warm_dir/" {
			foundDir = true
			break
		}
	}
	if !foundDir {
		t.Fatalf("expected ac_warm_dir/ in path suggestions, got %+v", dirItems)
	}

	// OpsInspect populates live cached container names, which SuggestCommandsForSession must forward!
	if _, err := app.OpsInspect(sess.SessionID, "docker"); err == nil {
		names := app.sshMgr.PeekCachedContainerNames(sess.SessionID)
		if len(names) > 0 {
			cItems, cErr := app.SuggestCommandsForSession("docker logs ", srv.ID, sess.SessionID)
			if cErr != nil {
				t.Fatalf("SuggestCommandsForSession docker logs failed: %v", cErr)
			}
			want := names[0]
			foundContainer := false
			for _, it := range cItems {
				if it.Command == want {
					foundContainer = true
					break
				}
			}
			if !foundContainer {
				t.Fatalf("expected container %q in docker logs suggestions, got %+v", want, cItems)
			}
		}
	}
}

func TestDesktopSuggestCommandsLimit8DiversityShortcutsAndServerHosts(t *testing.T) {
	app, store := newTestAppWithVault(t)

	srv1, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "edge-hk-01",
		Host:     "203.0.113.10",
		Port:     22,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatalf("SaveServer 1 failed: %v", err)
	}
	if _, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "Prod With Spaces",
		Host:     "198.51.100.88",
		Port:     22,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	}); err != nil {
		t.Fatalf("SaveServer 2 failed: %v", err)
	}

	if _, err := app.SaveShortcut(models.CommandShortcut{
		Name:        "DockerPruneAll",
		Command:     "dcleanup --all --volumes",
		Description: "清理容器镜像",
		Pinned:      true,
	}); err != nil {
		t.Fatalf("SaveShortcut failed: %v", err)
	}

	scItems, err := app.SuggestCommandsForSession("dclean", "", "")
	if err != nil {
		t.Fatalf("SuggestCommandsForSession('dclean') failed: %v", err)
	}
	foundShortcut := false
	for _, it := range scItems {
		if it.Source == "shortcut" && strings.Contains(it.Command, "dcleanup --all --volumes") {
			foundShortcut = true
			break
		}
	}
	if !foundShortcut {
		t.Fatalf("expected user shortcut in SuggestCommandsForSession('dclean'), got %+v", scItems)
	}

	for i := 0; i < 10; i++ {
		cmd := fmt.Sprintf("docker custom-hist-cmd-%02d --flag", i)
		for rep := 0; rep < 3; rep++ {
			if _, rErr := store.RecordCommand(srv1.ID, srv1.Name, "sess-1", cmd); rErr != nil {
				t.Fatal(rErr)
			}
		}
	}

	dockerItems, err := app.SuggestCommandsForSession("docker ", srv1.ID, "")
	if err != nil {
		t.Fatalf("SuggestCommandsForSession('docker ') failed: %v", err)
	}
	if len(dockerItems) != 8 {
		t.Fatalf("expected Limit=8 suggestions for 'docker ', got %d: %+v", len(dockerItems), dockerItems)
	}
	histCount, smartCount := 0, 0
	for _, it := range dockerItems {
		if it.Source == "history" || it.Source == "history_local" {
			histCount++
		} else {
			smartCount++
		}
	}
	if histCount > 2 || smartCount < 6 {
		t.Fatalf("expected diversity guard (hist<=2, smart>=6 out of 8), got hist=%d smart=%d", histCount, smartCount)
	}

	pingItems, err := app.SuggestCommandsForSession("ping edge-", "", "")
	if err != nil {
		t.Fatalf("SuggestCommandsForSession('ping edge-') failed: %v", err)
	}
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
