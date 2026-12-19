package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/1001SSH/core/autocomplete"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshclient"
)

func (a *App) ListCommandHistory(serverID string, limit int) ([]models.CommandRecord, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return nil, err
	}
	if a.isAppLocked(store) {
		return []models.CommandRecord{}, nil
	}
	return store.ListHistory(serverID, limit), nil
}

func (a *App) DeleteHistoryEntry(id string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return store.DeleteHistoryEntry(id)
}

func (a *App) ClearHistory(serverID string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return store.ClearHistory(serverID)
}

func (a *App) ListShortcuts() ([]models.CommandShortcut, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return nil, err
	}
	if a.isAppLocked(store) {
		return []models.CommandShortcut{}, nil
	}
	return store.ListShortcuts(), nil
}

func (a *App) ListOpsTemplates() ([]models.BuiltinTemplate, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return nil, err
	}
	if a.isAppLocked(store) {
		return []models.BuiltinTemplate{}, nil
	}
	return store.ListTemplates(), nil
}

func (a *App) SaveOpsTemplate(tpl models.BuiltinTemplate) (models.BuiltinTemplate, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.BuiltinTemplate{}, err
	}
	return store.SaveTemplate(tpl)
}

func (a *App) DeleteOpsTemplate(id string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return store.DeleteTemplate(id)
}

func (a *App) LoadPresetTemplates() (models.PresetLoadResult, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.PresetLoadResult{}, err
	}
	return store.LoadPresetTemplates()
}

func (a *App) SaveShortcut(sc models.CommandShortcut) (models.CommandShortcut, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.CommandShortcut{}, err
	}
	return store.SaveShortcut(sc)
}

func (a *App) DeleteShortcut(id string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return store.DeleteShortcut(id)
}

var bracketedPasteReplacer = strings.NewReplacer(
	"\x1b[200~", "",
	"\x1b[201~", "",
	"\x9b200~", "",
	"\x9b201~", "",
)

// stripBracketedPasteMarkers removes bracketed-paste start/end escape sequences
// (both 7-bit CSI and 8-bit C1) repeatedly until stable so nested payloads cannot
// reconstruct a breakout sequence.
func stripBracketedPasteMarkers(s string) string {
	if !strings.Contains(s, "\x1b[20") && !strings.Contains(s, "\x9b20") {
		return s
	}
	for {
		next := bracketedPasteReplacer.Replace(s)
		if next == s {
			return s
		}
		s = next
	}
}

// formatShortcutFillInput prepares a single-line shortcut command for fill-only
// (non-executing) terminal insertion. Multi-line scripts return an error because
// raw PTY writes cannot verify whether remote bracketed paste mode is active.
func formatShortcutFillInput(raw string) (string, error) {
	norm := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	norm = strings.TrimRight(norm, "\n")
	if norm == "" {
		return "", nil
	}
	if strings.Contains(norm, "\n") {
		return "", errors.New("多行命令请通过终端填入")
	}
	return stripBracketedPasteMarkers(norm), nil
}

func splitShortcutExecLines(command string) []string {
	return sshclient.SplitScriptExecLines(command)
}

type sessionShortcutRunner struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func (r *sessionShortcutRunner) cancelAndWaitLocked() {
	if r.cancel != nil {
		r.cancel()
		if r.done != nil {
			<-r.done
		}
		r.cancel = nil
		r.done = nil
	}
}

func (r *sessionShortcutRunner) cancelAndWait() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cancelAndWaitLocked()
}

func (r *sessionShortcutRunner) isIdle() bool {
	if !r.mu.TryLock() {
		return false
	}
	defer r.mu.Unlock()
	if r.done == nil {
		return r.cancel == nil
	}
	select {
	case <-r.done:
		r.cancel = nil
		r.done = nil
		return true
	default:
		return false
	}
}

func (r *sessionShortcutRunner) run(
	ctxDone <-chan struct{},
	getStopCh func() <-chan struct{},
	command string,
	execute bool,
	writeInput func(string) error,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !execute {
		fill, err := formatShortcutFillInput(command)
		if err != nil || fill == "" {
			return err
		}
		return writeInput(fill)
	}

	// Cancel any prior in-flight paced script on this session so lines never interleave.
	r.cancelAndWaitLocked()

	lines := splitShortcutExecLines(command)
	if len(lines) == 0 {
		return nil
	}
	if err := writeInput(lines[0] + "\r"); err != nil || len(lines) == 1 {
		return err
	}
	var stopCh <-chan struct{}
	if getStopCh != nil {
		stopCh = getStopCh()
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	r.cancel = cancel
	r.done = done

	rest := lines[1:]
	go func() {
		defer close(done)
		defer cancel()
		timer := time.NewTimer(35 * time.Millisecond)
		defer timer.Stop()
		for i, line := range rest {
			if i > 0 {
				timer.Reset(35 * time.Millisecond)
			}
			select {
			case <-runCtx.Done():
				return
			case <-ctxDone:
				return
			case <-stopCh:
				return
			case <-timer.C:
			}
			if err := writeInput(line + "\r"); err != nil {
				return
			}
		}
	}()
	return nil
}

func (a *App) getShortcutRunner(sessionID string) *sessionShortcutRunner {
	a.shortcutMu.Lock()
	defer a.shortcutMu.Unlock()
	if a.shortcutRunners == nil {
		a.shortcutRunners = make(map[string]*sessionShortcutRunner)
	}
	if len(a.shortcutRunners) > 16 {
		for id, cand := range a.shortcutRunners {
			if id != sessionID && cand.isIdle() {
				delete(a.shortcutRunners, id)
			}
		}
	}
	r, ok := a.shortcutRunners[sessionID]
	if !ok {
		r = &sessionShortcutRunner{}
		a.shortcutRunners[sessionID] = r
	}
	return r
}

func (a *App) cancelShortcutRun(sessionID string) {
	a.shortcutMu.Lock()
	r := a.shortcutRunners[sessionID]
	delete(a.shortcutRunners, sessionID)
	a.shortcutMu.Unlock()
	if r != nil {
		r.cancelAndWait()
	}
}

func (a *App) cancelAllShortcutRuns() {
	a.shortcutMu.Lock()
	runners := make([]*sessionShortcutRunner, 0, len(a.shortcutRunners))
	for _, r := range a.shortcutRunners {
		runners = append(runners, r)
	}
	clear(a.shortcutRunners)
	a.shortcutMu.Unlock()
	for _, r := range runners {
		r.cancelAndWait()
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

// RunCommandScript fills or executes an ad-hoc single- or multi-line command script on sessionID
// using the same heredoc-aware 35ms line pacer as RunShortcut.
func (a *App) RunCommandScript(sessionID, command string, execute bool) error {
	_, sshMgr, ctx, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	stopCh := sshMgr.SessionStopCh(sessionID)
	if stopCh == nil {
		return errors.New("会话不存在或已断开")
	}
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	runner := a.getShortcutRunner(sessionID)
	return runner.run(
		ctxDone,
		func() <-chan struct{} { return stopCh },
		command,
		execute,
		func(data string) error { return sshMgr.WriteInput(sessionID, data) },
	)
}

// RunShortcut fills or executes single- or multi-line command scripts (35ms pacing for multi-line).
// Calling RunShortcut with execute=false NEVER executes, regardless of shortcut.AutoExecute.
func (a *App) RunShortcut(sessionID, shortcutID string, execute bool) error {
	store, sshMgr, ctx, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	if strings.HasPrefix(shortcutID, "raw:") {
		return a.RunCommandScript(sessionID, strings.TrimPrefix(shortcutID, "raw:"), execute)
	}
	target, ok := store.GetShortcut(shortcutID)
	if !ok {
		return errors.New("快捷命令不存在")
	}
	stopCh := sshMgr.SessionStopCh(sessionID)
	if stopCh == nil {
		return errors.New("会话不存在或已断开")
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	runner := a.getShortcutRunner(sessionID)
	if err := runner.run(
		ctxDone,
		func() <-chan struct{} { return stopCh },
		target.Command,
		execute,
		func(data string) error { return sshMgr.WriteInput(sessionID, data) },
	); err != nil {
		return err
	}
	store.IncrementShortcutUse(shortcutID)
	return nil
}

func (a *App) SuggestCommandsForSession(input, serverID, sessionID string) ([]models.CompletionItem, error) {
	store, sshMgr, _, err := a.readyDeps()
	if err != nil {
		return nil, err
	}
	if a.isAppLocked(store) {
		return []models.CompletionItem{}, nil
	}
	settings := store.GetSettings()
	if !settings.AutocompleteEnabled {
		return []models.CompletionItem{}, nil
	}

	var cwd, homeDir string
	var cwdEntries, targetEntries []models.SFTPFileEntry
	var containerNames []string
	var env models.SessionAutocompleteEnv
	var parsed autocomplete.ParsedLine
	if sessionID != "" {
		cwd = sshMgr.GetSessionCWD(sessionID)
		homeDir = sshMgr.GetSessionHomeDir(sessionID)
		cwdEntries = sshMgr.PeekCachedDirEntries(sessionID, cwd)
		containerNames = sshMgr.PeekCachedContainerNames(sessionID)
		env = sshMgr.GetSessionAutocompleteEnv(sessionID)
	}
	parsed = autocomplete.ParseLine(input, cwd, homeDir)
	if sessionID != "" && parsed.PathActive {
		if parsed.TargetDir == cwd {
			if len(cwdEntries) == 0 {
				cwdEntries = sshMgr.WaitCachedDirEntries(sessionID, cwd, 180*time.Millisecond)
			}
			targetEntries = cwdEntries
		} else {
			targetEntries = sshMgr.WaitCachedDirEntries(sessionID, parsed.TargetDir, 180*time.Millisecond)
		}
	}

	var history []models.CommandRecord
	if settings.AutocompleteFromHistory {
		history = store.ListHistory(serverID, 150)
		if serverID != "" && len(history) < 200 {
			for _, rec := range store.ListHistory("", 200) {
				if rec.ServerID == serverID {
					continue
				}
				history = append(history, rec)
				if len(history) >= 200 {
					break
				}
			}
		}
	}

	servers := store.ListServers()
	serverHosts := make([]string, 0, len(servers)*2)
	seenHosts := make(map[string]bool, len(servers)*2)
	addHost := func(raw string) {
		val := strings.TrimSpace(raw)
		if val == "" {
			return
		}
		key := strings.ToLower(val)
		if !seenHosts[key] {
			seenHosts[key] = true
			serverHosts = append(serverHosts, val)
		}
	}
	for _, srv := range servers {
		addHost(srv.Host)
		name := strings.TrimSpace(srv.Name)
		if name != "" && !strings.ContainsAny(name, " \t\r\n") {
			addHost(name)
		}
	}

	items := autocomplete.SuggestWithContext(autocomplete.SuggestRequest{
		Input:          input,
		CWD:            cwd,
		HomeDir:        homeDir,
		ServerID:       serverID,
		Parsed:         &parsed,
		CWDEntries:     cwdEntries,
		TargetEntries:  targetEntries,
		ContainerNames: containerNames,
		Env:            env,
		Shortcuts:      store.ListShortcuts(),
		ServerHosts:    serverHosts,
		History:        history,
		IncludeHistory: settings.AutocompleteFromHistory,
		Limit:          8,
	})
	if items == nil {
		return []models.CompletionItem{}, nil
	}
	return items, nil
}
