package engine

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/GravitySSH/core/autocomplete"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshclient"
)

func (e *Engine) dispatchToolsRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "suggestCommands":
		var req struct {
			Input     string `json:"input"`
			ServerID  string `json:"serverId"`
			SessionID string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		items, err := e.suggestCommands(req.Input, req.ServerID, req.SessionID)
		return items, true, err

	case "listCommandHistory":
		var req struct {
			ServerID string `json:"serverId"`
			Limit    int    `json:"limit"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		list := store.ListHistory(req.ServerID, req.Limit)
		if list == nil {
			list = []models.CommandRecord{}
		}
		return list, true, nil

	case "deleteHistoryEntry":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return true, true, store.DeleteHistoryEntry(req.ID)

	case "clearHistory":
		var req struct {
			ServerID string `json:"serverId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return true, true, store.ClearHistory(req.ServerID)

	case "listShortcuts":
		store, _, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		list := store.ListShortcuts()
		if list == nil {
			list = []models.CommandShortcut{}
		}
		return list, true, nil

	case "saveShortcut":
		var req struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Command     string `json:"command"`
			Description string `json:"description"`
			Category    string `json:"category"`
			AutoExecute bool   `json:"autoExecute"`
			Pinned      bool   `json:"pinned"`
			UseCount    int    `json:"useCount"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		saved, err := store.SaveShortcut(models.CommandShortcut{
			ID:          req.ID,
			Name:        req.Name,
			Command:     req.Command,
			Description: req.Description,
			Category:    req.Category,
			AutoExecute: req.AutoExecute,
			Pinned:      req.Pinned,
			UseCount:    req.UseCount,
		})
		return saved, true, err

	case "deleteShortcut":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return true, true, store.DeleteShortcut(req.ID)

	case "runShortcut":
		var req struct {
			SessionID  string `json:"sessionId"`
			ShortcutID string `json:"shortcutId"`
			Execute    bool   `json:"execute"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		return true, true, e.runShortcut(req.SessionID, req.ShortcutID, req.Execute)

	case "listOpsTemplates":
		store, _, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		list := store.ListTemplates()
		if list == nil {
			list = []models.BuiltinTemplate{}
		}
		return list, true, nil

	case "saveOpsTemplate":
		var tpl models.BuiltinTemplate
		if err := decodePayload(payloadJSON, &tpl); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		saved, err := store.SaveTemplate(tpl)
		return saved, true, err

	case "deleteOpsTemplate":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return true, true, store.DeleteTemplate(req.ID)

	case "loadPresetTemplates":
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := store.LoadPresetTemplates()
		return res, true, err

	default:
		return nil, false, nil
	}
}

func (e *Engine) suggestCommands(input, serverID, sessionID string) ([]models.CompletionItem, error) {
	store, sshMgr, err := e.unlockedDeps()
	if err != nil {
		return nil, err
	}
	settings := store.GetSettings()
	if !settings.AutocompleteEnabled {
		return []models.CompletionItem{}, nil
	}

	var cwd, homeDir string
	var cwdEntries, targetEntries []models.SFTPFileEntry
	var containerNames []string
	var env models.SessionAutocompleteEnv
	if sessionID != "" {
		cwd = sshMgr.GetSessionCWD(sessionID)
		homeDir = sshMgr.GetSessionHomeDir(sessionID)
		cwdEntries = sshMgr.PeekCachedDirEntries(sessionID, cwd)
		containerNames = sshMgr.PeekCachedContainerNames(sessionID)
		env = sshMgr.GetSessionAutocompleteEnv(sessionID)
	}
	parsed := autocomplete.ParseLine(input, cwd, homeDir)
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

func stripBracketedPasteMarkers(s string) string {
	replacer := strings.NewReplacer(
		"\x1b[200~", "",
		"\x1b[201~", "",
		"\x9b200~", "",
		"\x9b201~", "",
	)
	for {
		next := replacer.Replace(s)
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

func (r *sessionShortcutRunner) run(
	ctxDone <-chan struct{},
	stopCh <-chan struct{},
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

	r.cancelAndWaitLocked()
	lines := splitShortcutExecLines(command)
	if len(lines) == 0 {
		return nil
	}
	if err := writeInput(lines[0] + "\r"); err != nil || len(lines) == 1 {
		return err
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

func (r *sessionShortcutRunner) isIdle() bool {
	if !r.mu.TryLock() {
		return false
	}
	defer r.mu.Unlock()
	if r.done != nil {
		select {
		case <-r.done:
			r.cancel = nil
			r.done = nil
		default:
			return false
		}
	}
	return r.cancel == nil
}

func (e *Engine) getShortcutRunner(sessionID string) *sessionShortcutRunner {
	e.shortcutMu.Lock()
	defer e.shortcutMu.Unlock()
	if len(e.shortcutRunners) > 32 {
		for sid, existing := range e.shortcutRunners {
			if sid != sessionID && existing.isIdle() {
				delete(e.shortcutRunners, sid)
			}
		}
	}
	r, ok := e.shortcutRunners[sessionID]
	if !ok {
		r = &sessionShortcutRunner{}
		e.shortcutRunners[sessionID] = r
	}
	return r
}

func (e *Engine) cancelShortcutRun(sessionID string) {
	e.shortcutMu.Lock()
	r := e.shortcutRunners[sessionID]
	delete(e.shortcutRunners, sessionID)
	e.shortcutMu.Unlock()
	if r != nil {
		r.cancelAndWait()
	}
}

func (e *Engine) cancelAllShortcutRuns() {
	e.shortcutMu.Lock()
	runners := make([]*sessionShortcutRunner, 0, len(e.shortcutRunners))
	for _, r := range e.shortcutRunners {
		runners = append(runners, r)
	}
	clear(e.shortcutRunners)
	e.shortcutMu.Unlock()
	for _, r := range runners {
		r.cancelAndWait()
	}
}

func (e *Engine) runShortcut(sessionID, shortcutID string, execute bool) error {
	store, sshMgr, err := e.unlockedDeps()
	if err != nil {
		return err
	}
	var command string
	var isRaw bool
	if strings.HasPrefix(shortcutID, "raw:") {
		command = strings.TrimPrefix(shortcutID, "raw:")
		isRaw = true
	} else {
		target, ok := store.GetShortcut(shortcutID)
		if !ok {
			return errors.New("快捷命令不存在")
		}
		command = target.Command
	}
	stopCh := sshMgr.SessionStopCh(sessionID)
	if stopCh == nil {
		return errors.New("会话不存在或已断开")
	}
	runner := e.getShortcutRunner(sessionID)
	if err := runner.run(
		e.bgContext().Done(),
		stopCh,
		command,
		execute,
		func(data string) error { return sshMgr.WriteInput(sessionID, data) },
	); err != nil {
		return err
	}
	if !isRaw {
		store.IncrementShortcutUse(shortcutID)
	}
	return nil
}
