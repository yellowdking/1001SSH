package autocomplete

import (
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/yellowdking/GravitySSH/core/models"
)

type SuggestRequest struct {
	Input, CWD, HomeDir, ServerID string
	Parsed                        *ParsedLine
	CWDEntries, TargetEntries     []models.SFTPFileEntry
	ContainerNames                []string
	Env                           models.SessionAutocompleteEnv
	Shortcuts                     []models.CommandShortcut
	ServerHosts                   []string
	History                       []models.CommandRecord
	IncludeHistory                bool
	Limit                         int
}

var rootDescByCmd = func() map[string]string {
	m := make(map[string]string, len(RootCommandList))
	for _, s := range RootCommandList {
		m[strings.ToLower(s.Token)] = s.Desc
	}
	return m
}()

func mkItem(cmd, desc, cat, src, ins string, score int) models.CompletionItem {
	return models.CompletionItem{Command: cmd, Description: desc, Category: cat, Source: src, InsertText: ins, Score: score}
}

func isHistorySource(src string) bool {
	return src == "history" || src == "history_local"
}

func sortHistoryItems(out []models.CompletionItem, limit int) []models.CompletionItem {
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Command < out[j].Command
	})
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

// sortTopItems ranks candidates by Score descending while enforcing Source Diversity
// so history + history_local items occupy at most maxHist slots when >= 3 smart completions exist
// (maxHist = 1 when limit <= 5; maxHist = 2 when limit > 5). Only if fewer than 3 smart completions
// exist can history fill the extra slots.
func sortTopItems(out []models.CompletionItem, limit int) []models.CompletionItem {
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Command < out[j].Command
	})
	if limit <= 0 {
		limit = 8
	}

	nonHistCount := 0
	for _, it := range out {
		if !isHistorySource(it.Source) {
			nonHistCount++
		}
	}
	if nonHistCount < 3 {
		if len(out) > limit {
			return out[:limit]
		}
		return out
	}

	maxHist := 2
	if limit <= 5 {
		maxHist = 1
	}

	selected := make([]models.CompletionItem, 0, min(limit, len(out)))
	histUsed := 0
	for _, it := range out {
		if len(selected) >= limit {
			break
		}
		if isHistorySource(it.Source) {
			if histUsed < maxHist {
				selected = append(selected, it)
				histUsed++
			}
			continue
		}
		selected = append(selected, it)
	}
	return selected
}

func specInsert(prefix string, s SubcmdSpec) string {
	if s.AppendSpace {
		return prefix + s.Token + " "
	}
	return prefix + s.Token
}

func candidateDedupKey(it models.CompletionItem) string {
	if it.Source == "file" || it.Source == "dir" {
		return "fs:" + it.InsertText
	}
	return strings.ToLower(strings.TrimSpace(normWS(it.InsertText)))
}

func SuggestWithContext(req SuggestRequest) []models.CompletionItem {
	if strings.TrimSpace(req.Input) == "" {
		return nil
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 8
	}
	var p ParsedLine
	if req.Parsed != nil {
		p = *req.Parsed
	} else {
		p = ParseLine(req.Input, req.CWD, req.HomeDir)
	}

	byKey := make(map[string]models.CompletionItem, limit*4)
	add := func(it models.CompletionItem) {
		k := candidateDedupKey(it)
		if k == "" {
			return
		}
		if prev, ok := byKey[k]; ok {
			// History Deduplication Guard: if a history candidate matches an existing smart candidate,
			// NEVER overwrite the smart candidate with "history_local" / "history"; boost the smart candidate +25 instead!
			if isHistorySource(it.Source) && !isHistorySource(prev.Source) {
				prev.Score = min(985, prev.Score+25)
				byKey[k] = prev
				return
			}
			// Conversely, if smart candidate arrives after history (shouldn't happen due to stage order, but safe):
			if !isHistorySource(it.Source) && isHistorySource(prev.Source) {
				it.Score = min(985, it.Score+25)
				byKey[k] = it
				return
			}
			if it.Score > prev.Score {
				byKey[k] = it
			}
			return
		}
		byKey[k] = it
	}

	sig := ScanFolderSignals(req.CWDEntries, req.CWD)

	// Stage 0: Pipe / Chain next-stage suggestions right after `|`, `|&`, `&&`, or `||` (works even when p.ActiveSeg is empty!)
	pipeStageItems := suggestPipeStageCandidates(p, req.Input, sig)
	for _, it := range pipeStageItems {
		add(it)
	}

	if len(p.Tokens) == 0 && strings.TrimSpace(p.ActiveSeg) == "" {
		if len(byKey) == 0 {
			return nil
		}
		out := make([]models.CompletionItem, 0, len(byKey))
		for _, it := range byKey {
			out = append(out, it)
		}
		return sortTopItems(out, limit)
	}

	cur := p.CurTok.Unquoted
	isFlag := len(p.Effective) >= 2 && !p.EndsWithSpace &&
		(strings.HasPrefix(cur, "-") || (strings.HasPrefix(cur, "+") && cmdBase(p.Effective[0]) == "chmod")) &&
		!strings.Contains(cur, "/")
	isFirst := len(p.Effective) == 1 && !p.EndsWithSpace

	// Stage 1a: $ENV variable expansion (`$PA`, `${HO`, `echo $PA`, `export FOO=$PA`) -> Tier 1 (780..880)
	envVarHits := 0
	for _, it := range suggestEnvVarCandidates(p, req.Input, req.Env.EnvVars) {
		add(it)
		envVarHits++
	}

	// Stage 1b: Files & ~ -> ~/ expansion -> Tier 1 (740..960, ~/ = 900)
	fileHits := 0
	if p.PathActive && !isFlag && envVarHits == 0 {
		if !p.EndsWithSpace && cur == "~" && p.CurTok.Raw == "~" && len(p.Effective) >= 2 {
			add(mkItem("~/", "主目录", "目录", "dir", p.TokPrefix+"~/", 900))
			fileHits++
		} else {
			cwd := req.CWD
			if cwd == "" {
				cwd = "/"
			}
			entries := req.TargetEntries
			if len(entries) == 0 && path.Clean(p.TargetDir) == path.Clean(cwd) {
				entries = req.CWDEntries
			}
			for _, it := range suggestFileCandidates(p, req.Input, entries) {
				add(it)
				fileHits++
			}
		}
	}

	// Stage 1c: Live Semantic Arguments (containers, images, compose services, systemd services,
	// git branches, tmux sessions, listening ports, setip 34-province regions, processes, SSH hosts) -> Tier 1 (770..920)
	semanticHits := 0
	if !isFlag && envVarHits == 0 {
		for _, it := range suggestSemanticArgCandidates(req, p) {
			add(it)
			semanticHits++
		}
	}

	// Stage 2a: Flags -> Tier 2 (620..710)
	if isFlag {
		for i, s := range MatchFlags(p.Effective, cur) {
			add(mkItem(s.Token, s.Desc, "参数", "flag", specInsert(p.TokPrefix, s), min(710, max(620, 710-i*6))))
		}
	}

	// Stage 2b: Subcommands -> Tier 2 (610..730 + FolderSubcmdBoost)
	if !isFlag && fileHits == 0 && envVarHits == 0 && !strings.Contains(cur, "/") && (len(p.Effective) >= 2 || (len(p.Effective) == 1 && p.EndsWithSpace)) {
		cmdPath := NormalizedCmdPath(p.Effective, p.EndsWithSpace)
		cat := rootDescByCmd[cmdBase(p.Effective[0])]
		if cat == "" {
			cat = "命令"
		}
		for i, s := range matchSubcommandsForPath(cmdPath, p.Effective, p.EndsWithSpace) {
			boost := FolderSubcmdBoost(cmdPath, s.Token, sig)
			sc := min(740, max(610, 700-i*5+boost))
			add(mkItem(s.Token, s.Desc, cat, "subcmd", specInsert(p.TokPrefix, s), sc))
		}
	}

	// Stage 2c & Stage 3: 1st-token Smart Commands (Shortcuts, Folder-Context, RootCommandList, compoundRootL1, Remote $PATH bins, Fuzzy)
	if isFirst && !p.PathActive && envVarHits == 0 && cur != "" {
		loCur := strings.ToLower(cur)
		qRunes := utf8.RuneCountInString(loCur)

		// User Shortcuts -> Tier 2 (630..700, Source: "shortcut", Category: "快捷")
		if len(req.Shortcuts) > 0 {
			for _, it := range suggestShortcutCandidates(p, req.Input, loCur, req.Shortcuts) {
				add(it)
			}
		}

		// Folder-Context smart commands -> Tier 2 (640..720, matching from 1+ char when folder signal matches!)
		for i, s := range FolderRootSuggestions(cur, sig) {
			add(mkItem(s.Token, s.Desc, "目录上下文", "builtin", specInsert(p.TokPrefix, s), min(720, max(640, 720-i*12))))
		}

		// RootCommandList -> Tier 3 (545..630 + rootFolderBonus)
		rank := 0
		for _, s := range RootCommandList {
			loTok := strings.ToLower(s.Token)
			if !strings.HasPrefix(loTok, loCur) || (loTok == loCur && !s.AppendSpace) {
				continue
			}
			sc := 615 - rank*4 + rootFolderBonus(loTok, sig)
			if loTok == loCur {
				sc += 15
			}
			add(mkItem(s.Token, s.Desc, "命令", "builtin", specInsert(p.TokPrefix, s), min(645, max(545, sc))))
			rank++
		}

		// compoundRootL1 -> Tier 3 (525..605): 2+ chars generally, or 1+ char when folder signal matches!
		cRank := 0
		for _, s := range compoundRootL1 {
			loTok := strings.ToLower(s.Token)
			if !strings.HasPrefix(loTok, loCur) || (loTok == loCur && !s.AppendSpace) {
				continue
			}
			folderMatched := compoundMatchesFolderSignal(loTok, sig)
			if qRunes < 2 && !folderMatched {
				continue
			}
			excess := min(45, max(0, utf8.RuneCountInString(loTok)-qRunes))
			base := 595
			if folderMatched {
				base = 605
			}
			sc := min(605, max(525, base-excess-cRank))
			add(mkItem(s.Token, s.Desc, "命令", "builtin", specInsert(p.TokPrefix, s), sc))
			cRank++
		}

		// Remote $PATH binaries not already in RootCommandList -> Tier 3 (515..575)
		if len(req.Env.PathBins) > 0 {
			bRank := 0
			for _, rawBin := range req.Env.PathBins {
				bin := strings.TrimSpace(rawBin)
				if bin == "" {
					continue
				}
				loBin := strings.ToLower(bin)
				if _, inRoot := rootDescByCmd[loBin]; inRoot {
					continue
				}
				if !strings.HasPrefix(loBin, loCur) || loBin == loCur {
					continue
				}
				ins := p.TokPrefix + bin + " "
				if ins == req.Input {
					continue
				}
				excess := min(30, max(0, utf8.RuneCountInString(loBin)-qRunes))
				sc := min(575, max(515, 575-excess-bRank*2))
				add(mkItem(bin, "服务器已装命令", "远端命令", "builtin", ins, sc))
				bRank++
				if bRank >= 20 {
					break
				}
			}
		}

		// Multi-token abbreviation & subsequence fuzzy matches (`dcu`, `sysr`, `jxe`, `gst`, `gco`, `ngrel`) -> Tier 3 (520..595)
		if qRunes >= 3 {
			for _, it := range suggestFuzzyRootCandidates(p.TokPrefix, cur, sig) {
				add(it)
			}
		}
	}

	// Stage 4: History -> Tier 4 (`history_local`: 420..510, `history`: 360..430)
	if req.IncludeHistory && len(req.History) > 0 {
		for _, it := range rankHistoryCandidates(p, req.Input, req.ServerID, req.History, limit) {
			add(it)
		}
	}

	_ = semanticHits
	out := make([]models.CompletionItem, 0, len(byKey))
	for _, it := range byKey {
		out = append(out, it)
	}
	return sortTopItems(out, limit)
}

func suggestShortcutCandidates(p ParsedLine, input, loCur string, shortcuts []models.CommandShortcut) []models.CompletionItem {
	if len(shortcuts) == 0 || loCur == "" {
		return nil
	}
	out := make([]models.CompletionItem, 0, 8)
	rank := 0
	for _, sc := range shortcuts {
		cmd := strings.TrimSpace(sc.Command)
		if cmd == "" || strings.ContainsAny(cmd, "\r\n") {
			continue
		}
		loCmd := strings.ToLower(cmd)
		loName := strings.ToLower(strings.TrimSpace(sc.Name))
		matchCmd := strings.HasPrefix(loCmd, loCur)
		matchName := utf8.RuneCountInString(loCur) >= 2 && loName != "" && strings.HasPrefix(loName, loCur)
		if !matchCmd && !matchName {
			continue
		}
		ins := p.TokPrefix + cmd
		if strings.EqualFold(strings.TrimSpace(ins), strings.TrimSpace(input)) {
			continue
		}
		desc := strings.TrimSpace(sc.Description)
		if desc == "" {
			desc = strings.TrimSpace(sc.Name)
		}
		if desc == "" {
			desc = "快捷命令"
		}
		score := 675 - rank*6
		if sc.Pinned {
			score += 15
		}
		if sc.UseCount > 0 {
			score += min(10, sc.UseCount)
		}
		score = min(700, max(630, score))
		out = append(out, mkItem(cmd, desc, "快捷", "shortcut", ins, score))
		rank++
		if rank >= 10 {
			break
		}
	}
	return out
}

func compoundMatchesFolderSignal(loTok string, sig FolderSignals) bool {
	if sig == 0 {
		return false
	}
	return (strings.HasPrefix(loTok, "docker compose") && sig&HasCompose != 0) ||
		(strings.HasPrefix(loTok, "docker ") && sig&HasDockerfile != 0) ||
		(strings.HasPrefix(loTok, "git ") && sig&HasGit != 0) ||
		(strings.HasPrefix(loTok, "pm2 ") && sig&HasNode != 0) ||
		(strings.HasPrefix(loTok, "nginx ") && sig&HasNginx != 0)
}

func rootFolderBonus(c string, s FolderSignals) int {
	if ((c == "docker" || c == "podman") && s&(HasCompose|HasDockerfile) != 0) || (c == "git" && s&HasGit != 0) ||
		((c == "npm" || c == "node" || c == "pm2") && s&HasNode != 0) ||
		(c == "make" && s&HasMake != 0) || (c == "go" && s&HasGo != 0) || (c == "nginx" && s&HasNginx != 0) {
		return 30
	}
	return 0
}
