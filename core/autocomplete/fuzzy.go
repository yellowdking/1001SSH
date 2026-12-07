package autocomplete

import (
	"strings"
	"unicode/utf8"

	"github.com/yellowdking/GravitySSH/core/models"
)

type fuzzyAliasSpec struct {
	Abbr        string
	Token       string
	Desc        string
	Category    string
	AppendSpace bool
}

var builtinFuzzyAliases = []fuzzyAliasSpec{
	{Abbr: "dcu", Token: "docker compose up -d", Desc: "后台启动编排", Category: "容器", AppendSpace: false},
	{Abbr: "dcl", Token: "docker compose logs -f --tail 100", Desc: "编排实时日志", Category: "容器", AppendSpace: false},
	{Abbr: "dcd", Token: "docker compose down", Desc: "停止编排", Category: "容器", AppendSpace: false},
	{Abbr: "dcp", Token: "docker compose pull", Desc: "拉取编排镜像", Category: "容器", AppendSpace: false},
	{Abbr: "dcr", Token: "docker compose restart", Desc: "重启编排", Category: "容器", AppendSpace: false},
	{Abbr: "dcps", Token: "docker compose ps", Desc: "编排状态", Category: "容器", AppendSpace: false},
	{Abbr: "dps", Token: "docker ps -a", Desc: "全部容器", Category: "容器", AppendSpace: false},
	{Abbr: "dimg", Token: "docker images", Desc: "镜像列表", Category: "容器", AppendSpace: false},
	{Abbr: "dex", Token: "docker exec -it", Desc: "进入容器", Category: "容器", AppendSpace: true},
	{Abbr: "dlog", Token: "docker logs -f --tail 100", Desc: "容器日志", Category: "容器", AppendSpace: true},
	{Abbr: "sysr", Token: "systemctl restart", Desc: "重启服务", Category: "服务", AppendSpace: true},
	{Abbr: "syss", Token: "systemctl status", Desc: "服务状态", Category: "服务", AppendSpace: true},
	{Abbr: "sysd", Token: "systemctl daemon-reload", Desc: "重载服务配置", Category: "服务", AppendSpace: false},
	{Abbr: "syse", Token: "systemctl enable --now", Desc: "开机自启", Category: "服务", AppendSpace: true},
	{Abbr: "jxe", Token: "journalctl -xeu", Desc: "服务错误日志", Category: "日志", AppendSpace: true},
	{Abbr: "jfu", Token: "journalctl -fu", Desc: "跟踪服务日志", Category: "日志", AppendSpace: true},
	{Abbr: "gst", Token: "git status", Desc: "仓库状态", Category: "Git", AppendSpace: false},
	{Abbr: "gco", Token: "git checkout", Desc: "切换分支", Category: "Git", AppendSpace: true},
	{Abbr: "gpl", Token: "git pull --rebase", Desc: "变基拉取", Category: "Git", AppendSpace: false},
	{Abbr: "glg", Token: "git log --oneline -20", Desc: "提交日志", Category: "Git", AppendSpace: false},
	{Abbr: "ngrel", Token: "nginx -s reload", Desc: "平滑重载", Category: "Nginx", AppendSpace: false},
	{Abbr: "ngt", Token: "nginx -t", Desc: "校验语法", Category: "Nginx", AppendSpace: false},
	{Abbr: "kgp", Token: "kubectl get pods -A", Desc: "全部Pod", Category: "K8s", AppendSpace: false},
	{Abbr: "tma", Token: "tmux attach -t", Desc: "接入会话", Category: "终端", AppendSpace: true},
	{Abbr: "sfa", Token: "setip fw add", Desc: "添加区域规则", Category: "区域限制", AppendSpace: true},
	{Abbr: "sfl", Token: "setip fw list", Desc: "区域规则列表", Category: "区域限制", AppendSpace: false},
	{Abbr: "sst", Token: "setip status", Desc: "区域限制状态", Category: "区域限制", AppendSpace: false},
}

// suggestFuzzyRootCandidates matches 3+ char single-word abbreviations (e.g. dcu, sysr, ngrel, gst)
// and boundary-anchored multi-word initialisms against compound commands when no literal prefix collides.
func suggestFuzzyRootCandidates(tokPrefix, cur string, sig FolderSignals) []models.CompletionItem {
	lo := strings.ToLower(strings.TrimSpace(cur))
	qLen := utf8.RuneCountInString(lo)
	if qLen < 3 || strings.ContainsAny(lo, " \t/.-$") {
		return nil
	}

	out := make([]models.CompletionItem, 0, 8)
	seen := make(map[string]bool, 8)

	// 1. Curated high-signal ops abbreviations (dcu, dcl, dcd, dps, sysr, syss, jxe, gst, gco, ngrel, ...)
	for _, a := range builtinFuzzyAliases {
		if a.Abbr == lo {
			ins := tokPrefix + a.Token
			if a.AppendSpace {
				ins += " "
			}
			sc := 590
			if bonus := fuzzyFolderBonus(a.Token, sig); bonus > 0 {
				sc = min(595, sc+bonus)
			}
			out = append(out, mkItem(a.Token, a.Desc, a.Category, "builtin", ins, sc))
			seen[strings.ToLower(a.Token)] = true
		} else if strings.HasPrefix(a.Abbr, lo) {
			ins := tokPrefix + a.Token
			if a.AppendSpace {
				ins += " "
			}
			sc := max(545, 575-(len(a.Abbr)-len(lo))*8)
			out = append(out, mkItem(a.Token, a.Desc, a.Category, "builtin", ins, sc))
			seen[strings.ToLower(a.Token)] = true
		}
	}

	// 2. General multi-word boundary subsequence matching across compoundRootL1
	for _, spec := range compoundRootL1 {
		loTok := strings.ToLower(spec.Token)
		if seen[loTok] || strings.HasPrefix(loTok, lo) {
			continue
		}
		if sc, ok := matchMultiWordSubsequence(lo, loTok); ok {
			ins := specInsert(tokPrefix, spec)
			finalScore := min(585, max(520, sc+fuzzyFolderBonus(loTok, sig)))
			out = append(out, mkItem(spec.Token, spec.Desc, "命令", "builtin", ins, finalScore))
			seen[loTok] = true
		}
	}

	return out
}

func fuzzyFolderBonus(token string, sig FolderSignals) int {
	lo := strings.ToLower(token)
	switch {
	case strings.HasPrefix(lo, "docker compose") && sig&HasCompose != 0:
		return 15
	case strings.HasPrefix(lo, "git ") && sig&HasGit != 0:
		return 15
	case strings.HasPrefix(lo, "nginx ") && sig&HasNginx != 0:
		return 15
	}
	return 0
}

// matchMultiWordSubsequence matches query against multi-token command boundaries
// (e.g. "dcu" -> "docker compose up -d", "sysr" -> "systemctl restart").
// Requires query[0] == target[0] and at least one matched character landing on a word boundary after space/hyphen.
func matchMultiWordSubsequence(query, target string) (int, bool) {
	if len(query) < 3 || len(target) == 0 || query[0] != target[0] {
		return 0, false
	}
	words := strings.Fields(target)
	if len(words) < 2 {
		return 0, false
	}

	// Fast check: exact initialism of first N words (ignoring leading '-' on flags)
	var initials strings.Builder
	for _, w := range words {
		clean := strings.TrimLeft(w, "-")
		if len(clean) > 0 {
			initials.WriteByte(clean[0])
		}
	}
	initStr := initials.String()
	if strings.HasPrefix(initStr, query) {
		return 580 - min(25, (len(initStr)-len(query))*5), true
	}

	// Greedy word-prefix subsequence: each character in query either continues the current word's prefix
	// or jumps to the start of a subsequent word (e.g. "sysr" -> "sys" in "systemctl" + "r" in "restart",
	// "ngrel" -> "ng" in "nginx" + "rel" in "reload").
	if matchWordPrefixChain(query, words, 0, 0, false) {
		return 560, true
	}
	return 0, false
}

func matchWordPrefixChain(q string, words []string, qIdx, wIdx int, crossedWord bool) bool {
	if qIdx == len(q) {
		return crossedWord
	}
	if wIdx >= len(words) {
		return false
	}
	w := strings.TrimLeft(words[wIdx], "-")
	if w == "" {
		return matchWordPrefixChain(q, words, qIdx, wIdx+1, crossedWord)
	}
	// Try matching 1..k prefix characters of words[wIdx]
	maxTake := min(len(w), len(q)-qIdx)
	for take := maxTake; take >= 1; take-- {
		if w[:take] == q[qIdx:qIdx+take] {
			nextCrossed := crossedWord || wIdx > 0
			if qIdx+take == len(q) {
				if nextCrossed {
					return true
				}
			} else {
				for nextW := wIdx + 1; nextW < len(words); nextW++ {
					if matchWordPrefixChain(q, words, qIdx+take, nextW, true) {
						return true
					}
				}
			}
		}
	}
	return false
}
