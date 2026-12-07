package autocomplete

import (
	"fmt"
	"strings"

	"github.com/yellowdking/GravitySSH/core/models"
)

type setipRegionEntry struct {
	Short string
	Name  string
	Code  string
}

// Exact 34 provinces + china + cn matching yellowdking/setip
var setipRegionCatalog = []setipRegionEntry{
	{Short: "china", Name: "全国除港澳台", Code: "china"},
	{Short: "cn", Name: "全国", Code: "cn"},
	{Short: "bj", Name: "北京", Code: "110000"},
	{Short: "tj", Name: "天津", Code: "120000"},
	{Short: "he", Name: "河北", Code: "130000"},
	{Short: "sx", Name: "山西", Code: "140000"},
	{Short: "nm", Name: "内蒙古", Code: "150000"},
	{Short: "ln", Name: "辽宁", Code: "210000"},
	{Short: "jl", Name: "吉林", Code: "220000"},
	{Short: "hl", Name: "黑龙江", Code: "230000"},
	{Short: "sh", Name: "上海", Code: "310000"},
	{Short: "js", Name: "江苏", Code: "320000"},
	{Short: "zj", Name: "浙江", Code: "330000"},
	{Short: "ah", Name: "安徽", Code: "340000"},
	{Short: "fj", Name: "福建", Code: "350000"},
	{Short: "jx", Name: "江西", Code: "360000"},
	{Short: "sd", Name: "山东", Code: "370000"},
	{Short: "ha", Name: "河南", Code: "410000"},
	{Short: "hb", Name: "湖北", Code: "420000"},
	{Short: "hn", Name: "湖南", Code: "430000"},
	{Short: "gd", Name: "广东", Code: "440000"},
	{Short: "gx", Name: "广西", Code: "450000"},
	{Short: "hi", Name: "海南", Code: "460000"},
	{Short: "cq", Name: "重庆", Code: "500000"},
	{Short: "sc", Name: "四川", Code: "510000"},
	{Short: "gz", Name: "贵州", Code: "520000"},
	{Short: "yn", Name: "云南", Code: "530000"},
	{Short: "xz", Name: "西藏", Code: "540000"},
	{Short: "sn", Name: "陕西", Code: "610000"},
	{Short: "gs", Name: "甘肃", Code: "620000"},
	{Short: "qh", Name: "青海", Code: "630000"},
	{Short: "nx", Name: "宁夏", Code: "640000"},
	{Short: "xj", Name: "新疆", Code: "650000"},
	{Short: "tw", Name: "台湾", Code: "710000"},
	{Short: "hk", Name: "香港", Code: "810000"},
	{Short: "mo", Name: "澳门", Code: "820000"},
}

var defaultCommonEnvVars = []string{
	"PATH", "HOME", "USER", "SHELL", "PWD", "LANG", "LC_ALL",
	"TERM", "EDITOR", "TMPDIR", "SSH_CONNECTION", "SSH_CLIENT",
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
	"DOCKER_HOST", "KUBECONFIG", "GOPATH", "GOROOT", "NODE_ENV",
}

var defaultCommonServices = []string{
	"nginx", "docker", "sshd", "ssh", "caddy", "redis", "postgresql",
	"mysql", "mariadb", "fail2ban", "tailscaled", "cron", "ufw", "containerd",
}

var defaultCommonPorts = []struct {
	port, desc string
}{
	{"443", "HTTPS"},
	{"80", "HTTP"},
	{"22", "SSH"},
	{"8080", "HTTP代理/Web"},
	{"8443", "HTTPS备用"},
	{"3306", "MySQL"},
	{"5432", "PostgreSQL"},
	{"6379", "Redis"},
}

var pipeNextStageSpecs = parseSpecs(
	"grep :过滤匹配文本;grep -i :忽略大小写过滤;awk '{print $1}':提取第1列;head -n 20:前20行;tail -n 50:末尾50行;less:分页浏览;wc -l:统计行数;sort -u:排序去重;jq .:格式化JSON;xargs :传递参数;tee :分流写入文件",
)

// suggestEnvVarCandidates completes $VAR and ${VAR} anywhere in the active token (e.g. `echo $PA`, `export PATH=$HO`, `$PA`).
func suggestEnvVarCandidates(p ParsedLine, input string, liveVars []string) []models.CompletionItem {
	raw := p.CurTok.Raw
	if p.EndsWithSpace || raw == "" || p.CurTok.Quote == '\'' {
		return nil
	}
	dollarIdx := strings.LastIndexByte(raw, '$')
	if dollarIdx < 0 {
		return nil
	}
	// Do not trigger if escaped `\$`
	if dollarIdx > 0 && raw[dollarIdx-1] == '\\' {
		return nil
	}
	after := raw[dollarIdx+1:]
	braced := false
	if strings.HasPrefix(after, "{") {
		braced = true
		after = after[1:]
	}
	// If user already closed brace or crossed '/', let path completion handle `$HOME/...`
	if strings.ContainsAny(after, "}/:") {
		return nil
	}
	for i := 0; i < len(after); i++ {
		if i == 0 && !isVarStart(after[i]) {
			return nil
		}
		if i > 0 && !isVarCont(after[i]) {
			return nil
		}
	}

	prefixBeforeDollar := p.TokPrefix + raw[:dollarIdx]
	loPref := strings.ToLower(after)

	seen := make(map[string]bool, len(liveVars)+len(defaultCommonEnvVars))
	merged := make([]struct {
		key  string
		live bool
	}, 0, len(liveVars)+len(defaultCommonEnvVars))
	for _, k := range liveVars {
		k = strings.TrimSpace(k)
		if isEnvVarKeyLocal(k) && !seen[k] {
			seen[k] = true
			merged = append(merged, struct {
				key  string
				live bool
			}{k, true})
		}
	}
	for _, k := range defaultCommonEnvVars {
		if !seen[k] {
			seen[k] = true
			merged = append(merged, struct {
				key  string
				live bool
			}{k, false})
		}
	}

	out := make([]models.CompletionItem, 0, 12)
	rank := 0
	for _, item := range merged {
		if loPref != "" && !strings.HasPrefix(strings.ToLower(item.key), loPref) {
			continue
		}
		disp := "$" + item.key
		if braced {
			disp = "${" + item.key + "}"
		}
		ins := prefixBeforeDollar + disp
		if p.CurTok.Quote == '"' && !strings.HasSuffix(raw, `"`) {
			// Leave unclosed double quote open for user continuation
		}
		if ins == input {
			continue
		}
		baseScore := 880
		desc := "当前会话变量"
		if !item.live {
			baseScore = 835
			desc = "环境变量"
		}
		sc := max(780, baseScore-rank*5)
		out = append(out, mkItem(disp, desc, "变量", "subcmd", ins, sc))
		rank++
		if rank >= 24 {
			break
		}
	}
	return out
}

func isEnvVarKeyLocal(s string) bool {
	if s == "" || len(s) > 128 || !isVarStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isVarCont(s[i]) {
			return false
		}
	}
	return true
}

var chainNextStageSpecs = parseSpecs(
	"docker compose up -d:后台启动编排;docker compose logs -f --tail 100:编排实时日志;systemctl status :服务状态;systemctl daemon-reload:重载服务配置;git status:仓库状态;ls -la:查看目录列表;echo ok:输出成功标记",
)

// suggestPipeStageCandidates suggests common pipeline filter commands right after `|` or `|&`,
// or next-stage chained commands right after `&&` or `||`, when the active segment is empty or 1st token.
func suggestPipeStageCandidates(p ParsedLine, input string, sig FolderSignals) []models.CompletionItem {
	segTrim := strings.TrimRight(p.SegPrefix, " \t")
	isPipe := (strings.HasSuffix(segTrim, "|") && !strings.HasSuffix(segTrim, "||")) || strings.HasSuffix(segTrim, "|&")
	isChain := strings.HasSuffix(segTrim, "&&") || strings.HasSuffix(segTrim, "||")
	if !isPipe && !isChain {
		return nil
	}
	if len(p.Effective) > 1 || (len(p.Effective) == 1 && p.EndsWithSpace) {
		return nil
	}
	cur := strings.ToLower(strings.TrimSpace(p.CurTok.Unquoted))
	// For `&&` / `||`, only suggest stage defaults when active segment is empty (once user types chars, regular 1st-token smart completion takes over!)
	if isChain && cur != "" {
		return nil
	}
	prefix := p.TokPrefix
	if prefix == "" {
		prefix = p.SegPrefix
	}
	if len(p.Tokens) == 0 && prefix != "" && prefix[len(prefix)-1] != ' ' && prefix[len(prefix)-1] != '\t' {
		prefix += " "
	}

	specs := pipeNextStageSpecs
	cat := "管道"
	if isChain {
		specs = chainNextStageSpecs
		cat = "链式"
		if sig&HasCompose != 0 {
			// Compose commands already lead chainNextStageSpecs
		}
	}

	out := make([]models.CompletionItem, 0, len(specs))
	for i, s := range specs {
		loTok := strings.ToLower(s.Token)
		if cur != "" && (!strings.HasPrefix(loTok, cur) || (loTok == cur && !s.AppendSpace)) {
			continue
		}
		ins := specInsert(prefix, s)
		if ins == input {
			continue
		}
		sc := min(700, max(620, 700-i*7))
		out = append(out, mkItem(s.Token, s.Desc, cat, "builtin", ins, sc))
	}
	return out
}

// suggestSemanticArgCandidates produces Tier-1 (770..920) context-aware live arguments
// for Docker/Podman containers, images, Compose services, systemd/journalctl services,
// Git branches, tmux sessions, UFW/firewall-cmd/setip ports & 34-province regions,
// processes, and SSH/SCP hosts.
func suggestSemanticArgCandidates(req SuggestRequest, p ParsedLine) []models.CompletionItem {
	if len(p.Effective) == 0 || (len(p.Effective) == 1 && !p.EndsWithSpace) {
		return nil
	}
	pre := p.Effective
	cur := ""
	if !p.EndsWithSpace {
		pre = p.Effective[:len(p.Effective)-1]
		cur = p.CurTok.Unquoted
	}
	if len(pre) == 0 {
		return nil
	}
	// Do not trigger semantic args when user is typing a flag (unless flag value slot)
	if !p.EndsWithSpace && strings.HasPrefix(cur, "-") {
		return nil
	}

	nf := collectNonFlags(pre)
	if len(nf) == 0 {
		return nil
	}
	lastFlag := ""
	if strings.HasPrefix(pre[len(pre)-1], "-") {
		lastFlag = pre[len(pre)-1]
	}

	// Merge legacy ContainerNames + Env.Containers
	containers := mergeContainerHints(req.Env.Containers, req.ContainerNames)

	// 1. Flag-triggered semantic slots
	if lastFlag != "" {
		switch {
		case (nf[0] == "journalctl") && (lastFlag == "-u" || lastFlag == "--unit" || lastFlag == "-xeu" || lastFlag == "-fu"):
			return rankServiceCandidates(p, req.Input, cur, req.Env.Services, false)
		case nf[0] == "tmux" && lastFlag == "-t":
			return rankSimpleSemanticList(p, req.Input, cur, req.Env.TmuxSessions, "会话", "tmux会话", 890, 820, false, nil)
		case nf[0] == "setip" && len(nf) >= 2 && nf[1] == "pf" && (lastFlag == "--geoip" || lastFlag == "--with-geoip"):
			return suggestSetipRegions(p, req.Input, cur, false)
		case nf[0] == "setip" && len(nf) >= 2 && nf[1] == "pf" && lastFlag == "--proto":
			return rankSimpleSemanticList(p, req.Input, cur, []string{"tcp", "udp", "both"}, "协议", "转发协议", 870, 830, true, nil)
		}
		// Any other value-consuming flag shouldn't fall through to positional semantic slots
		if isValueFlagForNonFlags(nf, lastFlag) {
			return nil
		}
	}
	// Handle attached/clustered journalctl unit flags like `journalctl -xeu ` or `journalctl -fu `
	if nf[0] == "journalctl" && (lastFlag == "-xeu" || lastFlag == "-fu" || lastFlag == "-eu" || lastFlag == "-uf") {
		return rankServiceCandidates(p, req.Input, cur, req.Env.Services, false)
	}

	c0 := nf[0]

	// 2. Docker / Podman Compose services (`docker compose logs <svc>`, `docker compose restart <svc>`, `docker compose exec <svc> `)
	if len(nf) >= 3 {
		p3 := nf[0] + " " + nf[1] + " " + nf[2]
		if dockerComposeServiceCmdPaths[p3] {
			if (p3 == "docker compose exec" || p3 == "podman compose exec") && len(nf) > 3 {
				return rankSimpleSemanticList(p, req.Input, cur, []string{"sh", "bash", "/bin/sh"}, "容器Shell", "终端", 860, 820, false, nil)
			}
			used := usedSet(nf[3:])
			appendSp := p3 == "docker compose exec" || p3 == "podman compose exec"
			return rankSimpleSemanticList(p, req.Input, cur, req.Env.ComposeServices, "编排服务", "Compose", 920, 840, appendSp, used)
		}
	}

	// 3. Two-word command paths
	if len(nf) >= 2 {
		p2 := nf[0] + " " + nf[1]

		// Docker / Podman containers
		if dockerContainerCmdPaths[p2] {
			if (p2 == "docker exec" || p2 == "podman exec") && len(nf) > 2 {
				if len(nf) == 3 {
					return rankSimpleSemanticList(p, req.Input, cur, []string{"sh", "bash", "/bin/sh"}, "容器Shell", "终端", 860, 820, false, nil)
				}
				return nil
			}
			return rankContainerHints(p, req.Input, cur, p2, containers, usedSet(nf[2:]))
		}

		// Docker / Podman images (`docker rmi `, `docker run `, `docker tag `, `docker push `, `docker save `)
		if dockerImageCmdPaths[p2] {
			if (p2 == "docker run" || p2 == "podman run") && len(nf) > 2 {
				return nil
			}
			appendSp := p2 == "docker run" || p2 == "podman run" || p2 == "docker tag" || p2 == "podman tag"
			return rankSimpleSemanticList(p, req.Input, cur, req.Env.Images, "本地镜像", "镜像", 860, 780, appendSp, usedSet(nf[2:]))
		}

		// systemd services (`systemctl status `, `systemctl restart `, ...)
		if systemdServiceCmdPaths[p2] {
			return rankServiceCandidates(p, req.Input, cur, req.Env.Services, false, nf[2:]...)
		}

		// Git branches (`git checkout `, `git switch `, `git merge `, `git rebase `, `git branch -d `)
		if gitBranchCmdPaths[p2] {
			return rankSimpleSemanticList(p, req.Input, cur, req.Env.GitBranches, "Git分支", "分支", 900, 820, false, usedSet(nf[2:]))
		}

		// UFW ports (`ufw allow `, `ufw deny `, `ufw limit `, `ufw delete allow `)
		if c0 == "ufw" && (nf[1] == "allow" || nf[1] == "deny" || nf[1] == "limit" || (nf[1] == "delete" && len(nf) >= 3 && (nf[2] == "allow" || nf[2] == "deny"))) {
			return suggestPortCandidates(p, req.Input, cur, req.Env.ListenPorts, false, true)
		}

		// setip semantic slots
		if c0 == "setip" {
			return suggestSetipSemanticArgs(p, req.Input, nf, cur, req.Env.ListenPorts)
		}
	}

	// 4. `service <name> <action>`
	if c0 == "service" {
		if len(nf) == 1 {
			return rankServiceCandidates(p, req.Input, cur, req.Env.Services, true)
		}
		if len(nf) == 2 {
			return rankSimpleSemanticList(p, req.Input, cur, []string{"status", "restart", "reload", "start", "stop"}, "服务操作", "服务", 870, 820, false, nil)
		}
	}

	// 5. `pkill` / `killall` / `pgrep` -> live remote processes
	if c0 == "pkill" || c0 == "killall" || c0 == "pgrep" {
		return rankSimpleSemanticList(p, req.Input, cur, req.Env.Processes, "运行进程", "进程", 850, 780, false, usedSet(nf[1:]))
	}

	// 6. `ssh` / `scp` / `sftp` / `ping` / `traceroute` -> configured server hosts
	if (c0 == "ssh" || c0 == "scp" || c0 == "sftp" || c0 == "ping" || c0 == "traceroute") && len(req.ServerHosts) > 0 && !strings.Contains(cur, "/") {
		return suggestHostCandidates(p, req.Input, c0, cur, req.ServerHosts)
	}

	return nil
}

func mergeContainerHints(hints []models.ContainerHint, legacyNames []string) []models.ContainerHint {
	if len(hints) == 0 && len(legacyNames) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(hints)+len(legacyNames))
	out := make([]models.ContainerHint, 0, len(hints)+len(legacyNames))
	for _, h := range hints {
		n := strings.TrimSpace(h.Name)
		if n != "" && !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			out = append(out, models.ContainerHint{Name: n, State: h.State, Image: h.Image})
		}
	}
	for _, raw := range legacyNames {
		n := strings.TrimSpace(raw)
		if n != "" && !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			out = append(out, models.ContainerHint{Name: n})
		}
	}
	return out
}

func rankContainerHints(p ParsedLine, input, cur, cmdKey string, containers []models.ContainerHint, alreadyUsed map[string]bool) []models.CompletionItem {
	if len(containers) == 0 || strings.Contains(cur, "/") {
		return nil
	}
	loCur := strings.ToLower(cur)
	appendSp := cmdKey == "docker exec" || cmdKey == "podman exec"
	wantStoppedFirst := cmdKey == "docker start" || cmdKey == "podman start" || cmdKey == "docker rm" || cmdKey == "podman rm"
	wantRunningFirst := cmdKey == "docker exec" || cmdKey == "podman exec" || cmdKey == "docker stop" || cmdKey == "podman stop" || cmdKey == "docker kill" || cmdKey == "podman kill"

	out := make([]models.CompletionItem, 0, len(containers))
	for i, c := range containers {
		loName := strings.ToLower(c.Name)
		if alreadyUsed[loName] || (loCur != "" && !strings.HasPrefix(loName, loCur)) {
			continue
		}
		if loName == loCur && !appendSp {
			continue
		}
		ins := p.TokPrefix + c.Name
		if appendSp {
			ins += " "
		}
		if ins == input {
			continue
		}
		desc := "运行容器"
		stateBonus := 0
		st := strings.ToLower(c.State)
		switch {
		case st == "running":
			desc = "运行中"
			if wantRunningFirst {
				stateBonus = 20
			}
		case st != "":
			desc = st
			if wantStoppedFirst {
				stateBonus = 20
			} else if wantRunningFirst {
				stateBonus = -15
			}
		}
		if c.Image != "" {
			desc += " · " + c.Image
		}
		score := min(910, max(820, 895-i*5+stateBonus))
		out = append(out, mkItem(c.Name, desc, "容器", "subcmd", ins, score))
	}
	return out
}

func rankServiceCandidates(p ParsedLine, input, cur string, liveServices []string, appendSp bool, usedArgs ...string) []models.CompletionItem {
	if strings.Contains(cur, "/") {
		return nil
	}
	used := usedSet(usedArgs)
	seen := make(map[string]bool, len(liveServices)+len(defaultCommonServices))
	type svcEntry struct {
		name string
		live bool
	}
	list := make([]svcEntry, 0, len(liveServices)+len(defaultCommonServices))
	// Put high-value common services that actually exist on the server at the very top!
	liveSet := make(map[string]string, len(liveServices))
	for _, s := range liveServices {
		s = strings.TrimSuffix(strings.TrimSpace(s), ".service")
		if s != "" {
			liveSet[strings.ToLower(s)] = s
		}
	}
	for _, common := range defaultCommonServices {
		if actual, ok := liveSet[common]; ok && !seen[strings.ToLower(actual)] {
			seen[strings.ToLower(actual)] = true
			list = append(list, svcEntry{actual, true})
		}
	}
	for _, s := range liveServices {
		s = strings.TrimSuffix(strings.TrimSpace(s), ".service")
		lo := strings.ToLower(s)
		if s != "" && !seen[lo] {
			seen[lo] = true
			list = append(list, svcEntry{s, true})
		}
	}
	if len(list) == 0 {
		for _, s := range defaultCommonServices {
			list = append(list, svcEntry{s, false})
		}
	}

	loCur := strings.ToLower(strings.TrimSuffix(cur, ".service"))
	out := make([]models.CompletionItem, 0, 20)
	rank := 0
	for _, item := range list {
		lo := strings.ToLower(item.name)
		if used[lo] || used[lo+".service"] {
			continue
		}
		if loCur != "" && !strings.HasPrefix(lo, loCur) {
			continue
		}
		if lo == strings.ToLower(cur) && !appendSp {
			continue
		}
		ins := p.TokPrefix + item.name
		if appendSp {
			ins += " "
		}
		if ins == input {
			continue
		}
		desc := "系统服务"
		top := 900
		if !item.live {
			desc = "常见服务"
			top = 860
		}
		sc := max(820, top-rank*4)
		out = append(out, mkItem(item.name, desc, "服务", "subcmd", ins, sc))
		rank++
		if rank >= 30 {
			break
		}
	}
	return out
}

func suggestSetipSemanticArgs(p ParsedLine, input string, nf []string, cur string, listenPorts []string) []models.CompletionItem {
	if len(nf) < 2 {
		return nil
	}
	sub := nf[1]
	switch sub {
	case "fw":
		if len(nf) >= 3 {
			act := nf[2]
			switch act {
			case "add":
				// `setip fw add <ports> <regions>`
				if len(nf) == 3 {
					// Slot 1: port / port range
					return suggestPortCandidates(p, input, cur, listenPorts, true, false)
				}
				if len(nf) == 4 {
					// Slot 2: 34 provinces / china / cn / multi-province comma combo (`gx,gd`)
					return suggestSetipRegions(p, input, cur, false)
				}
			case "del":
				if len(nf) == 3 {
					return suggestPortCandidates(p, input, cur, listenPorts, false, false)
				}
			case "toggle":
				if len(nf) == 3 {
					return suggestPortCandidates(p, input, cur, listenPorts, true, false)
				}
				if len(nf) == 4 {
					return rankSimpleSemanticList(p, input, cur, []string{"on", "off"}, "规则开关", "区域限制", 880, 850, false, nil)
				}
			}
		}
	case "pf":
		if len(nf) >= 3 && nf[2] == "add" && len(nf) == 3 {
			return suggestPortCandidates(p, input, cur, listenPorts, true, false)
		}
		if len(nf) >= 3 && nf[2] == "toggle" && len(nf) == 4 {
			return rankSimpleSemanticList(p, input, cur, []string{"on", "off"}, "转发开关", "区域限制", 880, 850, false, nil)
		}
	case "npm":
		if len(nf) >= 3 {
			switch nf[2] {
			case "add":
				if len(nf) == 3 {
					return suggestSetipRegions(p, input, cur, true)
				}
			case "cf-realip":
				if len(nf) == 3 {
					return rankSimpleSemanticList(p, input, cur, []string{"on", "off", "toggle"}, "CF真实IP", "区域限制", 880, 840, false, nil)
				}
			}
		}
	case "test":
		if len(nf) == 3 {
			// `setip test <IP> [port]` -> 2nd positional arg is port!
			return suggestPortCandidates(p, input, cur, listenPorts, false, false)
		}
	}
	return nil
}

// suggestSetipRegions suggests `china`, `cn`, and all 34 Chinese provincial codes (`bj`..`mo`),
// including comma-separated multi-province continuation (`gx,` -> `gx,gd`, `gx,hb`, `gx,hn`, ...).
func suggestSetipRegions(p ParsedLine, input, cur string, appendSp bool) []models.CompletionItem {
	prefixPart := ""
	activeSeg := cur
	usedShorts := make(map[string]bool)

	if comma := strings.LastIndexByte(cur, ','); comma >= 0 {
		prefixPart = cur[:comma+1]
		activeSeg = cur[comma+1:]
		for _, tok := range strings.Split(cur[:comma], ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t != "" {
				usedShorts[t] = true
			}
		}
	}

	loSeg := strings.ToLower(strings.TrimSpace(activeSeg))
	isCombo := prefixPart != ""

	// Neighbor/common ordering boost when extending a province combo (e.g. `gx,` prioritizes `gd`, `hn`, `gz`, `yn`, `hb`, `fj`...)
	var ordered []setipRegionEntry
	if isCombo {
		priorityShorts := []string{"gd", "gx", "hb", "hn", "bj", "sh", "js", "zj", "sc", "cq", "fj", "sd", "ha", "jx", "ah", "gz", "yn", "hi", "hk", "mo", "tw"}
		byShort := make(map[string]setipRegionEntry, len(setipRegionCatalog))
		for _, r := range setipRegionCatalog {
			byShort[r.Short] = r
		}
		added := make(map[string]bool, len(setipRegionCatalog))
		for _, sh := range priorityShorts {
			if r, ok := byShort[sh]; ok {
				ordered = append(ordered, r)
				added[sh] = true
			}
		}
		for _, r := range setipRegionCatalog {
			if r.Short == "china" || r.Short == "cn" || added[r.Short] {
				continue
			}
			ordered = append(ordered, r)
		}
	} else {
		ordered = setipRegionCatalog
	}

	out := make([]models.CompletionItem, 0, len(ordered))
	rank := 0
	for _, r := range ordered {
		if usedShorts[r.Short] {
			continue
		}
		// Match by 2-letter short code (`gx`), 6-digit GB code (`450000`), or Chinese province name (`广西`)
		matchShort := loSeg == "" || strings.HasPrefix(r.Short, loSeg)
		matchCode := loSeg != "" && strings.HasPrefix(r.Code, loSeg)
		matchName := activeSeg != "" && strings.HasPrefix(r.Name, activeSeg)
		if !matchShort && !matchCode && !matchName {
			continue
		}

		candTok := prefixPart + r.Short
		if strings.EqualFold(candTok, cur) && !appendSp {
			continue
		}
		ins := p.TokPrefix + candTok
		if appendSp {
			ins += " "
		}
		if ins == input {
			continue
		}
		desc := r.Name
		if r.Code != r.Short {
			desc = fmt.Sprintf("%s (%s)", r.Name, r.Code)
		}
		sc := min(900, max(800, 900-rank*3))
		out = append(out, mkItem(candTok, desc, "地区", "subcmd", ins, sc))
		rank++
	}
	return out
}

func suggestPortCandidates(p ParsedLine, input, cur string, livePorts []string, appendSp bool, ufwStyle bool) []models.CompletionItem {
	seen := make(map[string]bool, len(livePorts)+len(defaultCommonPorts))
	type portEntry struct {
		tok  string
		desc string
		live bool
	}
	var list []portEntry
	for _, pt := range livePorts {
		pt = strings.TrimSpace(pt)
		if pt != "" && !seen[pt] {
			seen[pt] = true
			list = append(list, portEntry{tok: pt, desc: "当前监听端口", live: true})
			if ufwStyle {
				list = append(list, portEntry{tok: pt + "/tcp", desc: "监听TCP端口", live: true})
			}
		}
	}
	for _, d := range defaultCommonPorts {
		if !seen[d.port] {
			seen[d.port] = true
			list = append(list, portEntry{tok: d.port, desc: d.desc + "端口", live: false})
		}
	}

	loCur := strings.ToLower(cur)
	out := make([]models.CompletionItem, 0, 16)
	rank := 0
	for _, item := range list {
		if loCur != "" && !strings.HasPrefix(strings.ToLower(item.tok), loCur) {
			continue
		}
		if item.tok == cur && !appendSp {
			continue
		}
		ins := p.TokPrefix + item.tok
		if appendSp {
			ins += " "
		}
		if ins == input {
			continue
		}
		top := 860
		if !item.live {
			top = 830
		}
		sc := max(780, top-rank*4)
		out = append(out, mkItem(item.tok, item.desc, "端口", "subcmd", ins, sc))
		rank++
		if rank >= 20 {
			break
		}
	}
	return out
}

func suggestHostCandidates(p ParsedLine, input, cmd0, cur string, hosts []string) []models.CompletionItem {
	userPrefix := ""
	hostQuery := cur
	if at := strings.IndexByte(cur, '@'); at >= 0 {
		userPrefix = cur[:at+1]
		hostQuery = cur[at+1:]
	}
	loQ := strings.ToLower(hostQuery)
	seen := make(map[string]bool, len(hosts))
	out := make([]models.CompletionItem, 0, len(hosts))
	rank := 0
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		// If host already has user@host and user didn't type user@, keep as-is; otherwise strip user@ when userPrefix is set
		cand := h
		if userPrefix != "" {
			if at := strings.IndexByte(h, '@'); at >= 0 {
				cand = h[at+1:]
			}
			cand = userPrefix + cand
		}
		loCand := strings.ToLower(cand)
		if seen[loCand] {
			continue
		}
		matchTarget := cand
		if userPrefix != "" {
			matchTarget = cand[len(userPrefix):]
		}
		if loQ != "" && !strings.HasPrefix(strings.ToLower(matchTarget), loQ) && !strings.HasPrefix(loCand, strings.ToLower(cur)) {
			continue
		}
		seen[loCand] = true
		suffix := ""
		if cmd0 == "scp" && !strings.HasSuffix(cand, ":") {
			suffix = ":"
		}
		tok := cand + suffix
		if tok == cur {
			continue
		}
		ins := p.TokPrefix + tok
		if cmd0 == "ssh" {
			ins += " "
		}
		if ins == input {
			continue
		}
		sc := max(770, 840-rank*5)
		out = append(out, mkItem(tok, "已存服务器", "主机", "subcmd", ins, sc))
		rank++
		if rank >= 16 {
			break
		}
	}
	return out
}

func rankSimpleSemanticList(
	p ParsedLine,
	input, cur string,
	items []string,
	desc, cat string,
	maxScore, minScore int,
	appendSp bool,
	alreadyUsed map[string]bool,
) []models.CompletionItem {
	if len(items) == 0 {
		return nil
	}
	loCur := strings.ToLower(cur)
	seen := make(map[string]bool, len(items))
	out := make([]models.CompletionItem, 0, len(items))
	rank := 0
	for _, raw := range items {
		val := strings.TrimSpace(raw)
		if val == "" {
			continue
		}
		loVal := strings.ToLower(val)
		if seen[loVal] || (alreadyUsed != nil && alreadyUsed[loVal]) {
			continue
		}
		if loCur != "" && !strings.HasPrefix(loVal, loCur) {
			continue
		}
		if loVal == loCur && !appendSp {
			continue
		}
		seen[loVal] = true
		ins := p.TokPrefix + val
		if appendSp {
			ins += " "
		}
		if ins == input {
			continue
		}
		sc := min(maxScore, max(minScore, maxScore-rank*5))
		out = append(out, mkItem(val, desc, cat, "subcmd", ins, sc))
		rank++
		if rank >= 30 {
			break
		}
	}
	return out
}

func usedSet(args []string) map[string]bool {
	if len(args) == 0 {
		return nil
	}
	m := make(map[string]bool, len(args))
	for _, a := range args {
		m[strings.ToLower(strings.TrimSpace(a))] = true
	}
	return m
}
