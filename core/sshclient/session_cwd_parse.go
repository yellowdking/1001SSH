package sshclient

import (
	"path"
	"strings"

	"github.com/pkg/sftp"
)

func splitShellCommandSegments(cmd string) []string {
	var (
		segs    []string
		cur     strings.Builder
		inS     bool
		inD     bool
		escaped bool
	)
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if inS {
			if ch == '\'' {
				inS = false
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '\\' {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if inD {
			if ch == '"' {
				inD = false
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case '\'':
			inS = true
			cur.WriteByte(ch)
		case '"':
			inD = true
			cur.WriteByte(ch)
		case ';', '\n':
			flush()
		case '&':
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				flush()
				i++
			} else {
				cur.WriteByte(ch)
			}
		case '|':
			if i+1 < len(cmd) && cmd[i+1] == '|' {
				flush()
				i++
			} else {
				cur.WriteByte(ch)
			}
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return segs
}

type cdToken struct {
	val    string
	quoted bool
	squote bool
}

func hasUnquotedPipe(seg string) bool {
	inS, inD, esc := false, false, false
	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if esc {
			esc = false
			continue
		}
		if inS {
			if ch == '\'' {
				inS = false
			}
			continue
		}
		if ch == '\\' {
			esc = true
			continue
		}
		if inD {
			if ch == '"' {
				inD = false
			}
			continue
		}
		switch ch {
		case '\'':
			inS = true
		case '"':
			inD = true
		case '|':
			return true
		}
	}
	return false
}

func tokenizeSimpleCommand(seg string) []cdToken {
	var (
		out    []cdToken
		cur    strings.Builder
		hasTok bool
		quoted bool
		squote bool
		inS    bool
		inD    bool
		esc    bool
	)
	flush := func() {
		if hasTok {
			out = append(out, cdToken{val: cur.String(), quoted: quoted, squote: squote})
			cur.Reset()
			hasTok = false
			quoted = false
			squote = false
		}
	}
	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if esc {
			cur.WriteByte(ch)
			hasTok = true
			esc = false
			continue
		}
		if inS {
			if ch == '\'' {
				inS = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if inD {
			if ch == '\\' && i+1 < len(seg) && (seg[i+1] == '"' || seg[i+1] == '\\' || seg[i+1] == '$' || seg[i+1] == '`') {
				i++
				cur.WriteByte(seg[i])
			} else if ch == '"' {
				inD = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case ' ', '\t':
			flush()
		case '\\':
			esc = true
			hasTok = true
		case '\'':
			inS = true
			hasTok = true
			quoted = true
			squote = true
		case '"':
			inD = true
			hasTok = true
			quoted = true
		default:
			cur.WriteByte(ch)
			hasTok = true
		}
	}
	flush()
	return out
}

func isCDFlagCluster(tok string) bool {
	if len(tok) < 2 || tok[0] != '-' {
		return false
	}
	for i := 1; i < len(tok); i++ {
		switch tok[i] {
		case 'L', 'P', 'e', '@':
		default:
			return false
		}
	}
	return true
}

func isShellRedirToken(tok string) bool {
	if tok == "" {
		return false
	}
	s := tok
	if s[0] >= '0' && s[0] <= '9' {
		s = s[1:]
	} else if s[0] == '&' {
		s = s[1:]
	}
	return strings.HasPrefix(s, ">") || strings.HasPrefix(s, "<")
}

func parseCDTarget(seg string) (string, bool) {
	if hasUnquotedPipe(seg) {
		return "", false
	}
	toks := tokenizeSimpleCommand(seg)
	if len(toks) == 0 || toks[0].val != "cd" {
		return "", false
	}
	afterDashDash := false
	var args []cdToken
	for i := 1; i < len(toks); i++ {
		tk := toks[i]
		if !tk.quoted && isShellRedirToken(tk.val) {
			// Skip standalone redirection operator and its following filename token.
			if tk.val == ">" || tk.val == ">>" || tk.val == "<" || tk.val == "2>" || tk.val == "2>>" || tk.val == "&>" || tk.val == "1>" {
				i++
			}
			continue
		}
		if !afterDashDash && !tk.quoted {
			if tk.val == "--" {
				afterDashDash = true
				continue
			}
			if tk.val == "-" {
				return "", false
			}
			if strings.HasPrefix(tk.val, "-") && len(tk.val) > 1 {
				if isCDFlagCluster(tk.val) {
					continue
				}
				return "", false
			}
		}
		args = append(args, tk)
	}
	if len(args) == 0 {
		return "~", true
	}
	if len(args) > 1 {
		return "", false
	}
	target := args[0]
	if target.val == "" {
		return "", false
	}
	if !target.squote && (strings.Contains(target.val, "$") || strings.Contains(target.val, "`")) {
		return "", false
	}
	if !target.quoted && strings.ContainsAny(target.val, "*?") {
		return "", false
	}
	return target.val, true
}

func isKnownDirInCacheLocked(s *sessionState, targetDir string) bool {
	clean := cleanAbsPath(targetDir)
	if clean == "/" {
		return true
	}
	if _, ok := peekCacheLocked(s, clean); ok {
		return true
	}
	parent := path.Dir(clean)
	base := path.Base(clean)
	if entries, ok := peekCacheLocked(s, parent); ok {
		for _, e := range entries {
			if e.Name == base {
				return e.IsDir
			}
		}
	}
	return false
}

func (m *Manager) updateCWDFromCommand(s *sessionState, cmd string) {
	segments := splitShellCommandSegments(cmd)
	var cdArgs []string
	for _, seg := range segments {
		if arg, ok := parseCDTarget(seg); ok {
			cdArgs = append(cdArgs, arg)
		}
	}

	if len(cdArgs) > 0 {
		s.mu.Lock()
		osc7 := s.osc7Active
		closed := s.closed || s.userClosed
		home := s.info.HomeDir
		if home == "" {
			home = "/"
		}
		cur := s.currentDir
		if cur == "" {
			cur = home
		}
		targetDir := cur
		for _, arg := range cdArgs {
			if arg == "" || arg == "~" {
				targetDir = resolveRemoteDir("~", targetDir, home)
			} else {
				targetDir = resolveRemoteDir(arg, targetDir, home)
			}
		}
		sid := s.info.SessionID
		sc := s.sftpClient
		stopCh := s.stopCh
		var syncEmit bool
		var asyncValidate bool
		var expectedSeq uint64
		if !closed && !osc7 && targetDir != s.currentDir {
			if sc != nil && !isKnownDirInCacheLocked(s, targetDir) {
				expectedSeq = s.cwdSeq
				s.bgWg.Add(1)
				asyncValidate = true
			} else {
				s.currentDir = targetDir
				s.cwdSeq++
				syncEmit = true
			}
		}
		s.mu.Unlock()

		if syncEmit && sid != "" {
			m.warmDirCacheAsync(sid, targetDir)
			m.emitSessionCWD(sid, targetDir)
		} else if asyncValidate {
			go func(candidate string, seq uint64, client *sftp.Client) {
				defer s.bgWg.Done()
				if stopCh != nil {
					select {
					case <-stopCh:
						return
					default:
					}
				}
				st, err := client.Stat(candidate)
				if err != nil || st == nil || !st.IsDir() {
					return
				}
				var emitSID string
				s.mu.Lock()
				if !s.closed && !s.userClosed && !s.osc7Active && s.cwdSeq == seq && s.currentDir != candidate {
					s.currentDir = candidate
					s.cwdSeq++
					emitSID = s.info.SessionID
				}
				s.mu.Unlock()
				if emitSID != "" {
					m.warmDirCacheAsync(emitSID, candidate)
					m.emitSessionCWD(emitSID, candidate)
				}
			}(targetDir, expectedSeq, sc)
		}
	}

	if !isReadOnlyCommand(cmd) {
		s.mu.Lock()
		delete(s.dirCache, sessionDirTargetLocked(s, ""))
		s.dirCacheGen++
		s.mu.Unlock()
	}
}

var readOnlyBaseCommands = map[string]bool{
	"cd": true, "ls": true, "ll": true, "la": true, "l": true, "dir": true,
	"pwd": true, "cat": true, "head": true, "tail": true, "less": true, "more": true,
	"bat": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true,
	"fd": true, "locate": true, "which": true, "whereis": true, "type": true,
	"stat": true, "file": true, "wc": true, "tree": true, "du": true, "df": true,
	"free": true, "top": true, "htop": true, "ps": true, "pgrep": true,
	"uptime": true, "uname": true, "hostname": true, "whoami": true, "id": true,
	"w": true, "who": true, "last": true, "date": true, "cal": true,
	"env": true, "printenv": true, "echo": true, "printf": true, "history": true,
	"clear": true, "man": true, "help": true, "netstat": true, "ss": true,
	"ifconfig": true, "ping": true, "dig": true, "nslookup": true, "traceroute": true,
	"lsof": true, "dmesg": true, "journalctl": true, "nvidia-smi": true,
}

func isReadOnlyCommand(cmd string) bool {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return true
	}
	// Any output redirection or subshell substitution may mutate the filesystem.
	if strings.ContainsAny(s, ">`") || strings.Contains(s, "$(") {
		return false
	}
	// Split across command separators ;, &&, ||, |
	normalized := strings.NewReplacer("&&", "\n", "||", "\n", ";", "\n", "|", "\n").Replace(s)
	for _, seg := range strings.Split(normalized, "\n") {
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		// Skip leading env assignments (e.g. LC_ALL=C ls)
		idx := 0
		for idx < len(fields) && strings.Contains(fields[idx], "=") && !strings.HasPrefix(fields[idx], "-") {
			idx++
		}
		if idx >= len(fields) {
			continue
		}
		base := fields[idx]
		rest := fields[idx+1:]
		if readOnlyBaseCommands[base] {
			continue
		}
		switch base {
		case "find":
			for _, arg := range rest {
				if arg == "-delete" || arg == "-exec" || arg == "-execdir" || arg == "-ok" {
					return false
				}
			}
			continue
		case "git":
			if len(rest) > 0 {
				switch rest[0] {
				case "status", "log", "diff", "show", "rev-parse", "remote":
					continue
				}
			}
			return false
		case "docker":
			if len(rest) > 0 {
				switch rest[0] {
				case "ps", "images", "logs", "inspect", "stats", "info", "version":
					continue
				}
			}
			return false
		case "systemctl":
			if len(rest) > 0 {
				switch rest[0] {
				case "status", "is-active", "is-enabled", "list-units", "list-unit-files":
					continue
				}
			}
			return false
		default:
			return false
		}
	}
	return true
}
