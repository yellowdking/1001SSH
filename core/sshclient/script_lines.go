package sshclient

import "strings"

type heredocSpec struct {
	delim     string
	stripTabs bool
}

// extractHeredocSpecs scans a shell command line for unquoted heredoc operators
// (<<DELIM, <<'DELIM', <<"DELIM", <<\DELIM, <<-DELIM) while ignoring <<< here-strings,
// quoted strings, and comments.
func extractHeredocSpecs(line string) []heredocSpec {
	var specs []heredocSpec
	var q byte
	esc := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if esc {
			esc = false
			continue
		}
		if q != 0 {
			if q == '"' && c == '\\' {
				esc = true
			} else if c == q {
				q = 0
			}
			continue
		}
		switch c {
		case '\\':
			esc = true
		case '\'', '"':
			q = c
		case '#':
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';' {
				return specs
			}
		case '<':
			if i+1 < len(line) && line[i+1] == '<' {
				if i+2 < len(line) && line[i+2] == '<' {
					i += 2
					continue
				}
				j := i + 2
				stripTabs := false
				if j < len(line) && line[j] == '-' {
					stripTabs = true
					j++
				}
				for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
					j++
				}
				var d strings.Builder
				var dq byte
				desc := false
				for j < len(line) {
					ch := line[j]
					if desc {
						d.WriteByte(ch)
						desc = false
						j++
						continue
					}
					if dq != 0 {
						if dq == '"' && ch == '\\' {
							desc = true
							j++
							continue
						}
						if ch == dq {
							dq = 0
							j++
							continue
						}
						d.WriteByte(ch)
						j++
						continue
					}
					if ch == '\\' {
						desc = true
						j++
						continue
					}
					if ch == '\'' || ch == '"' {
						dq = ch
						j++
						continue
					}
					if strings.IndexByte(" \t;|&<>()", ch) >= 0 {
						break
					}
					d.WriteByte(ch)
					j++
					continue
				}
				if delim := d.String(); delim != "" {
					specs = append(specs, heredocSpec{delim: delim, stripTabs: stripTabs})
				}
				i = j - 1
			}
		}
	}
	return specs
}

// SplitScriptExecLines normalizes line endings and strips empty/comment-only lines
// outside heredocs while preserving blank and '#' lines inside heredoc bodies verbatim.
func SplitScriptExecLines(command string) []string {
	norm := strings.ReplaceAll(strings.ReplaceAll(command, "\r\n", "\n"), "\r", "\n")
	var (
		lines    []string
		heredocs []heredocSpec
	)
	for _, line := range strings.Split(norm, "\n") {
		if len(heredocs) > 0 {
			lines = append(lines, line)
			candidate := line
			if heredocs[0].stripTabs {
				candidate = strings.TrimLeft(line, "\t")
			}
			if candidate == heredocs[0].delim {
				heredocs = heredocs[1:]
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, line)
		if specs := extractHeredocSpecs(line); len(specs) > 0 {
			heredocs = append(heredocs, specs...)
		}
	}
	return lines
}
