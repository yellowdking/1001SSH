package sshclient

import (
	"net/url"
	"path"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	maxRecorderBufRunes    = 8 * 1024
	maxRecorderEscLen      = 64
	maxRecorderOutEscLen   = 64
	maxRecorderOSCLen      = 2048
	maxRecorderOutStrLen   = 4096
	maxRecorderLastLineLen = 512
)

type outParseState uint8

const (
	outStateNormal outParseState = iota
	outStateEsc
	outStateCSI
	outStateOSC
	outStateOSCEsc
	outStateStr
	outStateStrEsc
)

// CommandRecorder tracks keystrokes typed into an interactive PTY terminal
// and reconstructs executed commands cleanly for history recording & autocomplete,
// suppressing commands with leading whitespace, alternate-screen TUI sessions,
// and interactive password/passphrase/OTP prompts.
type CommandRecorder struct {
	mu               sync.Mutex
	buf              []rune
	cursor           int
	inEsc            bool
	escSeq           strings.Builder
	inBracketedPaste bool
	lastPasteWasCR   bool
	dirtyHist        bool // set when user uses Up/Down shell history so we don't log malformed partials
	inAltScreen      bool // set while terminal is in alternate screen buffer (vim, nano, htop, less, tmux, ...)
	tmuxMode         bool // set when session starts directly in tmuxAutoAttach mode
	multiplexerAlt   bool // true while current alternate screen belongs to tmux or screen multiplexer
	pendingMuxAlt    bool // true when last submitted command was tmux/screen awaiting ?1049h/?1047h/?47h
	inAppCursor      bool // set while DECCKM (\x1b[?1h) application cursor keys are active (TUI inside tmux)
	awaitingSecret   bool // set when recent terminal output ended with a password/passphrase/OTP prompt
	outState         outParseState
	outEscBuf        []byte
	oscBuf           []byte
	oscOverflow      bool
	outStrLen        int
	lastLine         []byte
	onCommand        func(cmd string)
	onOSC7           func(cwd string)
}

func NewCommandRecorder(onCommand func(cmd string)) *CommandRecorder {
	return &CommandRecorder{onCommand: onCommand}
}

// SetOSC7Handler registers an optional callback invoked whenever the remote shell
// emits an authoritative OSC 7 working-directory escape sequence.
func (r *CommandRecorder) SetOSC7Handler(fn func(cwd string)) {
	r.mu.Lock()
	r.onOSC7 = fn
	r.mu.Unlock()
}

// SetTmuxMode marks whether the session starts inside a tmux multiplexer (e.g. TmuxAutoAttach)
// so entering alternate screen (\x1b[?1049h) treats the alt-screen as a multiplexer shell
// while still suppressing inner full-screen TUI apps that enable DECCKM (\x1b[?1h).
func (r *CommandRecorder) SetTmuxMode(enabled bool) {
	r.mu.Lock()
	r.tmuxMode = enabled
	if enabled && r.inAltScreen {
		r.multiplexerAlt = true
	} else if !enabled && !r.inAltScreen {
		r.multiplexerAlt = false
	}
	r.mu.Unlock()
}

func (r *CommandRecorder) isTUISuppressedLocked() bool {
	return (r.inAltScreen && !r.multiplexerAlt) || (r.inAltScreen && r.multiplexerAlt && r.inAppCursor)
}

func isMultiplexerCommand(cmd string) bool {
	segs := splitShellCommandSegments(cmd)
	if len(segs) == 0 {
		return false
	}
	toks := tokenizeSimpleCommand(segs[len(segs)-1])
	for i := 0; i < len(toks); i++ {
		v := toks[i].val
		if v == "" {
			continue
		}
		if strings.Contains(v, "=") && !strings.HasPrefix(v, "-") {
			continue
		}
		base := strings.ToLower(path.Base(v))
		switch base {
		case "exec", "command", "nohup", "time", "env":
			continue
		case "sudo":
			for i+1 < len(toks) {
				nxt := toks[i+1].val
				if nxt == "--" {
					i++
					break
				}
				if strings.HasPrefix(nxt, "-") {
					i++
					if (nxt == "-u" || nxt == "-g" || nxt == "-C" || nxt == "-p" || nxt == "-t" || nxt == "-h" || nxt == "-D" || nxt == "-r" ||
						nxt == "--user" || nxt == "--group" || nxt == "--close-from" || nxt == "--prompt" ||
						nxt == "--type" || nxt == "--host" || nxt == "--chdir" || nxt == "--role") && i+1 < len(toks) {
						i++
					}
					continue
				}
				break
			}
			continue
		case "tmux", "screen":
			for _, arg := range toks[i+1:] {
				switch arg.val {
				case "-V", "-v", "--version", "-h", "--help", "ls", "list-sessions", "kill-session", "kill-server", "has-session", "-ls", "-list", "-wipe":
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return false
}

func parseOSC7Payload(payload string) (string, bool) {
	if !strings.HasPrefix(payload, "7;") {
		return "", false
	}
	raw := strings.TrimSpace(payload[2:])
	if raw == "" {
		return "", false
	}
	var unescaped string
	if strings.HasPrefix(strings.ToLower(raw), "file://") {
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Scheme, "file") {
			rest := raw[len("file://"):]
			slash := strings.IndexByte(rest, '/')
			if slash < 0 {
				return "", false
			}
			rawPath := rest[slash:]
			if p, uErr := url.PathUnescape(rawPath); uErr == nil {
				unescaped = p
			} else {
				unescaped = rawPath
			}
		} else {
			escPath := u.EscapedPath()
			if escPath == "" {
				escPath = u.Path
			}
			if escPath == "" || !strings.HasPrefix(escPath, "/") {
				return "", false
			}
			p, uErr := url.PathUnescape(escPath)
			if uErr != nil || p == "" {
				return "", false
			}
			unescaped = p
		}
	} else if strings.HasPrefix(raw, "/") {
		if p, err := url.PathUnescape(raw); err == nil && p != "" {
			unescaped = p
		} else {
			unescaped = raw
		}
	} else {
		return "", false
	}
	if !strings.HasPrefix(unescaped, "/") || strings.ContainsAny(unescaped, "\x00\r\n") || !utf8.ValidString(unescaped) {
		return "", false
	}
	return cleanAbsPath(unescaped), true
}

func hasLeadingSpace(s string) bool {
	if s == "" {
		return false
	}
	rn, _ := utf8.DecodeRuneInString(s)
	return unicode.IsSpace(rn)
}

// CurrentLine returns the current uncommitted command text in the input line.
func (r *CommandRecorder) CurrentLine() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dirtyHist || r.isTUISuppressedLocked() || r.awaitingSecret {
		return ""
	}
	line := string(r.buf)
	if hasLeadingSpace(line) {
		return ""
	}
	return line
}

// FeedOutput observes raw PTY stdout/stderr bytes from the remote server to detect
// alternate-screen transitions (\x1b[?1049h/l, \x1b[?1047h/l, \x1b[?47h/l) and
// interactive password/passphrase/OTP prompts.
func (r *CommandRecorder) FeedOutput(data []byte) {
	if len(data) == 0 {
		return
	}
	var osc7Paths []string
	r.mu.Lock()

	for _, b := range data {
		switch r.outState {
		case outStateNormal:
			switch b {
			case 0x1b:
				r.outState = outStateEsc
			case '\r', '\n':
				r.lastLine = r.lastLine[:0]
				r.awaitingSecret = false
			case 0x08: // BS
				if len(r.lastLine) > 0 {
					_, sz := utf8.DecodeLastRune(r.lastLine)
					if sz <= 0 {
						sz = 1
					}
					r.lastLine = r.lastLine[:len(r.lastLine)-sz]
				}
			default:
				if b >= 0x20 && b != 0x7f && len(r.lastLine) < maxRecorderLastLineLen {
					r.lastLine = append(r.lastLine, b)
				}
			}

		case outStateEsc:
			switch b {
			case '[':
				r.outState = outStateCSI
				r.outEscBuf = r.outEscBuf[:0]
			case ']':
				r.outState = outStateOSC
				r.outStrLen = 0
				r.oscBuf = r.oscBuf[:0]
				r.oscOverflow = false
			case 'P', 'X', '^', '_':
				r.outState = outStateStr
				r.outStrLen = 0
			default:
				r.outState = outStateNormal
			}

		case outStateCSI:
			if b >= 0x40 && b <= 0x7e {
				r.handleOutputCSILocked(string(r.outEscBuf), b)
				r.outEscBuf = r.outEscBuf[:0]
				r.outState = outStateNormal
			} else if len(r.outEscBuf) >= maxRecorderOutEscLen {
				r.outEscBuf = r.outEscBuf[:0]
				r.outState = outStateNormal
			} else {
				r.outEscBuf = append(r.outEscBuf, b)
			}

		case outStateOSC:
			if b == 0x07 {
				if !r.oscOverflow && len(r.oscBuf) > 2 {
					if cwd, ok := parseOSC7Payload(string(r.oscBuf)); ok {
						osc7Paths = append(osc7Paths, cwd)
					}
				}
				r.oscBuf = r.oscBuf[:0]
				r.oscOverflow = false
				r.outState = outStateNormal
			} else if b == 0x1b {
				r.outState = outStateOSCEsc
			} else {
				if !r.oscOverflow {
					if len(r.oscBuf) < maxRecorderOSCLen {
						r.oscBuf = append(r.oscBuf, b)
					} else {
						r.oscOverflow = true
						r.oscBuf = r.oscBuf[:0]
					}
				}
				r.outStrLen++
				if r.outStrLen >= maxRecorderOutStrLen {
					r.oscBuf = r.oscBuf[:0]
					r.oscOverflow = false
					r.outState = outStateNormal
				}
			}

		case outStateOSCEsc:
			if b == '\\' {
				if !r.oscOverflow && len(r.oscBuf) > 2 {
					if cwd, ok := parseOSC7Payload(string(r.oscBuf)); ok {
						osc7Paths = append(osc7Paths, cwd)
					}
				}
				r.oscBuf = r.oscBuf[:0]
				r.oscOverflow = false
				r.outState = outStateNormal
			} else if b == 0x1b {
				r.oscOverflow = true
				r.oscBuf = r.oscBuf[:0]
			} else if b == 0x07 {
				r.oscBuf = r.oscBuf[:0]
				r.oscOverflow = false
				r.outState = outStateNormal
			} else {
				r.oscOverflow = true
				r.oscBuf = r.oscBuf[:0]
				r.outState = outStateOSC
			}

		case outStateStr:
			if b == 0x1b {
				r.outState = outStateStrEsc
			} else {
				r.outStrLen++
				if r.outStrLen >= maxRecorderOutStrLen {
					r.outState = outStateNormal
				}
			}

		case outStateStrEsc:
			if b == '\\' {
				r.outState = outStateNormal
			} else if b == 0x1b {
				// stay in outStateStrEsc
			} else {
				r.outState = outStateStr
			}
		}
	}

	if !r.isTUISuppressedLocked() && !r.awaitingSecret && len(r.lastLine) > 0 {
		if looksLikeSecretPrompt(string(r.lastLine)) {
			r.awaitingSecret = true
		}
	}
	osc7Cb := r.onOSC7
	r.mu.Unlock()

	if osc7Cb != nil && len(osc7Paths) > 0 {
		for _, p := range osc7Paths {
			osc7Cb(p)
		}
	}
}

func (r *CommandRecorder) handleOutputCSILocked(params string, final byte) {
	if (final == 'h' || final == 'l') && strings.HasPrefix(params, "?") {
		entering := final == 'h'
		for _, p := range strings.Split(params[1:], ";") {
			if p == "2004" && !entering {
				r.inBracketedPaste = false
				r.lastPasteWasCR = false
			}
			if p == "1" {
				if entering != r.inAppCursor {
					wasSuppressed := r.isTUISuppressedLocked()
					r.inAppCursor = entering
					nowSuppressed := r.isTUISuppressedLocked()
					if wasSuppressed != nowSuppressed {
						r.buf = nil
						r.cursor = 0
						r.dirtyHist = false
						r.inBracketedPaste = false
						r.lastPasteWasCR = false
						if nowSuppressed {
							r.awaitingSecret = false
							r.lastLine = r.lastLine[:0]
						}
					}
				}
			}
			if p == "47" || p == "1047" || p == "1049" {
				if entering != r.inAltScreen {
					r.inAltScreen = entering
					if entering {
						r.multiplexerAlt = r.tmuxMode || r.pendingMuxAlt
						r.tmuxMode = false
						r.pendingMuxAlt = false
						r.awaitingSecret = false
						r.lastLine = r.lastLine[:0]
					} else {
						r.multiplexerAlt = false
						r.pendingMuxAlt = false
						r.inAppCursor = false
					}
					r.buf = nil
					r.cursor = 0
					r.dirtyHist = false
					r.inBracketedPaste = false
					r.lastPasteWasCR = false
				}
			}
		}
		return
	}
	if (final == 'K' && params == "2") || (final == 'J' && (params == "2" || params == "3")) {
		r.lastLine = r.lastLine[:0]
		r.awaitingSecret = false
	}
}

func isASCIIWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func containsASCIIWord(s, word string) bool {
	start := 0
	for {
		idx := strings.Index(s[start:], word)
		if idx < 0 {
			return false
		}
		pos := start + idx
		leftOK := pos == 0 || !isASCIIWordChar(s[pos-1])
		end := pos + len(word)
		rightOK := end == len(s) || !isASCIIWordChar(s[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func looksLikeSecretPrompt(line string) bool {
	s := strings.TrimSpace(line)
	if s == "" || len(s) > 200 {
		return false
	}
	last, _ := utf8.DecodeLastRuneInString(s)
	if last != ':' && last != '：' && last != '?' && last != '？' {
		return false
	}
	for _, kw := range []string{"密码", "口令", "验证码", "通行短语"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	low := strings.ToLower(s)
	for _, kw := range []string{
		"password", "passwd", "passphrase", "passcode",
		"verification code", "authenticator code", "security code",
		"one-time", "2fa", "mfa", "totp", "hotp",
		"secret key", "access token", "api key", "private key",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return containsASCIIWord(low, "pin") || containsASCIIWord(low, "otp")
}

// Feed processes raw bytes sent from xterm.js to the SSH PTY stdin and dispatches any completed commands.
func (r *CommandRecorder) Feed(data []byte) {
	r.DispatchCommands(r.FeedInput(data))
}

// FeedInput parses raw stdin bytes into the recorder buffer (preserving byte order)
// and returns any completed commands without invoking the onCommand callback yet.
func (r *CommandRecorder) FeedInput(data []byte) []string {
	if len(data) == 0 {
		return nil
	}

	var emitted []string

	r.mu.Lock()
	for i := 0; i < len(data); {
		// Handle raw 8-bit C1 CSI byte (0x9B) even when not UTF-8 encoded as U+009B.
		if data[i] == 0x9b {
			r.inEsc = true
			r.escSeq.Reset()
			r.escSeq.WriteByte('[')
			r.lastPasteWasCR = false
			i++
			continue
		}

		rn, size := utf8.DecodeRune(data[i:])
		i += size

		if r.inEsc {
			if rn == 0x1b {
				r.escSeq.Reset()
				continue
			}
			if rn == 0x9b {
				r.escSeq.Reset()
				r.escSeq.WriteByte('[')
				continue
			}
			r.escSeq.WriteRune(rn)
			seq := r.escSeq.String()
			if isEscapeSequenceDone(seq) {
				r.handleEscape(seq)
				r.inEsc = false
				r.escSeq.Reset()
			} else if r.escSeq.Len() >= maxRecorderEscLen {
				r.inEsc = false
				r.escSeq.Reset()
			}
			continue
		}

		if rn == 0x9b { // UTF-8 encoded C1 CSI (U+009B)
			r.inEsc = true
			r.escSeq.Reset()
			r.escSeq.WriteByte('[')
			r.lastPasteWasCR = false
			continue
		}

		switch rn {
		case 0x1b: // ESC
			r.inEsc = true
			r.escSeq.Reset()
			r.lastPasteWasCR = false

		case '\r', '\n':
			if r.inBracketedPaste {
				if rn == '\n' && r.lastPasteWasCR {
					r.lastPasteWasCR = false
					continue
				}
				r.lastPasteWasCR = (rn == '\r')
				r.insertRune('\n')
				continue
			}
			r.lastPasteWasCR = false
			if !r.dirtyHist && !r.isTUISuppressedLocked() && !r.awaitingSecret {
				var lastSubmitted string
				for _, rawLine := range strings.Split(string(r.buf), "\n") {
					if !hasLeadingSpace(rawLine) {
						cmd := strings.TrimSpace(rawLine)
						if cmd != "" {
							emitted = append(emitted, cmd)
							lastSubmitted = cmd
						}
					} else if trimmed := strings.TrimSpace(rawLine); trimmed != "" {
						lastSubmitted = trimmed
					}
				}
				if !r.inAltScreen {
					r.pendingMuxAlt = lastSubmitted != "" && isMultiplexerCommand(lastSubmitted)
				}
			}
			r.buf = nil
			r.cursor = 0
			r.dirtyHist = false
			r.awaitingSecret = false

		case 0x7f, 0x08: // Backspace / DEL
			r.lastPasteWasCR = false
			if !r.isTUISuppressedLocked() && r.cursor > 0 && len(r.buf) > 0 {
				r.buf = append(r.buf[:r.cursor-1], r.buf[r.cursor:]...)
				r.cursor--
			}

		case 0x03, 0x04: // Ctrl+C / Ctrl+D
			r.buf = nil
			r.cursor = 0
			r.dirtyHist = false
			r.awaitingSecret = false
			r.inBracketedPaste = false
			r.lastPasteWasCR = false
			if !r.inAltScreen {
				r.pendingMuxAlt = false
			}

		case 0x15: // Ctrl+U (delete to start of line)
			r.lastPasteWasCR = false
			if !r.dirtyHist && r.cursor > 0 {
				r.buf = r.buf[r.cursor:]
				r.cursor = 0
			}

		case 0x0b: // Ctrl+K (delete to end of line)
			r.lastPasteWasCR = false
			if r.cursor < len(r.buf) {
				r.buf = r.buf[:r.cursor]
			}

		case 0x17: // Ctrl+W (delete previous word)
			r.lastPasteWasCR = false
			r.deletePrevWord()

		case 0x01: // Ctrl+A (Home)
			r.lastPasteWasCR = false
			r.cursor = 0

		case 0x05: // Ctrl+E (End)
			r.lastPasteWasCR = false
			r.cursor = len(r.buf)

		case '\t':
			r.lastPasteWasCR = false
			// Preserve leading tab when part of a pasted line (HISTCONTROL=ignorespace),
			// while ignoring standalone interactive Tab completion keystrokes.
			if !r.isTUISuppressedLocked() && (r.inBracketedPaste || (len(r.buf) == 0 && i < len(data))) {
				r.insertRune('\t')
			}
			continue

		default:
			r.lastPasteWasCR = false
			if rn >= 0x20 {
				r.insertRune(rn)
			}
		}
	}
	r.mu.Unlock()
	return emitted
}

// DispatchCommands invokes the registered onCommand callback for each completed command.
func (r *CommandRecorder) DispatchCommands(cmds []string) {
	if r.onCommand == nil {
		return
	}
	for _, cmd := range cmds {
		r.onCommand(cmd)
	}
}

func (r *CommandRecorder) deletePrevWord() {
	if r.cursor <= 0 {
		return
	}
	i := r.cursor
	for i > 0 && r.buf[i-1] == ' ' {
		i--
	}
	for i > 0 && r.buf[i-1] != ' ' {
		i--
	}
	r.buf = append(r.buf[:i], r.buf[r.cursor:]...)
	r.cursor = i
}

func (r *CommandRecorder) insertRune(rn rune) {
	if r.isTUISuppressedLocked() || r.dirtyHist {
		return
	}
	if len(r.buf) >= maxRecorderBufRunes {
		return
	}
	if r.cursor > len(r.buf) {
		r.cursor = len(r.buf)
	}
	r.buf = append(r.buf, 0)
	copy(r.buf[r.cursor+1:], r.buf[r.cursor:])
	r.buf[r.cursor] = rn
	r.cursor++
}

func isEscapeSequenceDone(seq string) bool {
	if len(seq) == 0 {
		return false
	}
	switch seq[0] {
	case '[':
		if len(seq) == 1 {
			return false
		}
		last := seq[len(seq)-1]
		return last >= 0x40 && last <= 0x7e
	case 'O':
		return len(seq) >= 2
	default:
		return true
	}
}

func (r *CommandRecorder) handleEscape(seq string) {
	switch seq {
	case "[200~":
		r.inBracketedPaste = true
		r.lastPasteWasCR = false
	case "[201~":
		r.inBracketedPaste = false
		r.lastPasteWasCR = false
	case "[D", "OD": // Left arrow
		if r.cursor > 0 {
			r.cursor--
		}
	case "[C", "OC": // Right arrow
		if r.cursor < len(r.buf) {
			r.cursor++
		}
	case "[H", "OH", "[1~": // Home
		r.cursor = 0
	case "[F", "OF", "[4~": // End
		r.cursor = len(r.buf)
	case "[3~": // Delete forward
		if r.cursor < len(r.buf) {
			r.buf = append(r.buf[:r.cursor], r.buf[r.cursor+1:]...)
		}
	case "[A", "OA", "[B", "OB": // Up / Down (shell history navigation)
		r.buf = nil
		r.cursor = 0
		r.dirtyHist = true
	}
}
