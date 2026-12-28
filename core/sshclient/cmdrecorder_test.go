package sshclient

import (
	"reflect"
	"strings"
	"testing"
)

func TestCommandRecorderBasicAndEditing(t *testing.T) {
	var recorded []string
	rec := NewCommandRecorder(func(cmd string) {
		recorded = append(recorded, cmd)
	})

	// Simple command
	rec.Feed([]byte("docker ps -a\r"))
	// Backspace correction
	rec.Feed([]byte("apt updaet\x7f\x7fte\r"))
	// Ctrl+C cancels line
	rec.Feed([]byte("rm -rf /tmp/oops\x03"))
	// Ctrl+U clears line then new command
	rec.Feed([]byte("wrong\x15systemctl status nginx\n"))
	// Left arrow edit
	rec.Feed([]byte("ls -l\x1b[Da\r"))
	// Bracketed paste with multiple lines committed by Enter (plus aborted bracketed paste before it!)
	rec.Feed([]byte("\x1b[20"))
	rec.Feed([]byte("0~aborted line 1\naborted line 2\x1b[20"))
	rec.Feed([]byte("1~\x03"))
	rec.Feed([]byte("\x9b200~aborted-c1\nsecond\x9b201~\x03"))
	rec.Feed([]byte("\x1b[200~apk update\r\napk add curl\n\x1b[201~\r"))
	// Ctrl+W deletes previous word
	rec.Feed([]byte("git checkout wrong\x17main\r"))

	want := []string{
		"docker ps -a",
		"apt update",
		"systemctl status nginx",
		"ls -al",
		"apk update",
		"apk add curl",
		"git checkout main",
	}
	if !reflect.DeepEqual(recorded, want) {
		t.Fatalf("recorded mismatch:\ngot:  %#v\nwant: %#v", recorded, want)
	}
}

func TestCommandRecorderCurrentLineAndUpArrow(t *testing.T) {
	var recorded []string
	rec := NewCommandRecorder(func(cmd string) {
		recorded = append(recorded, cmd)
	})

	rec.Feed([]byte("dock"))
	if got := rec.CurrentLine(); got != "dock" {
		t.Fatalf("expected CurrentLine 'dock', got %q", got)
	}

	// Up arrow enters shell history navigation -> should not emit garbled escape sequence
	rec.Feed([]byte("\x1b[A\r"))
	if len(recorded) != 0 {
		t.Fatalf("expected no recorded command on up-arrow history recall, got %#v", recorded)
	}

	// Up arrow followed by typing extra args must keep dirtyHist until Enter/Ctrl+C
	// so partial appended fragments are NOT logged as standalone commands.
	rec.Feed([]byte("\x1b[A --verbose"))
	if got := rec.CurrentLine(); got != "" {
		t.Fatalf("expected CurrentLine empty while dirtyHist active, got %q", got)
	}
	rec.Feed([]byte("\r"))
	if len(recorded) != 0 {
		t.Fatalf("expected no recorded fragment after Up+typing+Enter, got %#v", recorded)
	}

	// Up arrow + typing + Ctrl+C resets cleanly so next fresh command records normally.
	rec.Feed([]byte("\x1b[B --extra\x03"))
	rec.Feed([]byte("free -h\r"))
	if len(recorded) != 1 || recorded[0] != "free -h" {
		t.Fatalf("expected ['free -h'], got %#v", recorded)
	}
}

func TestCommandRecorderCapsBufferAt8KB(t *testing.T) {
	var emitted string
	rec := NewCommandRecorder(func(cmd string) { emitted = cmd })
	huge := make([]byte, maxRecorderBufRunes+2048)
	for i := range huge {
		huge[i] = 'a'
	}
	rec.Feed(huge)
	if got := len(rec.CurrentLine()); got != maxRecorderBufRunes {
		t.Fatalf("expected CurrentLine capped at %d, got %d", maxRecorderBufRunes, got)
	}
	rec.Feed([]byte("\r"))
	if len(emitted) != maxRecorderBufRunes {
		t.Fatalf("expected emitted command capped at %d, got %d", maxRecorderBufRunes, len(emitted))
	}
}

func TestCommandRecorderSuppressesLeadingSpaceSecretsAndAltScreen(t *testing.T) {
	var recorded []string
	rec := NewCommandRecorder(func(cmd string) {
		recorded = append(recorded, cmd)
	})

	// 1. HISTCONTROL=ignorespace: leading space or tab is ignored before TrimSpace.
	rec.Feed([]byte(" export API_TOKEN=secret"))
	if got := rec.CurrentLine(); got != "" {
		t.Fatalf("expected CurrentLine empty for leading-space command, got %q", got)
	}
	rec.Feed([]byte("\r"))
	rec.Feed([]byte("\tmysql -u root -pSecret\n"))
	// Trailing spaces without leading space are still recorded normally.
	rec.Feed([]byte("ls -la   \r"))

	// 2. Interactive sudo password prompt (including pwfeedback stars).
	rec.FeedOutput([]byte("alice@host:~$ sudo systemctl restart nginx\r\n[sudo] password for alice: "))
	rec.Feed([]byte("MyS3cr3t"))
	if got := rec.CurrentLine(); got != "" {
		t.Fatalf("expected CurrentLine suppressed at password prompt, got %q", got)
	}
	rec.FeedOutput([]byte("********")) // sudo Defaults pwfeedback
	rec.Feed([]byte("\r"))
	rec.FeedOutput([]byte("\r\nalice@host:~$ "))
	rec.Feed([]byte("whoami\r"))

	// 3. ANSI-colored passphrase prompt, split chunks, Chinese password prompt, and OTP prompt.
	rec.FeedOutput([]byte("\x1b[1;33mEnter passphrase for key '/root/.ssh/id_ed25519':\x1b[0m "))
	rec.Feed([]byte("key-passphrase-123\r"))

	rec.FeedOutput([]byte("\r\n[sudo] alice 的"))
	rec.FeedOutput([]byte("密码："))
	rec.Feed([]byte("chinese-pw\r"))

	rec.FeedOutput([]byte("\r\nVerification code: "))
	rec.Feed([]byte("123456\r"))

	rec.FeedOutput([]byte("\r\nEnter OTP: "))
	rec.Feed([]byte("654321\r"))

	// 4. Normal command after prompts resumes recording cleanly.
	rec.FeedOutput([]byte("\r\nalice@host:~$ "))
	rec.Feed([]byte("uptime\r"))

	// 5. Alternate screen (vim / less / htop) suppresses input & does not leak keys on exit.
	rec.FeedOutput([]byte("\x1b[?104"))
	rec.FeedOutput([]byte("9h"))
	rec.Feed([]byte(":set paste\r"))
	rec.Feed([]byte("q")) // e.g. quitting less/htop without Enter
	if got := rec.CurrentLine(); got != "" {
		t.Fatalf("expected CurrentLine empty in alt-screen, got %q", got)
	}
	rec.FeedOutput([]byte("\x1b[?1049;2004l"))
	rec.Feed([]byte("df -h\r"))

	// Legacy ?47h / ?47l alt-screen
	rec.FeedOutput([]byte("\x1b[?47h"))
	rec.Feed([]byte("hidden-in-47\r"))
	rec.FeedOutput([]byte("\x1b[?47l"))
	rec.Feed([]byte("pwd\r"))

	want := []string{"ls -la", "whoami", "uptime", "df -h", "pwd"}
	if !reflect.DeepEqual(recorded, want) {
		t.Fatalf("recorded mismatch:\ngot:  %#v\nwant: %#v", recorded, want)
	}
}

func TestCommandRecorderBareEscBeforeCSIAndBracketedPaste(t *testing.T) {
	var recorded []string
	rec := NewCommandRecorder(func(cmd string) {
		recorded = append(recorded, cmd)
	})

	// 1. Standalone ESC followed by Up-arrow (\x1b[A) + Enter must trigger dirtyHist, NOT record "[A".
	rec.Feed([]byte{0x1b})
	rec.Feed([]byte("\x1b[A\r"))
	if len(recorded) != 0 {
		t.Fatalf("expected bare ESC + Up-arrow not to record '[A', got %#v", recorded)
	}

	// 2. Standalone ESC followed by bracketed paste (\x1b[200~...\x1b[201~) must enter paste mode cleanly.
	rec.Feed([]byte{0x1b})
	rec.Feed([]byte("\x1b[200~echo pasted-ok\x1b[201~\r"))

	// 3. Non-letter ECMA-48 CSI final byte '@' (\x1b[2@) must terminate inEsc without eating next letters.
	rec.Feed([]byte("\x1b[2@uname -r\r"))

	want := []string{"echo pasted-ok", "uname -r"}
	if !reflect.DeepEqual(recorded, want) {
		t.Fatalf("recorded mismatch:\ngot:  %#v\nwant: %#v", recorded, want)
	}
}

func TestCommandRecorderTmuxScreenMultiplexerVsInnerTUIEditor(t *testing.T) {
	// (a) Non-tmux ?1049h (e.g. vim directly in plain SSH) STILL suppresses recording.
	t.Run("direct_vim_alt_screen_suppressed", func(t *testing.T) {
		var recorded []string
		rec := NewCommandRecorder(func(cmd string) { recorded = append(recorded, cmd) })

		rec.Feed([]byte("vim /etc/nginx/nginx.conf\r"))
		rec.FeedOutput([]byte("\x1b[?1049h\x1b[?1h"))
		rec.Feed([]byte("iserver_tokens off;\x1b:wq\r"))
		if got := rec.CurrentLine(); got != "" {
			t.Fatalf("expected CurrentLine empty in direct vim alt-screen, got %q", got)
		}
		rec.FeedOutput([]byte("\x1b[?1l\x1b[?1049l"))
		rec.Feed([]byte("nginx -t\r"))

		want := []string{"vim /etc/nginx/nginx.conf", "nginx -t"}
		if !reflect.DeepEqual(recorded, want) {
			t.Fatalf("got %#v, want %#v", recorded, want)
		}
	})

	// (b) tmuxAutoAttach (SetTmuxMode(true)) + ?1049h records shell commands & cd normally,
	// while inner vim (\x1b[?1h ... \x1b[?1l) inside tmux suppresses vim keystrokes (:wq)
	// and resumes shell recording immediately after \x1b[?1l; plus exit from tmux resets multiplexerAlt!
	t.Run("tmux_auto_attach_records_shell_and_suppresses_inner_vim", func(t *testing.T) {
		var recorded []string
		rec := NewCommandRecorder(func(cmd string) { recorded = append(recorded, cmd) })
		rec.SetTmuxMode(true)

		// tmux enters alternate screen on connect (shell runs with DECCKM off / ?1l).
		rec.FeedOutput([]byte("\x1b[?1049h\x1b[?1l"))
		rec.Feed([]byte("cd /var/log"))
		if got := rec.CurrentLine(); got != "cd /var/log" {
			t.Fatalf("expected CurrentLine inside tmux shell, got %q", got)
		}
		rec.Feed([]byte("\r"))
		rec.Feed([]byte("docker ps -a\r"))

		// Launch vim inside tmux: command itself is recorded, then vim enables ?1h -> vim keystrokes suppressed!
		rec.Feed([]byte("vim app.yaml\r"))
		rec.FeedOutput([]byte("\x1b[?1h"))
		rec.Feed([]byte("iport: 8080\r:wq"))
		if got := rec.CurrentLine(); got != "" {
			t.Fatalf("expected CurrentLine empty inside inner vim (?1h), got %q", got)
		}
		rec.Feed([]byte("\r"))

		// Exit vim back to tmux prompt (?1l) -> shell recording resumes immediately!
		rec.FeedOutput([]byte("\x1b[?1l"))
		rec.Feed([]byte("systemctl restart app\r"))

		// Detach/exit tmux (?1049l), then run vim directly in outer shell (?1049h without tmux) -> suppressed!
		rec.Feed([]byte("exit\r"))
		rec.FeedOutput([]byte("\x1b[?1049l"))
		rec.FeedOutput([]byte("\x1b[?1049h"))
		rec.Feed([]byte(":q!\r"))
		rec.FeedOutput([]byte("\x1b[?1049l"))
		rec.Feed([]byte("whoami\r"))

		want := []string{
			"cd /var/log",
			"docker ps -a",
			"vim app.yaml",
			"systemctl restart app",
			"exit",
			"whoami",
		}
		if !reflect.DeepEqual(recorded, want) {
			t.Fatalf("got %#v, want %#v", recorded, want)
		}
	})

	// (c) Manual `tmux attach\r` (and `sudo screen -r\r`) followed by \x1b[?1049h auto-sets
	// multiplexerAlt = true, records commands inside tmux/screen, and exits cleanly on \x1b[?1049l!
	t.Run("manual_tmux_and_screen_auto_detected", func(t *testing.T) {
		var recorded []string
		rec := NewCommandRecorder(func(cmd string) { recorded = append(recorded, cmd) })

		// `tmux ls` does NOT enter alt-screen; subsequent direct `htop` (?1049h) must still be suppressed!
		rec.Feed([]byte("tmux ls\r"))
		rec.Feed([]byte("htop\r"))
		rec.FeedOutput([]byte("\x1b[?1049h"))
		rec.Feed([]byte("q\r"))
		rec.FeedOutput([]byte("\x1b[?1049l"))

		// Manual `tmux attach` enters alt-screen -> records inner commands, suppresses inner less (?1h..?1l), exits cleanly.
		rec.Feed([]byte("tmux attach\r"))
		rec.FeedOutput([]byte("\x1b[?1049h"))
		rec.Feed([]byte("cd ~/project\r"))
		rec.Feed([]byte("less README.md\r"))
		rec.FeedOutput([]byte("\x1b[?1h"))
		rec.Feed([]byte("/search\rq"))
		rec.FeedOutput([]byte("\x1b[?1l"))
		rec.Feed([]byte("git status\r"))
		rec.Feed([]byte("exit\r"))
		rec.FeedOutput([]byte("\x1b[?1049l"))

		// Manual `sudo screen -r` with ?1047h also auto-detects multiplexer mode.
		rec.Feed([]byte("sudo -u ops screen -r\r"))
		rec.FeedOutput([]byte("\x1b[?1047h"))
		rec.Feed([]byte("pm2 list\r"))
		rec.FeedOutput([]byte("\x1b[?1047l"))
		rec.Feed([]byte("uptime\r"))

		want := []string{
			"tmux ls",
			"htop",
			"tmux attach",
			"cd ~/project",
			"less README.md",
			"git status",
			"exit",
			"sudo -u ops screen -r",
			"pm2 list",
			"uptime",
		}
		if !reflect.DeepEqual(recorded, want) {
			t.Fatalf("got %#v, want %#v", recorded, want)
		}
	})
}

func TestOSC7ParsingAndAuthoritativeSessionCWD(t *testing.T) {
	var got []string
	rec := NewCommandRecorder(nil)
	rec.SetOSC7Handler(func(cwd string) {
		got = append(got, cwd)
	})

	// BEL-terminated file://hostname/path, ST-terminated percent-encoded path, bare 7;/path, UTF-8 path, and oversized >2048 OSC
	rec.FeedOutput([]byte("\x1b]7;file://prod-node-01/var/log/nginx\x07"))
	rec.FeedOutput([]byte("\x1b]7;file:///Users/me/My%20Project/build/../dist\x1b\\"))
	rec.FeedOutput([]byte("\x1b]7;/srv/%E4%B8%AD%E6%96%87/app\x07"))
	rec.FeedOutput([]byte("\x1b]52;c;" + strings.Repeat("A", 2500) + "\x07"))
	rec.FeedOutput([]byte("\x1b]7;file://host/opt/ok\x07"))

	want := []string{"/var/log/nginx", "/Users/me/My Project/dist", "/srv/中文/app", "/opt/ok"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("OSC 7 parsed paths = %#v, want %#v", got, want)
	}
}
