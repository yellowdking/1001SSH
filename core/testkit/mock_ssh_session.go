package testkit

import (
	"bytes"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const mockMetrics = "---CPU---\ncpu  1000 0 500 8000 0 0 0 0 0 0\n---MEM---\nMemTotal: 2048000\nMemAvailable: 1024000\nMemFree: 900000\nBuffers: 1000\nCached: 50000\n---DISK---\n42% /\n---NET---\n1024 2048\n---LOAD---\n0.10 0.20 0.30 1/100 1234\n4\n"

var pubKeyRe = regexp.MustCompile(`(ssh-[a-z0-9-]+|ecdsa-sha2-[a-z0-9]+) [A-Za-z0-9+/=]+`)

func (s *MockSSHServer) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	var pty bool
	for r := range reqs {
		switch r.Type {
		case "pty-req", "env", "window-change", "signal":
			if r.Type == "pty-req" {
				pty = true
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		case "shell":
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			s.runShell(ch, pty)
			return
		case "exec":
			var p struct{ Cmd string }
			_ = ssh.Unmarshal(r.Payload, &p)
			s.logExec(p.Cmd)
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			if pty && strings.Contains(p.Cmd, "tmux new-session") {
				s.logCmd(p.Cmd)
				s.runShell(ch, pty)
				return
			}
			code := s.runExec(ch, p.Cmd)
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
			_ = ch.CloseWrite()
			// Let the client finish writing stdin (e.g. sudo password) before closing.
			timer := time.AfterFunc(2*time.Second, func() { _ = ch.Close() })
			_, _ = io.Copy(io.Discard, ch)
			timer.Stop()
			return
		case "subsystem":
			var p struct{ Name string }
			_ = ssh.Unmarshal(r.Payload, &p)
			if p.Name != "sftp" {
				_ = r.Reply(false, nil)
				continue
			}
			_ = r.Reply(true, nil)
			s.serveSFTP(ch)
			return
		default:
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}
}

func osc7(cwd string) string { return "\x1b]7;file://localhost" + cwd + "\x07" }

// runShell is a tiny line-oriented interactive shell with echo, cd+OSC 7,
// pwd, echo, whoami and exit.
func (s *MockSSHServer) runShell(ch ssh.Channel, pty bool) {
	cwd := "/"
	write := func(str string) { _, _ = io.WriteString(ch, str) }
	prompt := func() { write(osc7(cwd) + "mock$ ") }
	write("Welcome to MockSSH\r\n")
	prompt()
	var line bytes.Buffer
	buf := make([]byte, 1024)
	for {
		n, err := ch.Read(buf)
		for _, b := range buf[:n] {
			switch b {
			case '\r', '\n':
				write("\r\n")
				cmd := strings.TrimSpace(line.String())
				line.Reset()
				if cmd == "" {
					prompt()
					continue
				}
				s.logCmd(cmd)
				if cmd == "exit" || cmd == "logout" {
					return
				}
				write(s.shellCommand(cmd, &cwd))
				prompt()
			case 0x7f, 0x08:
				if line.Len() > 0 {
					line.Truncate(line.Len() - 1)
					write("\b \b")
				}
			case 0x03:
				line.Reset()
				write("^C\r\n")
				prompt()
			default:
				if b >= 0x20 {
					line.WriteByte(b)
					write(string([]byte{b}))
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *MockSSHServer) shellCommand(cmd string, cwd *string) string {
	fields := strings.Fields(cmd)
	switch fields[0] {
	case "pwd":
		return *cwd + "\r\n"
	case "whoami":
		return s.User + "\r\n"
	case "cd":
		target := "/"
		if len(fields) > 1 {
			target = fields[1]
		}
		if !strings.HasPrefix(target, "/") {
			target = path.Join(*cwd, target)
		}
		*cwd = path.Clean(target)
		return ""
	case "echo":
		return strings.TrimSpace(strings.TrimPrefix(cmd, "echo")) + "\r\n"
	}
	return fmt.Sprintf("mock: %s: command not found\r\n", fields[0])
}

// runExec emulates the few remote commands the core runs: key deploy scripts,
// the Linux metrics probe and trivial probes.
func (s *MockSSHServer) runExec(ch ssh.Channel, cmd string) int {
	switch {
	case cmd == "true" || strings.TrimSpace(cmd) == "":
		return 0
	case strings.Contains(cmd, "ERR_NO_SUDO"):
		// sshd harden/rollback/cleanup wrapper: the mock has no sshd to reconfigure.
		return 0
	case strings.Contains(cmd, "/proc/stat"):
		_, _ = io.WriteString(ch, mockMetrics)
		return 0
	case strings.Contains(cmd, "authorized_keys"):
		return s.emulateAuthorizedKeys(ch, cmd)
	default:
		if handled, code := s.emulateOpsOrBatchExec(ch, cmd); handled {
			return code
		}
	}
	_, _ = io.WriteString(ch.Stderr(), "mock: unsupported command\n")
	return 127
}
