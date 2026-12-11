package testkit

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

type tcpipForwardRequest struct {
	BindAddr string
	BindPort uint32
}

type forwardedTCPPayload struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

func (s *MockSSHServer) handleGlobalRequests(
	sc *ssh.ServerConn,
	reqs <-chan *ssh.Request,
	cfMu *sync.Mutex,
	connForwards map[string]net.Listener,
) {
	for r := range reqs {
		switch r.Type {
		case "keepalive@openssh.com":
			if r.WantReply {
				_ = r.Reply(true, nil)
			}

		case "tcpip-forward":
			var p tcpipForwardRequest
			if err := ssh.Unmarshal(r.Payload, &p); err != nil {
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
				continue
			}
			listenHost := p.BindAddr
			if listenHost == "" || listenHost == "localhost" {
				listenHost = "127.0.0.1"
			}
			ln, err := net.Listen("tcp", net.JoinHostPort(listenHost, strconv.Itoa(int(p.BindPort))))
			if err != nil {
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
				continue
			}
			actualPort := uint32(ln.Addr().(*net.TCPAddr).Port)
			key := fmt.Sprintf("%s:%d", p.BindAddr, actualPort)

			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				_ = ln.Close()
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
				continue
			}
			s.rforwards[key] = ln
			s.mu.Unlock()

			cfMu.Lock()
			connForwards[key] = ln
			cfMu.Unlock()

			if r.WantReply {
				_ = r.Reply(true, ssh.Marshal(struct{ Port uint32 }{Port: actualPort}))
			}
			s.wg.Add(1)
			go s.acceptRemoteForward(sc, ln, p.BindAddr, actualPort)

		case "cancel-tcpip-forward":
			var p tcpipForwardRequest
			if err := ssh.Unmarshal(r.Payload, &p); err == nil {
				key := fmt.Sprintf("%s:%d", p.BindAddr, p.BindPort)
				cfMu.Lock()
				rln := connForwards[key]
				delete(connForwards, key)
				cfMu.Unlock()
				s.mu.Lock()
				delete(s.rforwards, key)
				s.mu.Unlock()
				if rln != nil {
					_ = rln.Close()
				}
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}

		default:
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}
}

func (s *MockSSHServer) acceptRemoteForward(sc *ssh.ServerConn, ln net.Listener, origBindAddr string, boundPort uint32) {
	defer s.wg.Done()
	replyAddr := origBindAddr
	if net.ParseIP(replyAddr) == nil {
		replyAddr = "127.0.0.1"
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			originIP := "127.0.0.1"
			originPort := uint32(54321)
			if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
				originIP = ta.IP.String()
				if ta.Port > 0 {
					originPort = uint32(ta.Port)
				}
			}
			payload := ssh.Marshal(forwardedTCPPayload{
				Addr:       replyAddr,
				Port:       boundPort,
				OriginAddr: originIP,
				OriginPort: originPort,
			})
			ch, reqs, openErr := sc.OpenChannel("forwarded-tcpip", payload)
			if openErr != nil {
				_ = conn.Close()
				return
			}
			s.forwards.Add(1)
			go ssh.DiscardRequests(reqs)
			var cpWg sync.WaitGroup
			cpWg.Add(2)
			go func() {
				defer cpWg.Done()
				_, _ = io.Copy(ch, conn)
				_ = ch.CloseWrite()
			}()
			go func() {
				defer cpWg.Done()
				_, _ = io.Copy(conn, ch)
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}()
			cpWg.Wait()
			_ = ch.Close()
			_ = conn.Close()
		}(c)
	}
}

const (
	mockSSOutput = `tcp   LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      511        127.0.0.1:8080       0.0.0.0:*    users:(("1001ssh-api",pid=2345,fd=9))
udp   UNCONN 0      0          127.0.0.1:53         0.0.0.0:*    users:(("coredns",pid=512,fd=7))
`
	mockPSOutput = ` 2345 root      18.5  4.2 1001ssh-api
  812 root       0.4  0.8 sshd
  512 coredns    0.2  1.1 coredns
`
	mockDockerPSOutput = "a1b2c3d4e5f678901234567890abcdef\tweb-nginx\tnginx:1.27-alpine\trunning\tUp 3 hours\t0.0.0.0:80->80/tcp\n" +
		"f6e5d4c3b2a109876543210fedcba987\tcache-redis\tredis:7.4\texited\tExited (0) 10 minutes ago\t\n"
)

func (s *MockSSHServer) emulateOpsOrBatchExec(ch ssh.Channel, cmd string) (bool, int) {
	trimmed := strings.TrimSpace(cmd)

	// Ops Drawer combined/sectional inspect script
	if strings.Contains(cmd, "---GSSH_OPS_") || strings.Contains(cmd, "ss -H -tulpn") || strings.Contains(cmd, "ps -eo pid=") || strings.Contains(cmd, "docker ps -a --no-trunc") {
		var out strings.Builder
		if strings.Contains(cmd, "---GSSH_OPS_PORTS---") {
			out.WriteString("---GSSH_OPS_PORTS---\n")
			out.WriteString(mockSSOutput)
		} else if strings.Contains(cmd, "ss -H -tulpn") {
			out.WriteString(mockSSOutput)
		}
		if strings.Contains(cmd, "---GSSH_OPS_PROCS---") {
			out.WriteString("---GSSH_OPS_PROCS---\n")
			out.WriteString(mockPSOutput)
		} else if strings.Contains(cmd, "ps -eo pid=") {
			out.WriteString(mockPSOutput)
		}
		if strings.Contains(cmd, "---GSSH_OPS_DOCKER---") {
			out.WriteString("---GSSH_OPS_DOCKER---\n__DOCKER_AVAILABLE=1__\n")
			out.WriteString(mockDockerPSOutput)
		} else if strings.Contains(cmd, "docker ps -a") {
			out.WriteString(mockDockerPSOutput)
		}
		_, _ = io.WriteString(ch, out.String())
		return true, 0
	}

	// Ops Kill process
	if strings.HasPrefix(trimmed, "kill -TERM ") || strings.HasPrefix(trimmed, "kill -KILL ") {
		s.mu.Lock()
		s.killedPID = append(s.killedPID, trimmed)
		s.mu.Unlock()
		return true, 0
	}

	// Ops Docker action
	if strings.HasPrefix(trimmed, "docker start -- ") || strings.HasPrefix(trimmed, "docker stop -- ") || strings.HasPrefix(trimmed, "docker restart -- ") {
		s.mu.Lock()
		s.dockerAct = append(s.dockerAct, trimmed)
		s.mu.Unlock()
		_, _ = io.WriteString(ch, "ok\n")
		return true, 0
	}

	// Ops Docker logs
	if strings.HasPrefix(trimmed, "docker logs --tail ") {
		_, _ = io.WriteString(ch, "2026-12-07T05:00:00Z [info] nginx worker ready\n2026-12-07T05:01:00Z [info] GET /healthz 200\n")
		return true, 0
	}

	// Batch exec standard commands (echo, uname, hostname)
	if strings.HasPrefix(trimmed, "echo ") {
		msg := strings.TrimSpace(strings.TrimPrefix(trimmed, "echo "))
		msg = strings.Trim(msg, "'\"")
		_, _ = io.WriteString(ch, fmt.Sprintf("%s@%s:%d\n", msg, s.Host, s.Port))
		return true, 0
	}
	if trimmed == "uname -s" || trimmed == "uname -a" {
		_, _ = io.WriteString(ch, fmt.Sprintf("Linux mock-%d 6.12.0 x86_64 GNU/Linux\n", s.Port))
		return true, 0
	}
	if trimmed == "hostname" {
		_, _ = io.WriteString(ch, fmt.Sprintf("mock-host-%d\n", s.Port))
		return true, 0
	}
	if trimmed == "exit 42" {
		_, _ = io.WriteString(ch.Stderr(), "simulated batch failure\n")
		return true, 42
	}

	return false, 127
}
