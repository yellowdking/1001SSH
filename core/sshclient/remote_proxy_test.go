package sshclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"golang.org/x/crypto/ssh"
)

type recordingPTYWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *recordingPTYWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *recordingPTYWriter) Close() error { return nil }

func (w *recordingPTYWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// startReverseForwardTestSSHServer spins up an in-process SSH server supporting either:
//   - "tcpip-forward" (when allowTCPForward == true)
//   - or "session" exec simulating `python3 -u -c` loopback multiplexer (when allowTCPForward == false && enableStdioPyBridge == true).
func startReverseForwardTestSSHServer(
	t *testing.T,
	allowTCPForward bool,
	enableStdioPyBridge bool,
) *ssh.Client {
	t.Helper()
	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "host", "")
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatalf("parse host key: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pass) == "pw" {
				return nil, nil
			}
			return nil, errors.New("bad auth")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh server: %v", err)
	}

	var fwdMu sync.Mutex
	fwdListeners := make(map[int]net.Listener)

	cleanupAll := func() {
		_ = ln.Close()
		fwdMu.Lock()
		for _, fl := range fwdListeners {
			_ = fl.Close()
		}
		clear(fwdListeners)
		fwdMu.Unlock()
	}
	t.Cleanup(cleanupAll)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(rawConn net.Conn) {
				defer rawConn.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(rawConn, srvCfg)
				if err != nil {
					return
				}
				defer sConn.Close()

				// Handle global requests (tcpip-forward / cancel-tcpip-forward)
				go func() {
					for req := range reqs {
						switch req.Type {
						case "tcpip-forward":
							if !allowTCPForward {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							var fwdReq struct {
								BindAddr string
								BindPort uint32
							}
							if err := ssh.Unmarshal(req.Payload, &fwdReq); err != nil {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							bindHost := fwdReq.BindAddr
							if bindHost == "" {
								bindHost = "127.0.0.1"
							}
							fl, lErr := net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(int(fwdReq.BindPort))))
							if lErr != nil {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							allocPort := fl.Addr().(*net.TCPAddr).Port
							fwdMu.Lock()
							fwdListeners[allocPort] = fl
							fwdMu.Unlock()

							if req.WantReply {
								var respPayload []byte
								if fwdReq.BindPort == 0 {
									respPayload = ssh.Marshal(struct{ Port uint32 }{Port: uint32(allocPort)})
								}
								_ = req.Reply(true, respPayload)
							}

							go func(listener net.Listener, bAddr string, bPort int) {
								defer listener.Close()
								for {
									rc, aErr := listener.Accept()
									if aErr != nil {
										return
									}
									go func(tcpConn net.Conn) {
										origTCP, _ := tcpConn.RemoteAddr().(*net.TCPAddr)
										origIP := "127.0.0.1"
										origPort := 12345
										if origTCP != nil {
											origIP = origTCP.IP.String()
											origPort = origTCP.Port
										}
										openPayload := ssh.Marshal(struct {
											Addr       string
											Port       uint32
											OriginAddr string
											OriginPort uint32
										}{
											Addr:       bAddr,
											Port:       uint32(bPort),
											OriginAddr: origIP,
											OriginPort: uint32(origPort),
										})
										ch, chReqs, oErr := sConn.OpenChannel("forwarded-tcpip", openPayload)
										if oErr != nil {
											_ = tcpConn.Close()
											return
										}
										go ssh.DiscardRequests(chReqs)
										var wg sync.WaitGroup
										wg.Add(2)
										go func() {
											defer wg.Done()
											_, _ = io.Copy(ch, tcpConn)
											_ = ch.CloseWrite()
										}()
										go func() {
											defer wg.Done()
											_, _ = io.Copy(tcpConn, ch)
											if cw, ok := tcpConn.(interface{ CloseWrite() error }); ok {
												_ = cw.CloseWrite()
											}
										}()
										wg.Wait()
										_ = ch.Close()
										_ = tcpConn.Close()
									}(rc)
								}
							}(fl, fwdReq.BindAddr, allocPort)

						case "cancel-tcpip-forward":
							var cancelReq struct {
								BindAddr string
								BindPort uint32
							}
							if err := ssh.Unmarshal(req.Payload, &cancelReq); err == nil {
								fwdMu.Lock()
								if fl, ok := fwdListeners[int(cancelReq.BindPort)]; ok {
									_ = fl.Close()
									delete(fwdListeners, int(cancelReq.BindPort))
								}
								fwdMu.Unlock()
							}
							if req.WantReply {
								_ = req.Reply(true, nil)
							}

						default:
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}
				}()

				// Handle session channels (for python3 stdio bridge fallback or shell commands)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, aErr := newChan.Accept()
					if aErr != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer channel.Close()
						for req := range requests {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								continue
							}
							var execPayload struct{ Command string }
							_ = ssh.Unmarshal(req.Payload, &execPayload)
							if strings.HasPrefix(execPayload.Command, "python3 -u -c ") {
								if !enableStdioPyBridge {
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
									_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 127}))
									return
								}
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								serveSimulatedPythonStdioBridge(channel)
								return
							}
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}(ch, chReqs)
				}
			}(c)
		}
	}()

	cliCfg := &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("pw")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	cli, err := ssh.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		t.Fatalf("ssh.Dial failed: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

// serveSimulatedPythonStdioBridge implements the exact framing protocol of pythonStdioBridgeScript in Go
// so unit tests run portably even on machines without python3 on PATH!
func serveSimulatedPythonStdioBridge(ch ssh.Channel) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var writeMu sync.Mutex
	sendFrame := func(cid uint32, cmd uint8, data []byte) error {
		var hdr [9]byte
		binary.BigEndian.PutUint32(hdr[0:4], cid)
		hdr[4] = cmd
		binary.BigEndian.PutUint32(hdr[5:9], uint32(len(data)))
		writeMu.Lock()
		defer writeMu.Unlock()
		if _, err := ch.Write(hdr[:]); err != nil {
			return err
		}
		if len(data) > 0 {
			if _, err := ch.Write(data); err != nil {
				return err
			}
		}
		return nil
	}

	writeMu.Lock()
	_, _ = fmt.Fprintf(ch, "PORT=%d\n", port)
	writeMu.Unlock()

	var connsMu sync.Mutex
	conns := make(map[uint32]net.Conn)
	var nextID uint32 = 1

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			cid := nextID
			nextID++
			conns[cid] = c
			connsMu.Unlock()

			_ = sendFrame(cid, stdioBridgeCmdOpen, nil)
			go func(id uint32, sock net.Conn) {
				buf := make([]byte, 16*1024)
				for {
					n, rErr := sock.Read(buf)
					if n > 0 {
						if sendFrame(id, stdioBridgeCmdData, buf[:n]) != nil {
							break
						}
					}
					if rErr != nil {
						break
					}
				}
				connsMu.Lock()
				delete(conns, id)
				connsMu.Unlock()
				_ = sock.Close()
				_ = sendFrame(id, stdioBridgeCmdClose, nil)
			}(cid, c)
		}
	}()

	var hdr [9]byte
	for {
		if _, err := io.ReadFull(ch, hdr[:]); err != nil {
			break
		}
		cid := binary.BigEndian.Uint32(hdr[0:4])
		cmd := hdr[4]
		length := binary.BigEndian.Uint32(hdr[5:9])
		var payload []byte
		if length > 0 {
			payload = make([]byte, length)
			if _, err := io.ReadFull(ch, payload); err != nil {
				break
			}
		}
		connsMu.Lock()
		sock := conns[cid]
		connsMu.Unlock()
		if sock == nil {
			continue
		}
		if cmd == stdioBridgeCmdData && len(payload) > 0 {
			_, _ = sock.Write(payload)
		} else if cmd == stdioBridgeCmdClose {
			connsMu.Lock()
			delete(conns, cid)
			connsMu.Unlock()
			_ = sock.Close()
		}
	}

	connsMu.Lock()
	for id, sock := range conns {
		_ = sock.Close()
		delete(conns, id)
	}
	connsMu.Unlock()
}

func startCustomExecSSHServer(
	t *testing.T,
	onExec func(cmd string, stdin []byte) (stdout string, exitCode uint32),
) *ssh.Client {
	t.Helper()
	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "host", "")
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(rawConn net.Conn) {
				defer rawConn.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(rawConn, srvCfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, aErr := newChan.Accept()
					if aErr != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer channel.Close()
						for req := range requests {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								continue
							}
							var execPayload struct{ Command string }
							_ = ssh.Unmarshal(req.Payload, &execPayload)
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							inBytes, _ := io.ReadAll(channel)
							outStr, code := onExec(execPayload.Command, inBytes)
							if outStr != "" {
								_, _ = io.WriteString(channel, outStr)
							}
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: code}))
							return
						}
					}(ch, chReqs)
				}
			}(c)
		}
	}()

	cli, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("pw")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestBuildProxySystemUpdateCommandSudoSafeAndMultiDistro(t *testing.T) {
	upgradeCmd := BuildProxySystemUpdateCommand(31280, "upgrade")
	for _, needle := range []string{
		`_GP="http://127.0.0.1:31280"`,
		`_GS="socks5h://127.0.0.1:31280"`,
		`$_SUDO env http_proxy="$_GP" https_proxy="$_GP"`,
		`-o Acquire::http::Proxy="$_GP" -o Acquire::https::Proxy="$_GP"`,
		`DEBIAN_FRONTEND=noninteractive`,
		`apt-get`,
		`dnf --setopt=proxy="$_GP" upgrade -y`,
		`yum --setopt=proxy="$_GP" update -y`,
		`apk update`,
		`apk upgrade`,
		`pacman -Syu --noconfirm`,
	} {
		if !strings.Contains(upgradeCmd, needle) {
			t.Fatalf("upgrade command missing %q:\n%s", needle, upgradeCmd)
		}
	}

	refreshCmd := BuildProxySystemUpdateCommand(31280, "refresh")
	if strings.Contains(refreshCmd, "upgrade -y") || !strings.Contains(refreshCmd, "dnf --setopt=proxy=\"$_GP\" makecache") || !strings.Contains(refreshCmd, "pacman -Sy") {
		t.Fatalf("unexpected refresh command:\n%s", refreshCmd)
	}
}

func TestSessionRemoteProxyLifecycleSSHReverseStdioFallbackAndStreamingDownload(t *testing.T) {
	// Target HTTP server hosting a GitHub-like install script and a binary file
	scriptBody := "#!/usr/bin/env bash\necho 'hello from github script via proxy'\n"
	binBody := bytes.Repeat([]byte("GRAVITYSSH-V250-DATA-"), 4096) // ~86 KiB (multiple 32KB chunks)

	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repo/install.sh":
			w.Header().Set("Content-Length", strconv.Itoa(len(scriptBody)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(scriptBody))
		case "/releases/tool.tar.gz":
			w.Header().Set("Content-Length", strconv.Itoa(len(binBody)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(binBody)
		case "/apt/InRelease":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Suite: bookworm"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer originSrv.Close()

	// 1. Test SSH reverse port forwarding ("ssh-reverse") + env injection + HTTP request through remote port + Disconnect cleanup!
	sshCli := startReverseForwardTestSSHServer(t, true, false)
	sink := &v221EventSink{}
	mgr := NewManager(nil, sink)
	mgr.SetAllowLoopbackProxyTargetForTest(true)

	fs := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":     {name: "/", mode: os.ModeDir | 0o755},
			"/tmp":  {name: "tmp", mode: os.ModeDir | 0o755},
			"/root": {name: "root", mode: os.ModeDir | 0o755},
		},
	}
	lfs := &dirListingFS{memRWFS: fs}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	sftpSrv := sftp.NewRequestServer(rwPipe{c2sR, s2cW}, sftp.Handlers{
		FileGet:  lfs,
		FilePut:  lfs,
		FileCmd:  lfs,
		FileList: lfs,
	})
	sftpDone := make(chan struct{})
	go func() {
		defer close(sftpDone)
		_ = sftpSrv.Serve()
		_ = s2cW.Close()
	}()
	sftpCli, sftpInitErr := sftp.NewClientPipe(
		s2cR, c2sW,
		sftp.UseConcurrentReads(true),
		sftp.UseConcurrentWrites(true),
		sftp.MaxConcurrentRequestsPerFile(sftpMaxConcurrentRequestsPerFile),
	)
	if sftpInitErr != nil {
		t.Fatal(sftpInitErr)
	}
	t.Cleanup(func() {
		_ = sftpCli.Close()
		_ = c2sW.Close()
		_ = c2sR.Close()
		<-sftpDone
		_ = s2cR.Close()
	})
	ptyIn := &recordingPTYWriter{}
	stopCh := make(chan struct{})

	mgr.mu.Lock()
	mgr.sessions["sess-rev"] = &sessionState{
		info: models.SessionInfo{
			SessionID: "sess-rev",
			ServerID:  "srv-1",
			Status:    "connected",
			HomeDir:   "/root",
		},
		dialRes:    &DialResult{Client: sshCli},
		sftpClient: sftpCli,
		stdin:      ptyIn,
		stopCh:     stopCh,
		currentDir: "/root",
	}
	mgr.mu.Unlock()

	getCfg := func() models.ProxyConfig {
		return models.ProxyConfig{Type: models.ProxyNone}
	}

	st, err := mgr.StartSessionRemoteProxy(context.Background(), "sess-rev", true, getCfg)
	if err != nil {
		t.Fatalf("StartSessionRemoteProxy (ssh-reverse) failed: %v", err)
	}
	if !st.Enabled || st.Transport != "ssh-reverse" || st.ListenPort <= 0 || st.ViaAppProxy {
		t.Fatalf("unexpected RemoteProxyStatus: %+v", st)
	}
	if !strings.Contains(ptyIn.String(), "export http_proxy="+st.HTTPProxyURL) || !strings.Contains(ptyIn.String(), "all_proxy="+st.SOCKSProxyURL) {
		t.Fatalf("expected proxy export written to PTY, got %q", ptyIn.String())
	}

	// Simulate remote server apt/curl making an HTTP request through http://127.0.0.1:<ListenPort>
	pURL, _ := url.Parse(st.HTTPProxyURL)
	remoteHTTPCli := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pURL)},
		Timeout:   5 * time.Second,
	}
	aptResp, err := remoteHTTPCli.Get(originSrv.URL + "/apt/InRelease")
	if err != nil {
		t.Fatalf("GET through ssh-reverse mixed proxy failed: %v", err)
	}
	aptData, _ := io.ReadAll(aptResp.Body)
	_ = aptResp.Body.Close()
	if string(aptData) != "Suite: bookworm" {
		t.Fatalf("unexpected response through ssh-reverse proxy: %q", string(aptData))
	}

	liveSt := mgr.GetSessionRemoteProxyStatus("sess-rev")
	if !liveSt.Enabled || liveSt.BytesTransferred <= 0 {
		t.Fatalf("expected live status with BytesTransferred > 0, got %+v", liveSt)
	}

	// 2. Test RunProxySystemUpdate sends command to PTY
	if _, err := mgr.RunProxySystemUpdate(context.Background(), "sess-rev", "upgrade", getCfg); err != nil {
		t.Fatalf("RunProxySystemUpdate failed: %v", err)
	}
	if !strings.Contains(ptyIn.String(), "Acquire::http::Proxy=") {
		t.Fatalf("expected apt-get proxy update command in PTY, got %q", ptyIn.String())
	}

	// 3. Test ProxyDownloadToServer (binary file to CWD + GitHub script executeInTerminal=true)
	var (
		progMu     sync.Mutex
		progEvents []models.ProxyDownloadProgressEvent
	)
	binRes, err := mgr.ProxyDownloadToServer(context.Background(), "sess-rev", models.ProxyDownloadRequest{
		SessionID:         "sess-rev",
		URL:               originSrv.URL + "/releases/tool.tar.gz",
		ExecuteInTerminal: false,
	}, getCfg, func(ev models.ProxyDownloadProgressEvent) {
		progMu.Lock()
		progEvents = append(progEvents, ev)
		progMu.Unlock()
	})
	if err != nil {
		t.Fatalf("ProxyDownloadToServer (binary) failed: %v", err)
	}
	if binRes.SavedPath != "/root/tool.tar.gz" || binRes.BytesWritten != int64(len(binBody)) || binRes.Executed {
		t.Fatalf("unexpected binary download result: %+v", binRes)
	}
	fs.mu.Lock()
	savedBinNode := fs.nodes["/root/tool.tar.gz"]
	fs.mu.Unlock()
	if savedBinNode == nil || !bytes.Equal(savedBinNode.data, binBody) {
		t.Fatal("remote SFTP file bytes mismatch after ProxyDownloadToServer")
	}
	progMu.Lock()
	progSnap := append([]models.ProxyDownloadProgressEvent(nil), progEvents...)
	progMu.Unlock()
	if len(progSnap) < 2 || !progSnap[len(progSnap)-1].Done || progSnap[len(progSnap)-1].Percent != 100 {
		t.Fatalf("expected initial + 100%% done progress events, got %+v", progSnap)
	}

	scriptRes, err := mgr.ProxyDownloadToServer(context.Background(), "sess-rev", models.ProxyDownloadRequest{
		SessionID:         "sess-rev",
		URL:               originSrv.URL + "/repo/install.sh",
		ExecuteInTerminal: true,
		ScriptArgs:        "--fast",
	}, getCfg, nil)
	if err != nil {
		t.Fatalf("ProxyDownloadToServer (script exec) failed: %v", err)
	}
	if !scriptRes.Executed || !strings.HasPrefix(scriptRes.SavedPath, "/tmp/gssh_script_") || !strings.HasSuffix(scriptRes.SavedPath, "_install.sh") {
		t.Fatalf("unexpected script exec result: %+v", scriptRes)
	}
	fs.mu.Lock()
	savedScriptNode := fs.nodes[scriptRes.SavedPath]
	fs.mu.Unlock()
	if savedScriptNode == nil || savedScriptNode.mode.Perm() != 0o755 || string(savedScriptNode.data) != scriptBody {
		t.Fatalf("expected 0755 executable script saved on remote server, got %+v", savedScriptNode)
	}
	if !strings.Contains(ptyIn.String(), "bash '"+scriptRes.SavedPath+"' --fast\r") {
		t.Fatalf("expected bash execution command with proxy env in PTY, got %q", ptyIn.String())
	}

	// Stop with unsetEnv=true
	stoppedSt, err := mgr.StopSessionRemoteProxy("sess-rev", true)
	if err != nil || stoppedSt.Enabled {
		t.Fatalf("StopSessionRemoteProxy failed: st=%+v err=%v", stoppedSt, err)
	}
	if !strings.Contains(ptyIn.String(), "unset http_proxy https_proxy") {
		t.Fatalf("expected unset proxy vars written to PTY")
	}

	// Re-start and verify automatic teardown on mgr.Disconnect("sess-rev")
	reStarted, err := mgr.StartSessionRemoteProxy(context.Background(), "sess-rev", false, getCfg)
	if err != nil || !reStarted.Enabled {
		t.Fatalf("re-start proxy failed: %+v %v", reStarted, err)
	}
	mgr.Disconnect("sess-rev")
	if afterDisc := mgr.GetSessionRemoteProxyStatus("sess-rev"); afterDisc.Enabled {
		t.Fatalf("expected session remote proxy automatically torn down on Disconnect, got %+v", afterDisc)
	}
	if sink.count("proxy:session-status") < 3 {
		t.Fatalf("expected proxy:session-status events emitted across start/stop/disconnect, got %d", sink.count("proxy:session-status"))
	}

	// 4. Test Fallback transport ("stdio-bridge") when sshd rejects tcpip-forward!
	sshCliNoFwd := startReverseForwardTestSSHServer(t, false, true)
	mgr2 := NewManager(nil, nil)
	mgr2.SetAllowLoopbackProxyTargetForTest(true)
	mgr2.mu.Lock()
	mgr2.sessions["sess-stdio"] = &sessionState{
		info:       models.SessionInfo{SessionID: "sess-stdio", Status: "connected"},
		dialRes:    &DialResult{Client: sshCliNoFwd},
		stdin:      &recordingPTYWriter{},
		stopCh:     make(chan struct{}),
		currentDir: "/tmp",
	}
	mgr2.mu.Unlock()
	t.Cleanup(mgr2.CloseAll)

	fbSt, err := mgr2.StartSessionRemoteProxy(context.Background(), "sess-stdio", false, getCfg)
	if err != nil {
		t.Fatalf("StartSessionRemoteProxy stdio-bridge fallback failed: %v", err)
	}
	if !fbSt.Enabled || fbSt.Transport != "stdio-bridge" || fbSt.ListenPort <= 0 {
		t.Fatalf("expected stdio-bridge fallback status, got %+v", fbSt)
	}
	fbProxyURL, _ := url.Parse(fbSt.HTTPProxyURL)
	fbClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(fbProxyURL)},
		Timeout:   5 * time.Second,
	}
	fbResp, err := fbClient.Get(originSrv.URL + "/apt/InRelease")
	if err != nil {
		t.Fatalf("HTTP GET over stdio-bridge multiplexer failed: %v", err)
	}
	fbBytes, _ := io.ReadAll(fbResp.Body)
	_ = fbResp.Body.Close()
	if string(fbBytes) != "Suite: bookworm" {
		t.Fatalf("unexpected body over stdio-bridge: %q", string(fbBytes))
	}

	// 5. Verify SSH stdin fallback in ProxyDownloadToServer when SFTP subsystem is unavailable on the server!
	var (
		execMu         sync.Mutex
		sshCatReceived []byte
		sawChmod755    bool
	)
	sshCliNoSFTP := startCustomExecSSHServer(t, func(cmd string, stdin []byte) (string, uint32) {
		if strings.Contains(cmd, "cat > ") {
			execMu.Lock()
			sshCatReceived = append([]byte(nil), stdin...)
			if strings.Contains(cmd, "chmod 0755") {
				sawChmod755 = true
			}
			execMu.Unlock()
			return "", 0
		}
		return "", 0
	})
	mgrNoSFTP := NewManager(nil, nil)
	mgrNoSFTP.sftpDial = func(sessionID string) (*sftp.Client, error) {
		return nil, errors.New("sftp subsystem disabled")
	}
	mgrNoSFTP.mu.Lock()
	mgrNoSFTP.sessions["sess-nosftp"] = &sessionState{
		info:       models.SessionInfo{SessionID: "sess-nosftp", Status: "connected"},
		dialRes:    &DialResult{Client: sshCliNoSFTP},
		stdin:      &recordingPTYWriter{},
		stopCh:     make(chan struct{}),
		currentDir: "/opt",
	}
	mgrNoSFTP.mu.Unlock()
	t.Cleanup(mgrNoSFTP.CloseAll)

	fbDLRes, err := mgrNoSFTP.ProxyDownloadToServer(context.Background(), "sess-nosftp", models.ProxyDownloadRequest{
		SessionID: "sess-nosftp",
		URL:       originSrv.URL + "/repo/install.sh",
		DestPath:  "/opt/deploy/",
	}, getCfg, nil)
	if err != nil {
		t.Fatalf("ProxyDownloadToServer SSH stdin fallback failed: %v", err)
	}
	execMu.Lock()
	gotChmod755 := sawChmod755
	gotCatBody := string(sshCatReceived)
	execMu.Unlock()
	if fbDLRes.SavedPath != "/opt/deploy/install.sh" || !gotChmod755 || gotCatBody != scriptBody {
		t.Fatalf("unexpected SSH fallback result: res=%+v chmod755=%v body=%q", fbDLRes, gotChmod755, gotCatBody)
	}

	// 6. Verify clean Chinese error when BOTH tcpip-forward AND python3 are unavailable!
	sshCliNeither := startReverseForwardTestSSHServer(t, false, false)
	mgr3 := NewManager(nil, nil)
	mgr3.mu.Lock()
	mgr3.sessions["sess-none"] = &sessionState{
		info:    models.SessionInfo{SessionID: "sess-none", Status: "connected"},
		dialRes: &DialResult{Client: sshCliNeither},
		stopCh:  make(chan struct{}),
	}
	mgr3.mu.Unlock()
	if _, err := mgr3.StartSessionRemoteProxy(context.Background(), "sess-none", false, getCfg); err == nil || !strings.Contains(err.Error(), "服务器禁用了 TCP 转发且未安装 python3") {
		t.Fatalf("expected clean Chinese fallback error, got %v", err)
	}
}
