package sshclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshkey"
	"github.com/yellowdking/1001SSH/core/vault"
	"golang.org/x/crypto/ssh"
)

func startMockExecSSHServer(
	t *testing.T,
	execHandler func(cmd string, stdin io.Reader, stdout io.Writer) int,
) (string, int, *ssh.Client) {
	t.Helper()
	pem, _, err := sshkey.GenerateKeyPair("ed25519", "probe-host", "")
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(pem))
	if err != nil {
		t.Fatalf("parse host key: %v", err)
	}
	scfg := &ssh.ServerConfig{NoClientAuth: true}
	scfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				sc, chs, reqs, hErr := ssh.NewServerConn(nc, scfg)
				if hErr != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)

				for chReq := range chs {
					if chReq.ChannelType() != "session" {
						_ = chReq.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, cr, cErr := chReq.Accept()
					if cErr != nil {
						continue
					}
					go func(ch ssh.Channel, cr <-chan *ssh.Request) {
						defer ch.Close()
						for req := range cr {
							switch req.Type {
							case "pty-req", "window-change", "env":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = io.Copy(io.Discard, ch)
								return
							case "exec":
								var payload struct {
									Command string
								}
								_ = ssh.Unmarshal(req.Payload, &payload)
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								code := 0
								if execHandler != nil {
									code = execHandler(payload.Command, ch, ch)
								}
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(&struct{ Status uint32 }{Status: uint32(code)}))
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}(ch, cr)
				}
			}(c)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	ccfg := &ssh.ClientConfig{
		User:            "root",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	cli, err := ssh.Dial("tcp", addr.String(), ccfg)
	if err != nil {
		t.Fatalf("dial mock ssh: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return addr.IP.String(), addr.Port, cli
}

func TestExecOnSessionStreamsStdinAndGetSessionServerID(t *testing.T) {
	payload := bytes.Repeat([]byte("DOCKER-LAYER-STREAM-CHUNK-0123456789\n"), 4096) // ~151 KB streamed
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	_, _, cli := startMockExecSSHServer(t, func(cmd string, stdin io.Reader, stdout io.Writer) int {
		if cmd == "docker load" {
			h := sha256.New()
			n, err := io.Copy(h, stdin)
			if err != nil {
				_, _ = io.WriteString(stdout, "err:"+err.Error())
				return 1
			}
			_, _ = io.WriteString(stdout, hex.EncodeToString(h.Sum(nil)))
			if n != int64(len(payload)) {
				return 2
			}
			return 0
		}
		_, _ = io.WriteString(stdout, "echo:"+cmd)
		return 0
	})

	mgr := NewManager(nil, nil)
	mgr.sessions["sess-stream"] = &sessionState{
		info:    models.SessionInfo{SessionID: "sess-stream", ServerID: "srv-stream-01"},
		dialRes: &DialResult{Client: cli},
		stopCh:  make(chan struct{}),
	}

	if gotSrv := mgr.GetSessionServerID("sess-stream"); gotSrv != "srv-stream-01" {
		t.Fatalf("GetSessionServerID = %q, want srv-stream-01", gotSrv)
	}

	// Stream via io.Pipe to prove ExecOnSession consumes io.Reader on the fly without pre-buffering.
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		for off := 0; off < len(payload); off += 8192 {
			end := off + 8192
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := pw.Write(payload[off:end]); err != nil {
				return
			}
		}
	}()

	out, err := mgr.ExecOnSession(context.Background(), "sess-stream", "docker load", pr, 10*time.Second)
	if err != nil {
		t.Fatalf("ExecOnSession stream failed: %v (out=%s)", err, string(out))
	}
	if strings.TrimSpace(string(out)) != wantHex {
		t.Fatalf("streamed sha256 = %q, want %q", strings.TrimSpace(string(out)), wantHex)
	}
}

func TestProbeSessionEnvAsyncAndCWDContextProbe(t *testing.T) {
	sampleCompose := strings.Join([]string{
		"name: my-stack",
		"services:",
		"  web-gateway: # front proxy",
		"    image: caddy:2-alpine",
		"    ports:",
		"      - \"443:443\"",
		"  api_worker:",
		"    image: ghcr.io/acme/worker:latest",
		"    environment:",
		"      REDIS_URL: redis://redis-cache:6379",
		"  \"redis-cache\":",
		"    image: redis:7-alpine",
		"volumes:",
		"  redis_data:",
	}, "\n")

	_, _, cli := startMockExecSSHServer(t, func(cmd string, stdin io.Reader, stdout io.Writer) int {
		switch {
		case strings.Contains(cmd, envMarkBins):
			_, _ = io.WriteString(stdout, strings.Join([]string{
				envMarkBins,
				"setip",
				"caddy",
				"tailscale",
				"rclone",
				envMarkContainers,
				"/web-gateway\trunning\tcaddy:2-alpine",
				"redis-cache\texited\tredis:7-alpine",
				"bad;name\trunning\talpine",
				envMarkImages,
				"caddy:2-alpine",
				"redis:7-alpine",
				"<none>:<none>",
				envMarkServices,
				"nginx.service",
				"caddy",
				"docker.service",
				"user@.service",
				envMarkTmux,
				"main",
				"deploy",
				envMarkPorts,
				"22",
				"443",
				"8080",
				envMarkProcs,
				"nginx",
				"caddy",
				"sshd",
				envMarkEnvVars,
				"PATH",
				"HOME",
				"DOCKER_HOST=unix:///var/run/docker.sock", // verify value is stripped to key-only!
				"123BAD",
			}, "\n")+"\n")
		case strings.Contains(cmd, cwdMarkCompose) || strings.Contains(cmd, cwdMarkGitBranches):
			if strings.Contains(cmd, cwdMarkCompose) {
				_, _ = io.WriteString(stdout, cwdMarkCompose+"\n"+sampleCompose+"\n")
			}
			if strings.Contains(cmd, cwdMarkGitBranches) {
				_, _ = io.WriteString(stdout, strings.Join([]string{
					cwdMarkGitBranches,
					"main",
					"feat/smart-ac",
					"origin/HEAD",
					"origin/main",
					"origin/release-2.3",
				}, "\n")+"\n")
			}
		}
		return 0
	})

	mgr := NewManager(nil, nil)
	sess := &sessionState{
		info:    models.SessionInfo{SessionID: "sess-env", ServerID: "srv-env"},
		dialRes: &DialResult{Client: cli},
		stopCh:  make(chan struct{}),
	}
	mgr.sessions["sess-env"] = sess

	// Safe no-op on nil dialRes session
	mgr.sessions["sess-nodial"] = &sessionState{
		info:   models.SessionInfo{SessionID: "sess-nodial"},
		stopCh: make(chan struct{}),
	}
	mgr.ProbeSessionEnvAsync("sess-nodial")

	mgr.ProbeSessionEnvAsync("sess-env")
	sess.bgWg.Wait()

	env := mgr.GetSessionAutocompleteEnv("sess-env")
	if !reflect.DeepEqual(env.PathBins, []string{"setip", "caddy", "tailscale", "rclone"}) {
		t.Fatalf("PathBins = %#v", env.PathBins)
	}
	wantCtrs := []models.ContainerHint{
		{Name: "web-gateway", State: "running", Image: "caddy:2-alpine"},
		{Name: "redis-cache", State: "exited", Image: "redis:7-alpine"},
	}
	if !reflect.DeepEqual(env.Containers, wantCtrs) {
		t.Fatalf("Containers = %#v, want %#v", env.Containers, wantCtrs)
	}
	if !reflect.DeepEqual(env.Images, []string{"caddy:2-alpine", "redis:7-alpine"}) {
		t.Fatalf("Images = %#v", env.Images)
	}
	if !reflect.DeepEqual(env.Services, []string{"nginx", "caddy", "docker"}) {
		t.Fatalf("Services = %#v", env.Services)
	}
	if !reflect.DeepEqual(env.TmuxSessions, []string{"main", "deploy"}) {
		t.Fatalf("TmuxSessions = %#v", env.TmuxSessions)
	}
	if !reflect.DeepEqual(env.ListenPorts, []string{"22", "443", "8080"}) {
		t.Fatalf("ListenPorts = %#v", env.ListenPorts)
	}
	if !reflect.DeepEqual(env.Processes, []string{"nginx", "caddy", "sshd"}) {
		t.Fatalf("Processes = %#v", env.Processes)
	}
	if !reflect.DeepEqual(env.EnvVars, []string{"PATH", "HOME", "DOCKER_HOST"}) {
		t.Fatalf("EnvVars (keys only!) = %#v", env.EnvVars)
	}

	// Probe CWD with compose.yml + .git
	mgr.ProbeCWDContextAsync("sess-env", "/opt/stack", []models.SFTPFileEntry{
		{Name: "docker-compose.yml", IsDir: false, Size: 512},
		{Name: ".git", IsDir: true},
	})
	sess.bgWg.Wait()

	env2 := mgr.GetSessionAutocompleteEnv("sess-env")
	if !reflect.DeepEqual(env2.ComposeServices, []string{"web-gateway", "api_worker", "redis-cache"}) {
		t.Fatalf("ComposeServices = %#v", env2.ComposeServices)
	}
	if !reflect.DeepEqual(env2.GitBranches, []string{"main", "feat/smart-ac", "origin/main", "origin/release-2.3"}) {
		t.Fatalf("GitBranches = %#v", env2.GitBranches)
	}

	// Moving to a plain directory clears ComposeServices and GitBranches!
	mgr.ProbeCWDContextAsync("sess-env", "/var/log", []models.SFTPFileEntry{
		{Name: "syslog", IsDir: false, Size: 1024},
	})
	sess.bgWg.Wait()

	env3 := mgr.GetSessionAutocompleteEnv("sess-env")
	if len(env3.ComposeServices) != 0 || len(env3.GitBranches) != 0 {
		t.Fatalf("expected ComposeServices and GitBranches cleared in /var/log, got %+v", env3)
	}

	// OpsInspect container sync updates autoEnv.Containers too!
	mgr.cacheSessionContainers("sess-env", []models.DockerContainerItem{
		{ID: "abcdef123456", Name: "/ops-synced-api", State: "running", Image: "golang:1.26"},
	})
	env4 := mgr.GetSessionAutocompleteEnv("sess-env")
	if len(env4.Containers) != 1 || env4.Containers[0].Name != "ops-synced-api" || env4.Containers[0].Image != "golang:1.26" {
		t.Fatalf("expected OpsInspect container sync into autoEnv.Containers, got %+v", env4.Containers)
	}
}

func TestLifecycleHooksOnSessionConnectAndCachedCWDSwitch(t *testing.T) {
	host, port, _ := startMockExecSSHServer(t, func(cmd string, stdin io.Reader, stdout io.Writer) int {
		return 0
	})

	vp := filepath.Join(t.TempDir(), "vault.gsv")
	st, err := vault.Open(vp, testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv, err := st.SaveServer(models.ServerSaveRequest{
		Name: "Hook-Host", Host: host, Port: port, Username: "root",
		AuthType: models.AuthPassword, Password: "any", DefaultRemotePath: "/var",
	})
	if err != nil {
		t.Fatal(err)
	}

	fs := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":                           {name: "/", mode: os.ModeDir | 0o755},
			"/opt":                        {name: "opt", mode: os.ModeDir | 0o755},
			"/opt/app":                    {name: "app", mode: os.ModeDir | 0o755},
			"/opt/app/docker-compose.yml": {name: "docker-compose.yml", mode: 0o644, data: []byte("services:\n  api:\n    image: nginx\n")},
			"/var":                        {name: "var", mode: os.ModeDir | 0o755},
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
	go func() {
		_ = sftpSrv.Serve()
		_ = s2cW.Close()
	}()
	sc, err := sftp.NewClientPipe(s2cR, c2sW)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c2sW.Close()
		_ = sftpSrv.Close()
		_ = s2cW.Close()
		_ = sc.Close()
	})

	mgr := NewManager(st, nil)
	mgr.SetKnownHostsPath(filepath.Join(t.TempDir(), "known_hosts"))
	mgr.sftpDial = func(sessionID string) (*sftp.Client, error) {
		return sc, nil
	}
	defer mgr.CloseAll()

	connectCh := make(chan [2]string, 4)
	var cwdMu sync.Mutex
	var cwdDirs []string
	cwdCh := make(chan string, 8)

	mgr.SetLifecycleHooks(
		func(sessionID, serverID string) {
			connectCh <- [2]string{sessionID, serverID}
		},
		func(sessionID, serverID, dir string, entries []models.SFTPFileEntry) {
			cwdMu.Lock()
			cwdDirs = append(cwdDirs, dir)
			cwdMu.Unlock()
			cwdCh <- dir
		},
	)

	info, err := mgr.Connect(context.Background(), srv.ID, 80, 24)
	if err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-connectCh:
		if got[0] != info.SessionID || got[1] != srv.ID {
			t.Fatalf("onSessionConnected got %v, want [%s %s]", got, info.SessionID, srv.ID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for onSessionConnected hook")
	}

	// Wait for initial CWD discovery
	select {
	case <-cwdCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial onCWDDiscovered hook")
	}

	// Pre-populate /opt/app into dirCache while CWD is NOT /opt/app
	_ = mgr.WaitCachedDirEntries(info.SessionID, "/opt/app", time.Second)

	// Drain any earlier events
	for len(cwdCh) > 0 {
		<-cwdCh
	}

	// Switch CWD to already-cached /opt/app via SetSessionCWD -> MUST fire onCWDDiscovered!
	mgr.SetSessionCWD(info.SessionID, "/opt/app")
	select {
	case gotDir := <-cwdCh:
		if gotDir != "/opt/app" {
			t.Fatalf("expected onCWDDiscovered for cached /opt/app, got %q", gotDir)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("onCWDDiscovered did NOT fire when switching currentDir to an already-cached directory!")
	}
}

func TestOSDetectionParsingAndLocalCacheIsolation(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"ubuntu", "__GSSH_OS__\nLinux\nID=ubuntu\nID_LIKE=debian\n__GSSH_BINS__\nls\n", "ubuntu"},
		{"debian", "__GSSH_OS__\nLinux\nID=\"debian\"\n__GSSH_BINS__\n", "debian"},
		{"rocky", "__GSSH_OS__\nLinux\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n__GSSH_BINS__\n", "rocky"},
		{"almalinux", "__GSSH_OS__\nLinux\nID=\"almalinux\"\n__GSSH_BINS__\n", "alma"},
		{"alpine", "__GSSH_OS__\nLinux\nID=alpine\n__GSSH_BINS__\n", "alpine"},
		{"openwrt", "__GSSH_OS__\nLinux\nID=\"openwrt\"\n__GSSH_BINS__\n", "openwrt"},
		{"macos", "__GSSH_OS__\nDarwin\n__GSSH_BINS__\n", "macos"},
		{"freebsd", "__GSSH_OS__\nFreeBSD\n__GSSH_BINS__\n", "freebsd"},
		{"windows", "__GSSH_OS__\nMINGW64_NT-10.0\n__GSSH_BINS__\n", "windows"},
		{"generic-linux", "__GSSH_OS__\nLinux\nID=customdistro\nID_LIKE=debian\n__GSSH_BINS__\n", "linux"},
		{"unknown-network-device", "Invalid command\n", ""},
	}
	for _, tc := range cases {
		if got := parseDetectedOSFromProbeOutput(tc.raw); got != tc.want {
			t.Errorf("%s: parseDetectedOSFromProbeOutput = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Verify local-only cache persistence, target signature invalidation, and lock memory wipe.
	dir := t.TempDir()
	st, err := vault.Open(filepath.Join(dir, "vault.gsv"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := st.SaveServer(models.ServerSaveRequest{
		Name: "Edge", Host: "10.0.0.10", Port: 22, Username: "root", AuthType: models.AuthPassword, Password: "pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	var gotEvents []models.HostOSEvent
	sink := &funcEventSink{fn: func(ev string, data ...any) {
		if ev == "host:os" && len(data) == 1 {
			if he, ok := data[0].(models.HostOSEvent); ok {
				gotEvents = append(gotEvents, he)
			}
		}
	}}
	mgr := NewManager(st, sink)
	mgr.knownHostsPathFn = func() string { return filepath.Join(dir, "known_hosts") }

	mgr.RecordDetectedOS(srv.ID, "ubuntu")
	if len(gotEvents) != 1 || gotEvents[0].OSID != "ubuntu" || gotEvents[0].ServerID != srv.ID {
		t.Fatalf("expected single host:os event, got %+v", gotEvents)
	}
	// Duplicate record must not emit again.
	mgr.RecordDetectedOS(srv.ID, "ubuntu")
	if len(gotEvents) != 1 {
		t.Fatalf("duplicate RecordDetectedOS should not re-emit: %+v", gotEvents)
	}
	// Empty/unknown must NOT wipe valid cache.
	mgr.RecordDetectedOS(srv.ID, "")
	// Simulate lock wipe + reload from local disk file.
	mgr.ClearOSCacheMemory()
	views := st.ListServers()
	mgr.AttachDetectedOS(views)
	if len(views) != 1 || views[0].DetectedOS != "ubuntu" {
		t.Fatalf("expected persisted OS attached after memory clear, got %+v", views)
	}
	// Editing host target must invalidate stale cached OS automatically via signature mismatch.
	views[0].Host = "10.0.0.99"
	views[0].DetectedOS = ""
	mgr.AttachDetectedOS(views)
	if views[0].DetectedOS != "" {
		t.Fatalf("expected stale cached OS invalidated after host change, got %q", views[0].DetectedOS)
	}
	// Deleting server removes cached entry.
	mgr.DeleteDetectedOS(srv.ID)
	mgr.ClearOSCacheMemory()
	views2 := st.ListServers()
	mgr.AttachDetectedOS(views2)
	if views2[0].DetectedOS != "" {
		t.Fatalf("expected deleted OS cache empty, got %q", views2[0].DetectedOS)
	}

	// Desktop production path: knownHostsPathFn is nil, so os_cache.json falls back to vault dir
	// and must survive CloseAll/ClearOSCacheMemory (lock -> unlock).
	desktopMgr := NewManager(st, nil)
	desktopMgr.RecordDetectedOS(srv.ID, "debian")
	desktopMgr.CloseAll()
	views3 := st.ListServers()
	desktopMgr.AttachDetectedOS(views3)
	if len(views3) != 1 || views3[0].DetectedOS != "debian" {
		t.Fatalf("expected OS cache persisted via vault dir across CloseAll (lock/unlock), got %+v", views3)
	}
}

type funcEventSink struct {
	fn func(string, ...any)
}

func (f *funcEventSink) Emit(eventName string, data ...any) {
	if f.fn != nil {
		f.fn(eventName, data...)
	}
}
