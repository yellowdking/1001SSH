package sshclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"github.com/yellowdking/GravitySSH/core/vault"
	"golang.org/x/crypto/ssh"
)

type v221EventSink struct {
	mu     sync.Mutex
	events []struct {
		name string
		data any
	}
}

func (c *v221EventSink) Emit(name string, data ...any) {
	var d any
	if len(data) > 0 {
		d = data[0]
	}
	c.mu.Lock()
	c.events = append(c.events, struct {
		name string
		data any
	}{name: name, data: d})
	c.mu.Unlock()
}

func (c *v221EventSink) count(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ev := range c.events {
		if ev.name == name {
			n++
		}
	}
	return n
}

func (c *v221EventSink) lastMap(name string) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.events) - 1; i >= 0; i-- {
		if c.events[i].name == name {
			if m, ok := c.events[i].data.(map[string]string); ok {
				return m
			}
		}
	}
	return nil
}

type dirListingFS struct {
	*memRWFS
}

func (d *dirListingFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	if r.Method == "List" {
		d.mu.Lock()
		defer d.mu.Unlock()
		clean := path.Clean(r.Filepath)
		if _, ok := d.nodes[clean]; !ok {
			return nil, os.ErrNotExist
		}
		var out fiList
		for p, node := range d.nodes {
			if p != clean && path.Dir(p) == clean {
				out = append(out, node)
			}
		}
		return out, nil
	}
	return d.memRWFS.Filelist(r)
}

func newInMemorySFTPClient(t *testing.T, fs *memRWFS) *sftp.Client {
	t.Helper()
	lfs := &dirListingFS{memRWFS: fs}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv := sftp.NewRequestServer(rwPipe{c2sR, s2cW}, sftp.Handlers{
		FileGet:  lfs,
		FilePut:  lfs,
		FileCmd:  lfs,
		FileList: lfs,
	})
	go func() { _ = srv.Serve() }()
	cli, err := sftp.NewClientPipe(
		s2cR, c2sW,
		sftp.UseConcurrentReads(true),
		sftp.UseConcurrentWrites(true),
		sftp.MaxConcurrentRequestsPerFile(sftpMaxConcurrentRequestsPerFile),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c2sW.Close()
		_ = srv.Close()
		_ = s2cW.Close()
		_ = cli.Close()
		_ = c2sR.Close()
		_ = s2cR.Close()
	})
	return cli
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

func TestAsyncStatValidationOnGuessedCDAndWaitCachedDirEntries(t *testing.T) {
	fs := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":               {name: "/", mode: os.ModeDir | 0o755},
			"/var":            {name: "var", mode: os.ModeDir | 0o755},
			"/var/log":        {name: "log", mode: os.ModeDir | 0o755},
			"/var/log/syslog": {name: "syslog", mode: 0o644, data: []byte("ok")},
		},
	}
	sc := newInMemorySFTPClient(t, fs)
	sink := &v221EventSink{}
	mgr := NewManager(nil, sink)
	var dialCalls atomic.Int32
	mgr.sftpDial = func(sessionID string) (*sftp.Client, error) {
		dialCalls.Add(1)
		return sc, nil
	}

	sess := &sessionState{
		info:       models.SessionInfo{SessionID: "s-cwd", HomeDir: "/"},
		stopCh:     make(chan struct{}),
		currentDir: "/",
		dirCache:   make(map[string]dirCacheEntry),
	}
	mgr.sessions["s-cwd"] = sess

	// 1. WaitCachedDirEntries lazily initializes SFTP via getSFTP even before sftpClient is attached!
	entries := mgr.WaitCachedDirEntries("s-cwd", "/var/log", 500*time.Millisecond)
	if dialCalls.Load() == 0 || len(entries) != 1 || entries[0].Name != "syslog" {
		t.Fatalf("expected lazy SFTP warmup via WaitCachedDirEntries, dialCalls=%d entries=%+v", dialCalls.Load(), entries)
	}

	// 2. Partial Tab-completed stdin guess `cd /var/l` fails Stat -> NEVER clobbers currentDir or emits session:cwd!
	beforeEvents := sink.count("session:cwd")
	mgr.updateCWDFromCommand(sess, "cd /var/l")
	sess.bgWg.Wait()
	if got := mgr.GetSessionCWD("s-cwd"); got != "/" {
		t.Fatalf("bogus partial cd /var/l clobbered currentDir: %q", got)
	}
	if sink.count("session:cwd") != beforeEvents {
		t.Fatalf("bogus partial cd /var/l emitted session:cwd unexpectedly")
	}

	// 3. Valid `cd /var/log` on non-OSC7 server passes async Stat -> updates currentDir & emits session:cwd!
	mgr.updateCWDFromCommand(sess, "cd /var/log")
	sess.bgWg.Wait()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && sink.lastMap("session:cwd") == nil {
		time.Sleep(10 * time.Millisecond)
	}
	if got := mgr.GetSessionCWD("s-cwd"); got != "/var/log" {
		t.Fatalf("expected valid cd /var/log to update CWD to /var/log, got %q", got)
	}
	if m := sink.lastMap("session:cwd"); m["path"] != "/var/log" || m["cwd"] != "/var/log" {
		t.Fatalf("unexpected session:cwd payload: %+v", m)
	}

	// 4. Authoritative OSC 7 updates CWD even for cd - / shell history / variables
	mgr.handleOSC7CWD(sess, "/var")
	sess.bgWg.Wait()
	if got := mgr.GetSessionCWD("s-cwd"); got != "/var" {
		t.Fatalf("expected OSC 7 to update CWD to /var, got %q", got)
	}
}

func TestV222DirReadyReactiveEventZeroMsCachedCDAndContainerCache(t *testing.T) {
	fs := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":               {name: "/", mode: os.ModeDir | 0o755},
			"/var":            {name: "var", mode: os.ModeDir | 0o755},
			"/var/log":        {name: "log", mode: os.ModeDir | 0o755},
			"/var/log/nginx":  {name: "nginx", mode: os.ModeDir | 0o755},
			"/var/log/syslog": {name: "syslog", mode: 0o644, data: []byte("ok")},
		},
	}
	sc := newInMemorySFTPClient(t, fs)
	sink := &v221EventSink{}
	mgr := NewManager(nil, sink)

	sess := &sessionState{
		info:       models.SessionInfo{SessionID: "s-v222", HomeDir: "/"},
		sftpClient: sc,
		stopCh:     make(chan struct{}),
		currentDir: "/var",
		dirCache:   make(map[string]dirCacheEntry),
	}
	mgr.sessions["s-v222"] = sess

	// 1. Background warmup of /var emits autocomplete:dir-ready with {sessionId, path}
	if entries := mgr.PeekCachedDirEntries("s-v222", "/var"); entries != nil {
		t.Fatalf("expected nil on cold cache miss, got %+v", entries)
	}
	sess.bgWg.Wait()
	if sink.count("autocomplete:dir-ready") != 1 {
		t.Fatalf("expected 1 autocomplete:dir-ready event, got %d", sink.count("autocomplete:dir-ready"))
	}
	if readyMap := sink.lastMap("autocomplete:dir-ready"); readyMap["sessionId"] != "s-v222" || readyMap["path"] != "/var" {
		t.Fatalf("unexpected autocomplete:dir-ready payload: %+v", readyMap)
	}

	// 2. Zero-ms synchronous CWD update when target directory (/var/log) is already known IsDir=true in parent /var dirCache!
	// Delete /var/log from backing SFTP FS BEFORE running `cd log` to prove updateCWDFromCommand trusts parent dirCache immediately (0ms) without SFTP Stat!
	fs.mu.Lock()
	delete(fs.nodes, "/var/log")
	fs.mu.Unlock()
	mgr.updateCWDFromCommand(sess, "cd log")
	if got := mgr.GetSessionCWD("s-v222"); got != "/var/log" {
		t.Fatalf("expected immediate 0ms CWD update to /var/log from parent dirCache without SFTP Stat, got %q", got)
	}
	if cwdMap := sink.lastMap("session:cwd"); cwdMap["sessionId"] != "s-v222" || cwdMap["path"] != "/var/log" {
		t.Fatalf("expected immediate session:cwd for /var/log, got %+v", cwdMap)
	}
	sess.bgWg.Wait()

	// 3. PeekCachedContainerNames returns sanitized container names cached from OpsInspect
	mgr.cacheSessionContainers("s-v222", []models.DockerContainerItem{
		{ID: "111111111111", Name: "/web-nginx"},
		{ID: "222222222222", Name: "redis-cache,redis-alias"},
		{ID: "333333333333", Name: "web-nginx"},
		{ID: "444444444444", Name: "bad;inject"},
	})
	gotContainers := mgr.PeekCachedContainerNames("s-v222")
	wantContainers := []string{"web-nginx", "redis-cache", "redis-alias"}
	if !reflect.DeepEqual(gotContainers, wantContainers) {
		t.Fatalf("PeekCachedContainerNames = %#v, want %#v", gotContainers, wantContainers)
	}
}

func TestCancelSFTPTransferByTransferIDAndSessionID(t *testing.T) {
	mgr := NewManager(nil, nil)
	var c1, c2, c3 atomic.Bool
	mgr.registerTransfer("xfer-1", "sess-A", func() { c1.Store(true) })
	mgr.registerPeerTransfer("xfer-2", "sess-A", "sess-B", func() { c2.Store(true) })
	mgr.registerTransfer("xfer-3", "sess-C", func() { c3.Store(true) })

	if !mgr.CancelSFTPTransfer("xfer-3") || !c3.Load() || c1.Load() || c2.Load() {
		t.Fatal("exact transferId cancel failed")
	}
	mgr.unregisterTransfer("xfer-3")

	// Cancel by dstSessionID
	if !mgr.CancelSFTPTransfer("sess-B") || !c2.Load() || c1.Load() {
		t.Fatal("dstSessionId cancel failed")
	}
	c2.Store(false)

	// Cancel all transfers for sess-A
	if !mgr.CancelSFTPTransfer("sess-A") || !c1.Load() || !c2.Load() {
		t.Fatal("session-wide cancel failed")
	}
}

type blockingReadFS struct {
	*memRWFS
	started chan struct{}
	unblock chan struct{}
	once    sync.Once
}

func (b *blockingReadFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	return &slowReaderAt{
		data:    bytes.Repeat([]byte("X"), 512*1024),
		started: b.started,
		unblock: b.unblock,
		once:    &b.once,
	}, nil
}

type slowReaderAt struct {
	data    []byte
	started chan struct{}
	unblock chan struct{}
	once    *sync.Once
}

func (s *slowReaderAt) ReadAt(p []byte, off int64) (int, error) {
	s.once.Do(func() { close(s.started) })
	if off > 0 {
		select {
		case <-s.unblock:
		case <-time.After(3 * time.Second):
		}
	}
	if off >= int64(len(s.data)) {
		return 0, io.EOF
	}
	n := copy(p, s.data[off:])
	return n, nil
}

func TestPeerSFTPAtomicTempCleanupOnCancelAndPeerDoneEvent(t *testing.T) {
	vp := filepath.Join(t.TempDir(), "vault.gsv")
	st, err := vault.Open(vp, testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srcFS := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":         {name: "/", mode: os.ModeDir | 0o755},
			"/data.bin": {name: "data.bin", mode: 0o640, data: bytes.Repeat([]byte("PEER-PIPE-"), 8192)},
		},
	}
	dstFS := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":    {name: "/", mode: os.ModeDir | 0o755},
			"/dst": {name: "dst", mode: os.ModeDir | 0o755},
		},
	}
	srcSC := newInMemorySFTPClient(t, srcFS)
	dstSC := newInMemorySFTPClient(t, dstFS)

	sink := &v221EventSink{}
	mgr := NewManager(st, sink)
	mgr.sessions["src-1"] = &sessionState{
		info:       models.SessionInfo{SessionID: "src-1", ServerID: "srv-1", Host: "10.0.0.1", Port: 22, Username: "root"},
		sftpClient: srcSC,
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}
	mgr.sessions["dst-2"] = &sessionState{
		info:       models.SessionInfo{SessionID: "dst-2", ServerID: "srv-2", Host: "10.0.0.2", Port: 22, Username: "root"},
		sftpClient: dstSC,
		stopCh:     make(chan struct{}),
		dirCache:   map[string]dirCacheEntry{"/dst": {fetchedAt: time.Now()}},
	}

	res, err := mgr.SFTPTransferBetweenServers(context.Background(), models.SFTPPeerTransferRequest{
		SrcSessionID: "src-1",
		SrcPaths:     []string{"/data.bin"},
		DstSessionID: "dst-2",
		DstDir:       "/dst",
	})
	if err != nil || res.FilesTransferred != 1 || res.BytesTransferred != int64(len(srcFS.nodes["/data.bin"].data)) {
		t.Fatalf("peer transfer failed: res=%+v err=%v", res, err)
	}
	dstFS.mu.Lock()
	gotNode := dstFS.nodes["/dst/data.bin"]
	for k := range dstFS.nodes {
		if strings.Contains(k, ".gssh-tmp-") {
			dstFS.mu.Unlock()
			t.Fatalf("leftover temp file on destination: %s", k)
		}
	}
	dstFS.mu.Unlock()
	if gotNode == nil || !bytes.Equal(gotNode.data, srcFS.nodes["/data.bin"].data) {
		t.Fatal("destination file payload mismatch")
	}
	if sink.count("sftp:peer-done") != 1 {
		t.Fatalf("expected sftp:peer-done event, count=%d", sink.count("sftp:peer-done"))
	}

	// Verify mid-stream CancelSFTPTransfer(sessionId) removes .gssh-tmp-* on destination!
	started := make(chan struct{})
	unblock := make(chan struct{})
	var closeUnblockOnce sync.Once
	releaseUnblock := func() {
		closeUnblockOnce.Do(func() {
			close(unblock)
		})
	}
	defer releaseUnblock()
	slowSrc := &blockingReadFS{
		memRWFS: &memRWFS{
			nodes: map[string]*memRWNode{
				"/":         {name: "/", mode: os.ModeDir | 0o755},
				"/huge.bin": {name: "huge.bin", mode: 0o644, data: bytes.Repeat([]byte("Z"), 512*1024)},
			},
		},
		started: started,
		unblock: unblock,
	}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	slowSrv := sftp.NewRequestServer(rwPipe{c2sR, s2cW}, sftp.Handlers{
		FileGet:  slowSrc,
		FilePut:  slowSrc.memRWFS,
		FileCmd:  slowSrc.memRWFS,
		FileList: slowSrc.memRWFS,
	})
	go func() { _ = slowSrv.Serve() }()
	slowCli, err := sftp.NewClientPipe(s2cR, c2sW)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		releaseUnblock()
		_ = c2sW.Close()
		_ = slowSrv.Close()
		_ = s2cW.Close()
		_ = slowCli.Close()
		_ = c2sR.Close()
		_ = s2cR.Close()
	}()
	mgr.sessions["src-slow"] = &sessionState{
		info:       models.SessionInfo{SessionID: "src-slow", ServerID: "srv-slow", Host: "10.0.0.9", Port: 22, Username: "root"},
		sftpClient: slowCli,
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}

	errCh := make(chan error, 1)
	go func() {
		_, pErr := mgr.SFTPTransferBetweenServers(context.Background(), models.SFTPPeerTransferRequest{
			SrcSessionID: "src-slow",
			SrcPaths:     []string{"/huge.bin"},
			DstSessionID: "dst-2",
			DstDir:       "/dst",
		})
		errCh <- pErr
	}()

	<-started
	if !mgr.CancelSFTPTransfer("src-slow") {
		t.Fatal("expected CancelSFTPTransfer(src-slow) to return true")
	}
	cancelErr := <-errCh
	releaseUnblock()
	if !errors.Is(cancelErr, errTransferCanceled) {
		t.Fatalf("expected errTransferCanceled, got %v", cancelErr)
	}
	dstFS.mu.Lock()
	defer dstFS.mu.Unlock()
	if _, exists := dstFS.nodes["/dst/huge.bin"]; exists {
		t.Fatal("canceled peer transfer must NOT leave partial /dst/huge.bin")
	}
	for k := range dstFS.nodes {
		if strings.Contains(k, ".gssh-tmp-") {
			t.Fatalf("canceled peer transfer left temporary file %s", k)
		}
	}
}

func TestSplitScriptExecLinesHeredocAndComments(t *testing.T) {
	script := strings.Join([]string{
		"# leading comment stripped",
		"",
		"cat <<'EOF' > /tmp/test.conf",
		"# comment inside heredoc preserved",
		"",
		"port=8080",
		"EOF",
		"  # indented comment outside heredoc stripped",
		"cat <<-END",
		"\thello",
		"",
		"\tEND",
		"echo ready",
	}, "\n")
	got := SplitScriptExecLines(script)
	want := []string{
		"cat <<'EOF' > /tmp/test.conf",
		"# comment inside heredoc preserved",
		"",
		"port=8080",
		"EOF",
		"cat <<-END",
		"\thello",
		"",
		"\tEND",
		"echo ready",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SplitScriptExecLines mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestSSHCacheClearResultRemovedTotalConsistency(t *testing.T) {
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	content := "10.1.1.1 ssh-ed25519 AAAA1\n10.2.2.2 ssh-ed25519 AAAA2\n10.3.3.3 ssh-ed25519 AAAA3\n"
	if err := os.WriteFile(khPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(nil, nil)
	mgr.SetKnownHostsPath(khPath)
	mgr.sessions["s1"] = &sessionState{
		info:     models.SessionInfo{SessionID: "s1", Host: "10.1.1.1", Port: 22},
		dirCache: map[string]dirCacheEntry{"/": {fetchedAt: time.Now()}, "/var": {fetchedAt: time.Now()}},
	}
	mgr.sessions["s2"] = &sessionState{
		info:     models.SessionInfo{SessionID: "s2", Host: "10.2.2.2", Port: 22},
		dirCache: map[string]dirCacheEntry{"/": {fetchedAt: time.Now()}},
	}
	mgr.sessions["s3"] = &sessionState{
		info:     models.SessionInfo{SessionID: "s3", Host: "10.3.3.3", Port: 22},
		dirCache: map[string]dirCacheEntry{"/": {fetchedAt: time.Now()}, "/etc": {fetchedAt: time.Now()}},
	}

	r1, err := mgr.ClearKnownHosts("10.1.1.1", 22)
	if err != nil || r1.RemovedKnownHosts != 1 || r1.ClearedDirCaches != 2 || r1.Removed != 3 {
		t.Fatalf("ClearKnownHosts inconsistent Removed: %+v err=%v", r1, err)
	}
	r2, err := mgr.DeleteKnownHost("10.2.2.2:22")
	if err != nil || r2.RemovedKnownHosts != 1 || r2.ClearedDirCaches != 1 || r2.Removed != 2 {
		t.Fatalf("DeleteKnownHost inconsistent Removed: %+v err=%v", r2, err)
	}
	r3, err := mgr.ClearSSHCache()
	if err != nil || r3.RemovedKnownHosts != 1 || r3.ClearedDirCaches != 2 || r3.Removed != 3 {
		t.Fatalf("ClearSSHCache inconsistent Removed: %+v err=%v", r3, err)
	}
}

func startKeepAliveTestSSHServer(t *testing.T, dropKeepAlive *atomic.Bool) (string, int) {
	t.Helper()
	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "host", "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "test" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, errors.New("bad auth")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = ln.Close()
	})
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, chans, reqs, hErr := ssh.NewServerConn(conn, cfg)
				if hErr != nil {
					return
				}
				defer sc.Close()
				go func() {
					for r := range reqs {
						if r.Type == "keepalive@openssh.com" && dropKeepAlive.Load() {
							// Simulate dead NAT blackhole: never reply until test finishes
							<-done
							return
						}
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					}
				}()
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "no")
						continue
					}
					ch, chReqs, cErr := nc.Accept()
					if cErr != nil {
						continue
					}
					go func() {
						for req := range chReqs {
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
					}()
					go func() {
						_, _ = io.Copy(io.Discard, ch)
						_ = ch.Close()
					}()
				}
			}(c)
		}
	}()
	ta := ln.Addr().(*net.TCPAddr)
	return ta.IP.String(), ta.Port
}

func TestTunnelsRandomPortZeroFastSOCKS5TeardownKeepaliveAndReconcile(t *testing.T) {
	var dropKA atomic.Bool
	host, port := startKeepAliveTestSSHServer(t, &dropKA)
	vp := filepath.Join(t.TempDir(), "vault.gsv")
	st, err := vault.Open(vp, testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	savedSrv, err := st.SaveServer(models.ServerSaveRequest{
		Name: "Tun-Host", Host: host, Port: port, Username: "test",
		AuthType: models.AuthPassword, Password: "secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	sink := &v221EventSink{}
	mgr := NewManager(st, sink)
	mgr.SetKnownHostsPath(filepath.Join(t.TempDir(), "known_hosts"))
	defer mgr.CloseAll()

	// 1. Random port 0 dynamic SOCKS5 tunnel resolves real OS port
	dynRule, err := st.SaveTunnel(models.TunnelRule{
		ServerID: savedSrv.ID, Mode: models.TunnelModeDynamic, ListenPort: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := mgr.StartTunnel(context.Background(), dynRule.ID)
	if err != nil || view.Status != models.TunnelStatusRunning || strings.HasSuffix(view.ListenAddr, ":0") {
		t.Fatalf("expected running dynamic tunnel on non-zero assigned port, got view=%+v err=%v", view, err)
	}

	// 2. Open a half-open SOCKS5 TCP connection that sends NO bytes, then call StopTunnel -> must finish in <500ms (not 10s!)
	halfOpen, err := net.DialTimeout("tcp", view.ListenAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer halfOpen.Close()
	time.Sleep(25 * time.Millisecond)

	stopStart := time.Now()
	if err := mgr.StopTunnel(dynRule.ID); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(stopStart); elapsed > 1500*time.Millisecond {
		t.Fatalf("StopTunnel hung %v on half-open SOCKS5 handshake!", elapsed)
	}

	// 3. Start/stop tunnel 15 times on a borrowed session -> verify no watchTransport goroutines leak!
	sessInfo, err := mgr.Connect(context.Background(), savedSrv.ID, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s := mgr.getSession(sessInfo.SessionID)
		if s != nil {
			s.mu.Lock()
			ok := s.dialRes != nil && s.dialRes.Client != nil
			s.mu.Unlock()
			if ok {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()
	for i := 0; i < 15; i++ {
		if _, err := mgr.StartTunnel(context.Background(), dynRule.ID); err != nil {
			t.Fatal(err)
		}
		if err := mgr.StopTunnel(dynRule.ID); err != nil {
			t.Fatal(err)
		}
	}
	leakDeadline := time.Now().Add(500 * time.Millisecond)
	leaked := runtime.NumGoroutine() - baseGoroutines
	for leaked > 5 && time.Now().Before(leakDeadline) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		leaked = runtime.NumGoroutine() - baseGoroutines
	}
	if leaked > 5 {
		t.Fatalf("watchTransport leaked %d goroutines across 15 borrowed tunnel cycles", leaked)
	}

	// 4. ReconcileTunnels stops tunnel when rule is deleted or modified
	if _, err := mgr.StartTunnel(context.Background(), dynRule.ID); err != nil {
		t.Fatal(err)
	}
	mgr.ReconcileTunnels([]models.TunnelRule{}, map[string]bool{savedSrv.ID: true})
	list := mgr.ListTunnels(savedSrv.ID)
	if len(list) != 1 || list[0].Status != models.TunnelStatusStopped {
		t.Fatalf("expected ReconcileTunnels to stop removed rule, got %+v", list)
	}
	mgr.Disconnect(sessInfo.SessionID)

	// 5. Dedicated tunnel keepalive: blackhole server keepalive -> 2 failed probes transition tunnel to "error"!
	prevInterval := setTunnelKeepAliveInterval(35 * time.Millisecond)
	defer setTunnelKeepAliveInterval(prevInterval)
	prevTimeout := setKeepAliveProbeTimeout(25 * time.Millisecond)
	defer setKeepAliveProbeTimeout(prevTimeout)
	prevWake := setWakeProbeTimeout(25 * time.Millisecond)
	defer setWakeProbeTimeout(prevWake)

	dropKA.Store(true)
	if _, err := mgr.StartTunnel(context.Background(), dynRule.ID); err != nil {
		t.Fatal(err)
	}
	kaDeadline := time.Now().Add(2 * time.Second)
	sawError := false
	for time.Now().Before(kaDeadline) {
		cur := mgr.ListTunnels(savedSrv.ID)
		if len(cur) == 1 && cur[0].Status == models.TunnelStatusError {
			sawError = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawError {
		t.Fatalf("expected dead dedicated tunnel to transition to error after 2 failed probes, got %+v", mgr.ListTunnels(savedSrv.ID))
	}

	// 6. SetSuspended(false) immediate wake probe also detects dead dedicated tunnel without waiting 30s
	setTunnelKeepAliveInterval(10 * time.Second)
	dropKA.Store(false)
	if _, err := mgr.StartTunnel(context.Background(), dynRule.ID); err != nil {
		t.Fatal(err)
	}
	mgr.SetSuspended(true)
	dropKA.Store(true)
	mgr.SetSuspended(false)

	wakeDeadline := time.Now().Add(2 * time.Second)
	sawWakeError := false
	for time.Now().Before(wakeDeadline) {
		cur := mgr.ListTunnels(savedSrv.ID)
		if len(cur) == 1 && cur[0].Status == models.TunnelStatusError {
			sawWakeError = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawWakeError {
		t.Fatalf("expected SetSuspended(false) wake probe to mark dead dedicated tunnel as error, got %+v", mgr.ListTunnels(savedSrv.ID))
	}
}
