package sshclient

import (
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/1001SSH/core/models"
)

type testEventSink struct {
	mu     sync.Mutex
	events []struct {
		name string
		data any
	}
}

func (c *testEventSink) Emit(name string, data ...any) {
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

func (c *testEventSink) count(name string) int {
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

func (c *testEventSink) lastMap(name string) map[string]string {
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
	sink := &testEventSink{}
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

func TestDirReadyReactiveEventZeroMsCachedCDAndContainerCache(t *testing.T) {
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
	sink := &testEventSink{}
	mgr := NewManager(nil, sink)

	sess := &sessionState{
		info:       models.SessionInfo{SessionID: "s-dir-ready", HomeDir: "/"},
		sftpClient: sc,
		stopCh:     make(chan struct{}),
		currentDir: "/var",
		dirCache:   make(map[string]dirCacheEntry),
	}
	mgr.sessions["s-dir-ready"] = sess

	// 1. Background warmup of /var emits autocomplete:dir-ready with {sessionId, path}
	if entries := mgr.PeekCachedDirEntries("s-dir-ready", "/var"); entries != nil {
		t.Fatalf("expected nil on cold cache miss, got %+v", entries)
	}
	sess.bgWg.Wait()
	if sink.count("autocomplete:dir-ready") != 1 {
		t.Fatalf("expected 1 autocomplete:dir-ready event, got %d", sink.count("autocomplete:dir-ready"))
	}
	if readyMap := sink.lastMap("autocomplete:dir-ready"); readyMap["sessionId"] != "s-dir-ready" || readyMap["path"] != "/var" {
		t.Fatalf("unexpected autocomplete:dir-ready payload: %+v", readyMap)
	}

	// 2. Zero-ms synchronous CWD update when target directory (/var/log) is already known IsDir=true in parent /var dirCache!
	// Delete /var/log from backing SFTP FS BEFORE running `cd log` to prove updateCWDFromCommand trusts parent dirCache immediately (0ms) without SFTP Stat!
	fs.mu.Lock()
	delete(fs.nodes, "/var/log")
	fs.mu.Unlock()
	mgr.updateCWDFromCommand(sess, "cd log")
	if got := mgr.GetSessionCWD("s-dir-ready"); got != "/var/log" {
		t.Fatalf("expected immediate 0ms CWD update to /var/log from parent dirCache without SFTP Stat, got %q", got)
	}
	if cwdMap := sink.lastMap("session:cwd"); cwdMap["sessionId"] != "s-dir-ready" || cwdMap["path"] != "/var/log" {
		t.Fatalf("expected immediate session:cwd for /var/log, got %+v", cwdMap)
	}
	sess.bgWg.Wait()

	// 3. PeekCachedContainerNames returns sanitized container names cached from OpsInspect
	mgr.cacheSessionContainers("s-dir-ready", []models.DockerContainerItem{
		{ID: "111111111111", Name: "/web-nginx"},
		{ID: "222222222222", Name: "redis-cache,redis-alias"},
		{ID: "333333333333", Name: "web-nginx"},
		{ID: "444444444444", Name: "bad;inject"},
	})
	gotContainers := mgr.PeekCachedContainerNames("s-dir-ready")
	wantContainers := []string{"web-nginx", "redis-cache", "redis-alias"}
	if !reflect.DeepEqual(gotContainers, wantContainers) {
		t.Fatalf("PeekCachedContainerNames = %#v, want %#v", gotContainers, wantContainers)
	}
}
