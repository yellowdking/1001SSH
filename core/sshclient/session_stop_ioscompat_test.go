package sshclient

import (
	"github.com/pkg/sftp"
	"io"
	"os"
	"sync"
	"testing"
)

type testBidirectionalPipeCloser struct {
	io.Writer
	onClose func()
}

func (p testBidirectionalPipeCloser) Close() error {
	if p.onClose != nil {
		p.onClose()
	}
	return nil
}

func newClosableTestSFTPClient(t *testing.T, fs *memRWFS) *sftp.Client {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv := sftp.NewRequestServer(rwPipe{c2sR, s2cW}, sftp.Handlers{FileGet: fs, FilePut: fs, FileCmd: fs, FileList: fs})
	go func() {
		_ = srv.Serve()
		_ = s2cW.Close()
	}()
	var once sync.Once
	wc := testBidirectionalPipeCloser{
		Writer: c2sW,
		onClose: func() {
			once.Do(func() {
				_ = c2sW.Close()
				_ = srv.Close()
				_ = s2cW.Close()
			})
		},
	}
	cli, err := sftp.NewClientPipe(s2cR, wc)
	if err != nil {
		wc.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestPerSessionBgWgConcurrentResumeWarmupAndCloseAll(t *testing.T) {
	fs := &memRWFS{nodes: map[string]*memRWNode{
		"/":      {name: "/", mode: os.ModeDir | 0o755},
		"/hello": {name: "hello", mode: 0o644, data: []byte("ok")},
	}}

	for iter := 0; iter < 40; iter++ {
		sftpCli := newClosableTestSFTPClient(t, fs)
		mgr := NewManager(nil, nil)
		mgr.SetSuspended(true)
		sid := "sess-race"
		mgr.mu.Lock()
		mgr.sessions[sid] = &sessionState{
			sftpClient: sftpCli,
			stopCh:     make(chan struct{}),
			dirCache:   make(map[string]dirCacheEntry),
		}
		mgr.mu.Unlock()

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			mgr.SetSuspended(false)
		}()
		go func() {
			defer wg.Done()
			_ = mgr.PeekCachedDirEntries(sid, "/")
		}()
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				mgr.CloseAll()
			} else {
				mgr.Disconnect(sid)
			}
		}(iter)
		wg.Wait()
	}
}
