package sshclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/vault"
)

type memRWNode struct {
	name   string
	mode   os.FileMode
	data   []byte
	target string // non-empty when symlink
}

func (n *memRWNode) Name() string       { return n.name }
func (n *memRWNode) Size() int64        { return int64(len(n.data)) }
func (n *memRWNode) Mode() os.FileMode  { return n.mode }
func (n *memRWNode) ModTime() time.Time { return time.Time{} }
func (n *memRWNode) IsDir() bool        { return n.mode.IsDir() }
func (n *memRWNode) Sys() any           { return nil }

type memRWFS struct {
	mu              sync.Mutex
	nodes           map[string]*memRWNode
	reportZeroSz    bool
	failRename      bool
	failMidRead     bool
	failMidWrite    bool
	resolveRealPath bool
}

type memWriterAt struct {
	fs   *memRWFS
	path string
}

func (w *memWriterAt) WriteAt(p []byte, off int64) (int, error) {
	w.fs.mu.Lock()
	defer w.fs.mu.Unlock()
	if w.fs.failMidWrite && off+int64(len(p)) > 16 {
		return 0, errors.New("simulated disk full write error")
	}
	targetPath := w.path
	if n, ok := w.fs.nodes[targetPath]; ok && n.mode&os.ModeSymlink != 0 && n.target != "" {
		targetPath = n.target
	}
	n, ok := w.fs.nodes[targetPath]
	if !ok {
		n = &memRWNode{name: path.Base(targetPath), mode: 0o644}
		w.fs.nodes[targetPath] = n
	}
	end := int(off) + len(p)
	if end > len(n.data) {
		grown := make([]byte, end)
		copy(grown, n.data)
		n.data = grown
	}
	copy(n.data[off:], p)
	return len(p), nil
}

func (f *memRWFS) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.nodes[path.Clean(r.Filepath)]
	if !ok {
		return nil, os.ErrNotExist
	}
	if n.mode&os.ModeSymlink != 0 && n.target != "" {
		n, ok = f.nodes[n.target]
		if !ok {
			return nil, os.ErrNotExist
		}
	}
	cp := append([]byte(nil), n.data...)
	if f.failMidRead {
		return &failingReaderAt{data: cp}, nil
	}
	return bytes.NewReader(cp), nil
}

func (f *memRWFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := path.Clean(r.Filepath)
	if existing, ok := f.nodes[p]; ok && existing.mode&os.ModeSymlink != 0 && existing.target != "" {
		// Opening a symlink for writing follows the symlink on POSIX.
		tgt := existing.target
		prevMode := os.FileMode(0o644)
		if tn, tok := f.nodes[tgt]; tok {
			prevMode = tn.mode
		}
		f.nodes[tgt] = &memRWNode{name: path.Base(tgt), mode: prevMode}
		return &memWriterAt{fs: f, path: tgt}, nil
	}
	f.nodes[p] = &memRWNode{name: path.Base(p), mode: 0o644}
	return &memWriterAt{fs: f, path: p}, nil
}

func (f *memRWFS) RealPath(p string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clean := path.Clean(p)
	if f.resolveRealPath {
		if n, ok := f.nodes[clean]; ok && n.mode&os.ModeSymlink != 0 && n.target != "" {
			return n.target, nil
		}
	}
	return clean, nil
}

func (f *memRWFS) Filecmd(r *sftp.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := path.Clean(r.Filepath)
	switch r.Method {
	case "Setstat":
		if n, ok := f.nodes[p]; ok && r.AttrFlags().Permissions {
			n.mode = (n.mode &^ os.ModePerm) | r.Attributes().FileMode().Perm()
		}
		return nil
	case "Remove", "Rmdir":
		delete(f.nodes, p)
		return nil
	case "Mkdir":
		if _, ok := f.nodes[p]; ok {
			return os.ErrExist
		}
		f.nodes[p] = &memRWNode{name: path.Base(p), mode: os.ModeDir | 0o755}
		return nil
	case "Rename":
		return f.renameLocked(p, path.Clean(r.Target))
	default:
		return sftp.ErrSSHFxOpUnsupported
	}
}

func (f *memRWFS) PosixRename(r *sftp.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.renameLocked(path.Clean(r.Filepath), path.Clean(r.Target))
}

func (f *memRWFS) renameLocked(oldP, newP string) error {
	if f.failRename {
		return os.ErrPermission
	}
	n, ok := f.nodes[oldP]
	if !ok {
		return os.ErrNotExist
	}
	delete(f.nodes, oldP)
	n.name = path.Base(newP)
	f.nodes[newP] = n
	return nil
}

type zeroSizeFileInfo struct{ os.FileInfo }

func (z zeroSizeFileInfo) Size() int64 { return 0 }

func (f *memRWFS) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := path.Clean(r.Filepath)
	n, ok := f.nodes[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	if r.Method == "Stat" {
		if n.mode&os.ModeSymlink != 0 && n.target != "" {
			n, ok = f.nodes[n.target]
			if !ok {
				return nil, os.ErrNotExist
			}
		}
		var fi os.FileInfo = n
		if f.reportZeroSz && !n.IsDir() {
			fi = zeroSizeFileInfo{n}
		}
		return fiList{fi}, nil
	}
	if r.Method == "List" {
		var children []os.FileInfo
		for k, node := range f.nodes {
			if k != p && path.Dir(k) == p {
				children = append(children, node)
			}
		}
		return fiList(children), nil
	}
	return fiList{}, nil
}

func (f *memRWFS) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.nodes[path.Clean(r.Filepath)]
	if !ok {
		return nil, os.ErrNotExist
	}
	return fiList{n}, nil
}

func newPipeConcurrentSFTPClient(t *testing.T, fs *memRWFS) *sftp.Client {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srv := sftp.NewRequestServer(rwPipe{c2sR, s2cW}, sftp.Handlers{FileGet: fs, FilePut: fs, FileCmd: fs, FileList: fs})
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
	t.Cleanup(func() { _ = c2sW.Close(); _ = srv.Close(); _ = s2cW.Close(); _ = cli.Close() })
	return cli
}

type captureSink struct {
	mu     sync.Mutex
	events []models.TransferProgress
}

func (c *captureSink) Emit(eventName string, data ...any) {
	if eventName == "sftp:progress" && len(data) == 1 {
		if p, ok := data[0].(models.TransferProgress); ok {
			c.mu.Lock()
			c.events = append(c.events, p)
			c.mu.Unlock()
		}
	}
}

func TestSFTPPipelinedUploadDownloadAndEditorLimits(t *testing.T) {
	fs := &memRWFS{nodes: map[string]*memRWNode{
		"/":    {name: "/", mode: os.ModeDir | 0o755},
		"/dir": {name: "dir", mode: os.ModeDir | 0o755},
	}}
	cli := newPipeConcurrentSFTPClient(t, fs)
	sink := &captureSink{}
	m := NewManager(nil, sink)
	m.sessions["s1"] = &sessionState{
		sftpClient: cli,
		stopCh:     make(chan struct{}),
		dirCache:   map[string]dirCacheEntry{},
	}

	tmpDir := t.TempDir()
	payload := bytes.Repeat([]byte("1001SSH-pipelined-chunk-0123456789\n"), 8000) // ~304 KB
	srcLocal := filepath.Join(tmpDir, "big.bin")
	if err := os.WriteFile(srcLocal, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := m.SFTPUpload("s1", srcLocal, "/dir"); err != nil {
		t.Fatalf("SFTPUpload failed: %v", err)
	}
	fs.mu.Lock()
	uploadedBig := append([]byte(nil), fs.nodes["/dir/big.bin"].data...)
	fs.mu.Unlock()
	if !bytes.Equal(uploadedBig, payload) {
		t.Fatalf("uploaded content mismatch: got %d bytes, want %d", len(uploadedBig), len(payload))
	}

	// Verify progressReader implements Size() int64 so pkg/sftp (*File).ReadFrom enables concurrent writes.
	var pr any = &progressReader{r: bytes.NewReader(payload), size: int64(len(payload))}
	sizer, ok := pr.(interface{ Size() int64 })
	if !ok || sizer.Size() != int64(len(payload)) {
		t.Fatalf("progressReader must implement Size() int64 returning %d, ok=%v", len(payload), ok)
	}

	dstLocal := filepath.Join(tmpDir, "downloaded.bin")
	if err := m.SFTPDownload("s1", "/dir/big.bin", dstLocal); err != nil {
		t.Fatalf("SFTPDownload failed: %v", err)
	}
	gotDown, err := os.ReadFile(dstLocal)
	if err != nil || !bytes.Equal(gotDown, payload) {
		t.Fatalf("downloaded content mismatch: err=%v len=%d", err, len(gotDown))
	}

	// Editor: atomic temp+rename write and fallback-in-place write.
	if err := m.SFTPWriteTextFile("s1", "/dir/conf.ini", "k=v1\n"); err != nil {
		t.Fatalf("SFTPWriteTextFile temp+rename failed: %v", err)
	}
	fs.mu.Lock()
	confV1 := string(fs.nodes["/dir/conf.ini"].data)
	fs.failRename = true
	fs.mu.Unlock()
	if confV1 != "k=v1\n" {
		t.Fatalf("unexpected conf.ini data: %q", confV1)
	}
	if err := m.SFTPWriteTextFile("s1", "/dir/conf.ini", "k=v2\n"); err != nil {
		t.Fatalf("SFTPWriteTextFile fallback in-place failed: %v", err)
	}
	fs.mu.Lock()
	confV2 := string(fs.nodes["/dir/conf.ini"].data)
	fs.failRename = false
	fs.nodes["/dir/virtual.log"] = &memRWNode{
		name: "virtual.log",
		mode: 0o644,
		data: bytes.Repeat([]byte("x"), maxEditableFileSize+10),
	}
	fs.reportZeroSz = true
	fs.mu.Unlock()
	if confV2 != "k=v2\n" {
		t.Fatalf("unexpected fallback conf.ini data: %q", confV2)
	}

	// Editor: reject len(raw) > maxEditableFileSize even when Stat reports size 0.
	if _, err := m.SFTPReadTextFile("s1", "/dir/virtual.log"); err == nil || !strings.Contains(err.Error(), "1 MB") {
		t.Fatalf("expected >1MB read rejection when Stat reports 0, got %v", err)
	}
}

type failingReaderAt struct {
	data []byte
}

func (f *failingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off == 0 && len(p) > 0 {
		n := copy(p, f.data[:min(len(p), 16)])
		return n, nil
	}
	return 0, errors.New("simulated read error")
}

func TestSFTPDownloadCleanupOnErrorAndOpenFileEvent(t *testing.T) {
	fs := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":          {name: "/", mode: os.ModeDir | 0o755},
			"/large.bin": {name: "large.bin", mode: 0o644, data: bytes.Repeat([]byte("A"), 128*1024)},
		},
		failMidRead: true,
	}
	cli := newPipeConcurrentSFTPClient(t, fs)

	sink := &captureSink{}
	m := NewManager(nil, sink)
	m.sessions["s1"] = &sessionState{sftpClient: cli, stopCh: make(chan struct{}), dirCache: map[string]dirCacheEntry{}}

	tmpDir := t.TempDir()
	// 1. OpenFile failure (target is an existing directory) must emit an error event.
	existingDir := filepath.Join(tmpDir, "already-a-dir")
	if err := os.MkdirAll(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := m.SFTPDownload("s1", "/large.bin", existingDir); err == nil {
		t.Fatal("expected error when downloading to directory path")
	}
	sink.mu.Lock()
	gotOpenErrEvent := len(sink.events) > 0 && sink.events[len(sink.events)-1].Status == "error"
	sink.mu.Unlock()
	if !gotOpenErrEvent {
		t.Fatal("expected sftp:progress error event on os.OpenFile failure")
	}

	// 2. Mid-transfer read failure must NOT create partial target and MUST preserve any existing target!
	partialPath := filepath.Join(tmpDir, "partial.bin")
	if err := m.SFTPDownload("s1", "/large.bin", partialPath); err == nil {
		t.Fatal("expected mid-transfer download error")
	}
	if _, statErr := os.Stat(partialPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected non-existent file %q on failed atomic download, statErr=%v", partialPath, statErr)
	}
	existingLocal := filepath.Join(tmpDir, "keep-me.bin")
	if err := os.WriteFile(existingLocal, []byte("PRECIOUS-LOCAL-CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.SFTPDownload("s1", "/large.bin", existingLocal); err == nil {
		t.Fatal("expected mid-transfer download error over existing local file")
	}
	gotExisting, err := os.ReadFile(existingLocal)
	if err != nil || string(gotExisting) != "PRECIOUS-LOCAL-CONTENT" {
		t.Fatalf("existing local file was truncated or deleted on failed download: %q err=%v", gotExisting, err)
	}
}

func TestSFTPUploadAtomicPreservesExistingAndInvalidatesCacheOnError(t *testing.T) {
	fs := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":             {name: "/", mode: os.ModeDir | 0o755},
			"/dir":          {name: "dir", mode: os.ModeDir | 0o755},
			"/dir/app.conf": {name: "app.conf", mode: 0o600, data: []byte("original-good-data")},
		},
		failMidWrite: true,
	}
	cli := newPipeConcurrentSFTPClient(t, fs)
	sink := &captureSink{}
	m := NewManager(nil, sink)
	sess := &sessionState{
		sftpClient: cli,
		stopCh:     make(chan struct{}),
		dirCache:   map[string]dirCacheEntry{"/dir": {fetchedAt: time.Now()}},
	}
	m.sessions["s1"] = sess

	localFile := filepath.Join(t.TempDir(), "app.conf")
	if err := os.WriteFile(localFile, bytes.Repeat([]byte("NEW-DATA-"), 1024), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := m.SFTPUpload("s1", localFile, "/dir"); err == nil {
		t.Fatal("expected mid-upload write error")
	}

	fs.mu.Lock()
	orig := string(fs.nodes["/dir/app.conf"].data)
	leftoverTmp := ""
	for k := range fs.nodes {
		if strings.Contains(k, ".gssh-tmp-") {
			leftoverTmp = k
		}
	}
	fs.mu.Unlock()

	if orig != "original-good-data" {
		t.Fatalf("expected existing target preserved on failed atomic upload, got %q", orig)
	}
	if leftoverTmp != "" {
		t.Fatalf("expected failed upload temp file cleaned up, found %q", leftoverTmp)
	}
	sess.mu.Lock()
	_, stillCached := sess.dirCache["/dir"]
	sess.mu.Unlock()
	if stillCached {
		t.Fatal("expected dirCache for /dir to be invalidated even on upload error")
	}

	// Verify rename-failure fallback works cleanly without leaving temp files.
	fs.mu.Lock()
	fs.failMidWrite = false
	fs.failRename = true
	fs.mu.Unlock()
	if err := m.SFTPUpload("s1", localFile, "/dir"); err != nil {
		t.Fatalf("expected in-place fallback upload to succeed when rename fails: %v", err)
	}
	fs.mu.Lock()
	gotFallback := string(fs.nodes["/dir/app.conf"].data)
	for k := range fs.nodes {
		if strings.Contains(k, ".gssh-tmp-") {
			t.Fatalf("leftover temp file after rename fallback: %q", k)
		}
	}
	fs.mu.Unlock()
	if !strings.HasPrefix(gotFallback, "NEW-DATA-") {
		t.Fatalf("unexpected fallback upload data: %q", gotFallback[:min(len(gotFallback), 32)])
	}
}

func TestSFTPWriteTextFilePreservesSymlink(t *testing.T) {
	fs := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":                     {name: "/", mode: os.ModeDir | 0o755},
			"/sites-available":      {name: "sites-available", mode: os.ModeDir | 0o755},
			"/sites-enabled":        {name: "sites-enabled", mode: os.ModeDir | 0o755},
			"/sites-available/site": {name: "site", mode: 0o640, data: []byte("old-v1\n")},
			"/sites-enabled/site":   {name: "site", mode: os.ModeSymlink | 0o777, target: "/sites-available/site"},
		},
		resolveRealPath: true,
	}
	cli := newPipeConcurrentSFTPClient(t, fs)
	m := NewManager(nil, nil)
	sess := &sessionState{
		sftpClient: cli,
		stopCh:     make(chan struct{}),
		dirCache: map[string]dirCacheEntry{
			"/sites-enabled":   {fetchedAt: time.Now()},
			"/sites-available": {fetchedAt: time.Now()},
		},
	}
	m.sessions["s1"] = sess

	// 1. Server resolves RealPath -> atomically updates target and keeps symlink intact.
	if err := m.SFTPWriteTextFile("s1", "/sites-enabled/site", "new-v2\n"); err != nil {
		t.Fatalf("SFTPWriteTextFile via symlink failed: %v", err)
	}
	fs.mu.Lock()
	linkNode := fs.nodes["/sites-enabled/site"]
	targetNode := fs.nodes["/sites-available/site"]
	fs.mu.Unlock()
	if linkNode == nil || linkNode.mode&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink to be preserved, got %+v", linkNode)
	}
	if targetNode == nil || string(targetNode.data) != "new-v2\n" || targetNode.mode.Perm() != 0o640 {
		t.Fatalf("expected symlink target updated with mode 0640, got %+v", targetNode)
	}
	sess.mu.Lock()
	_, cachedEnabled := sess.dirCache["/sites-enabled"]
	_, cachedAvail := sess.dirCache["/sites-available"]
	sess.mu.Unlock()
	if cachedEnabled || cachedAvail {
		t.Fatal("expected both symlink dir and target dir caches to be invalidated")
	}

	// 2. Server does NOT resolve RealPath -> must NOT rename over symlink; writes in-place through link.
	fs.mu.Lock()
	fs.resolveRealPath = false
	fs.mu.Unlock()
	if err := m.SFTPWriteTextFile("s1", "/sites-enabled/site", "new-v3\n"); err != nil {
		t.Fatalf("SFTPWriteTextFile via unresolved symlink failed: %v", err)
	}
	fs.mu.Lock()
	linkNode2 := fs.nodes["/sites-enabled/site"]
	targetNode2 := fs.nodes["/sites-available/site"]
	fs.mu.Unlock()
	if linkNode2 == nil || linkNode2.mode&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink to remain a symlink when RealPath returns unchanged path, got %+v", linkNode2)
	}
	if targetNode2 == nil || string(targetNode2.data) != "new-v3\n" {
		t.Fatalf("expected in-place write to follow symlink to target, got %+v", targetNode2)
	}
}

type cancelOnRunningSink struct {
	mu       sync.Mutex
	mgr      *Manager
	armed    bool
	events   []models.TransferProgress
	canceled []string
}

func (s *cancelOnRunningSink) Emit(eventName string, data ...any) {
	if eventName != "sftp:progress" || len(data) != 1 {
		return
	}
	p, ok := data[0].(models.TransferProgress)
	if !ok {
		return
	}
	s.mu.Lock()
	s.events = append(s.events, p)
	shouldCancel := s.armed && p.Status == "running" && p.TransferID != ""
	if shouldCancel {
		s.armed = false
		s.canceled = append(s.canceled, p.TransferID)
	}
	mgr := s.mgr
	s.mu.Unlock()
	if shouldCancel && mgr != nil {
		mgr.CancelSFTPTransfer(p.TransferID)
	}
}

func TestCancelSFTPTransferUploadDownloadAndPackedPreservesSession(t *testing.T) {
	fs := &memRWFS{nodes: map[string]*memRWNode{
		"/":            {name: "/", mode: os.ModeDir | 0o755},
		"/dir":         {name: "dir", mode: os.ModeDir | 0o755},
		"/dir/big.bin": {name: "big.bin", mode: 0o644, data: bytes.Repeat([]byte("DOWNLOAD-DATA-"), 8000)},
	}}
	sftpCli := newPipeConcurrentSFTPClient(t, fs)
	sshCli := startMockSSHSFTPServer(t, &mFS{m: map[string]*mNode{"/": {"/", "", os.ModeDir | 0o755}}}, func(cmd string) (string, uint32) {
		return "", 0
	})
	sink := &cancelOnRunningSink{}
	m := NewManager(nil, sink)
	sink.mgr = m
	m.sessions["s1"] = &sessionState{
		dialRes:          &DialResult{Client: sshCli},
		sftpClient:       sftpCli,
		stopCh:           make(chan struct{}),
		sshSameFSChecked: true,
		sshSameFS:        true,
		dirCache:         map[string]dirCacheEntry{},
	}

	tmpDir := t.TempDir()
	uploadSrc := filepath.Join(tmpDir, "upload.bin")
	if err := os.WriteFile(uploadSrc, bytes.Repeat([]byte("UPLOAD-DATA-"), 8000), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Cancel active SFTPUpload -> returns errTransferCanceled, cleans .gssh-tmp-*, keeps session alive.
	sink.mu.Lock()
	sink.armed = true
	sink.mu.Unlock()
	err := m.SFTPUpload("s1", uploadSrc, "/dir")
	if !errors.Is(err, errTransferCanceled) {
		t.Fatalf("expected errTransferCanceled on cancelled upload, got %v", err)
	}
	fs.mu.Lock()
	for k := range fs.nodes {
		if strings.Contains(k, ".gssh-tmp-") {
			t.Fatalf("expected upload temp file cleaned on cancel, found %q", k)
		}
	}
	if _, exists := fs.nodes["/dir/upload.bin"]; exists {
		t.Fatal("did not expect cancelled upload target to exist")
	}
	fs.mu.Unlock()

	// 2. Cancel active SFTPDownload -> returns errTransferCanceled, cleans .gssh-dl-*.tmp, preserves existing file.
	dlTarget := filepath.Join(tmpDir, "big.bin")
	if err := os.WriteFile(dlTarget, []byte("keep-existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	sink.armed = true
	sink.mu.Unlock()
	err = m.SFTPDownload("s1", "/dir/big.bin", dlTarget)
	if !errors.Is(err, errTransferCanceled) {
		t.Fatalf("expected errTransferCanceled on cancelled download, got %v", err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(tmpDir, ".gssh-dl-*.tmp"))
	if len(leftovers) != 0 {
		t.Fatalf("expected download temp files cleaned on cancel, found %v", leftovers)
	}
	gotExisting, _ := os.ReadFile(dlTarget)
	if string(gotExisting) != "keep-existing" {
		t.Fatalf("expected existing download target untouched, got %q", gotExisting)
	}

	// 3. Cancel active SFTPDownloadPacked -> returns errTransferCanceled without dropping SSH/SFTP session.
	sink.mu.Lock()
	sink.armed = true
	sink.mu.Unlock()
	if _, err := m.SFTPDownloadPacked("s1", "/dir", filepath.Join(tmpDir, "packed")); !errors.Is(err, errTransferCanceled) {
		t.Fatalf("expected errTransferCanceled on cancelled packed download, got %v", err)
	}

	// 4. Subsequent SFTPUpload on the same session must succeed (SSH/SFTP session NOT dropped!).
	if err := m.SFTPUpload("s1", uploadSrc, "/dir"); err != nil {
		t.Fatalf("expected SFTPUpload after per-transfer cancellations to succeed, got %v", err)
	}
	if m.CancelSFTPTransfer("nonexistent-id") {
		t.Fatal("expected CancelSFTPTransfer on unknown ID to return false")
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.canceled) != 3 {
		t.Fatalf("expected 3 cancelled transfers, got %v", sink.canceled)
	}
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

	sink := &testEventSink{}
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

type denyStageRWFS struct{ *memRWFS }

func (f *denyStageRWFS) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	if path.Clean(r.Filepath) != "/notes.txt" {
		return nil, os.ErrPermission
	}
	return f.memRWFS.Filewrite(r)
}

func TestSFTPEditorLimitAndPreservationOnFailure(t *testing.T) {
	// 1. Editor write must reject content > maxEditableFileSize before modifying remote file.
	fs := &memRWFS{nodes: map[string]*memRWNode{
		"/":         {name: "/", mode: os.ModeDir | 0o755},
		"/test.txt": {name: "test.txt", mode: 0o644, data: []byte("old")},
	}}
	m := NewManager(nil, nil)
	m.sessions["local"] = &sessionState{sftpClient: newPipeConcurrentSFTPClient(t, fs), stopCh: make(chan struct{}), dirCache: map[string]dirCacheEntry{}}

	exact := strings.Repeat("x", maxEditableFileSize)
	if err := m.SFTPWriteTextFile("local", "/test.txt", exact); err != nil {
		t.Fatalf("exact maxEditableFileSize write failed: %v", err)
	}
	got, err := m.SFTPReadTextFile("local", "/test.txt")
	if err != nil || len(got.Content) != maxEditableFileSize {
		t.Fatalf("exact maxEditableFileSize read failed: len=%d err=%v", len(got.Content), err)
	}
	if err := m.SFTPWriteTextFile("local", "/test.txt", exact+"!"); err == nil {
		t.Fatal("expected >maxEditableFileSize write to be rejected")
	}
	fs.mu.Lock()
	unchanged := len(fs.nodes["/test.txt"].data) == maxEditableFileSize
	fs.mu.Unlock()
	if !unchanged {
		t.Fatal("existing remote file was modified on oversized write rejection")
	}

	// 2. Mid-write failure on edit and denied staging on upload must preserve original bytes.
	for _, action := range []string{"edit", "upload"} {
		t.Run(action, func(t *testing.T) {
			rfs := &memRWFS{
				nodes: map[string]*memRWNode{
					"/":          {name: "/", mode: os.ModeDir | 0o755},
					"/notes.txt": {name: "notes.txt", mode: 0o640, data: []byte("keep")},
				},
				failMidWrite: true,
			}
			var writer sftp.FileWriter = rfs
			if action == "upload" {
				writer = &denyStageRWFS{rfs}
			}
			c2sR, c2sW := io.Pipe()
			s2cR, s2cW := io.Pipe()
			srv := sftp.NewRequestServer(rwPipe{c2sR, s2cW}, sftp.Handlers{FileGet: rfs, FilePut: writer, FileCmd: rfs, FileList: rfs})
			go func() { _ = srv.Serve() }()
			c, err := sftp.NewClientPipe(s2cR, c2sW)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c2sW.Close(); _ = srv.Close(); _ = s2cW.Close(); _ = c.Close() }()

			mgr := NewManager(nil, nil)
			mgr.sessions["local"] = &sessionState{sftpClient: c, stopCh: make(chan struct{}), dirCache: map[string]dirCacheEntry{}}
			text := strings.Repeat("A", 64)
			if action == "edit" {
				err = mgr.SFTPWriteTextFile("local", "/notes.txt", text)
			} else {
				f := filepath.Join(t.TempDir(), "notes.txt")
				if wErr := os.WriteFile(f, []byte(text), 0o600); wErr != nil {
					t.Fatal(wErr)
				}
				err = mgr.SFTPUpload("local", f, "/")
			}
			if err == nil {
				t.Fatal("expected write failure")
			}
			rfs.mu.Lock()
			defer rfs.mu.Unlock()
			n := rfs.nodes["/notes.txt"]
			if n == nil || string(n.data) != "keep" || n.mode.Perm() != 0o640 {
				t.Fatalf("existing remote file altered on failed %s: node=%+v", action, n)
			}
		})
	}
}

func TestSFTPPeerCutSameEndpointAndStrictChecks(t *testing.T) {
	st, err := vault.Open(filepath.Join(t.TempDir(), "vault.gsv"), testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. Cross-VPS Cut (file + nested dir) moves data, deletes source, mirrors progress to both sessions.
	srcFS := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":                {name: "/", mode: os.ModeDir | 0o755},
			"/app.conf":        {name: "app.conf", mode: 0o644, data: []byte("server=ok")},
			"/bundle":          {name: "bundle", mode: os.ModeDir | 0o755},
			"/bundle/sub":      {name: "sub", mode: os.ModeDir | 0o755},
			"/bundle/sub/a.go": {name: "a.go", mode: 0o640, data: []byte("package sub")},
		},
	}
	dstFS := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":    {name: "/", mode: os.ModeDir | 0o755},
			"/dst": {name: "dst", mode: os.ModeDir | 0o755},
		},
	}
	sink := &testEventSink{}
	mgr := NewManager(st, sink)
	mgr.sessions["src-cut"] = &sessionState{
		info:       models.SessionInfo{SessionID: "src-cut", ServerID: "srv-1", Host: "10.0.0.1", Port: 22, Username: "root"},
		sftpClient: newInMemorySFTPClient(t, srcFS),
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}
	mgr.sessions["dst-cut"] = &sessionState{
		info:       models.SessionInfo{SessionID: "dst-cut", ServerID: "srv-2", Host: "10.0.0.2", Port: 22, Username: "root"},
		sftpClient: newInMemorySFTPClient(t, dstFS),
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}

	res, err := mgr.SFTPTransferBetweenServers(context.Background(), models.SFTPPeerTransferRequest{
		SrcSessionID: "src-cut",
		SrcPaths:     []string{"/app.conf", "/bundle"},
		DstSessionID: "dst-cut",
		DstDir:       "/dst",
		DeleteSource: true,
	})
	if err != nil || !res.Moved || res.FilesTransferred != 2 || res.SourceDeleteWarn != "" {
		t.Fatalf("cross-vps cut failed: res=%+v err=%v", res, err)
	}
	srcFS.mu.Lock()
	if srcFS.nodes["/app.conf"] != nil || srcFS.nodes["/bundle"] != nil {
		srcFS.mu.Unlock()
		t.Fatal("expected source paths to be deleted after cross-vps cut")
	}
	srcFS.mu.Unlock()
	dstFS.mu.Lock()
	if dstFS.nodes["/dst/app.conf"] == nil || string(dstFS.nodes["/dst/app.conf"].data) != "server=ok" ||
		dstFS.nodes["/dst/bundle/sub/a.go"] == nil || string(dstFS.nodes["/dst/bundle/sub/a.go"].data) != "package sub" {
		dstFS.mu.Unlock()
		t.Fatal("destination payload mismatch after cross-vps cut")
	}
	dstFS.mu.Unlock()

	var sawSrcProg, sawDstProg, sawPeerMoved bool
	sink.mu.Lock()
	for _, ev := range sink.events {
		if ev.name == "sftp:progress" {
			if p, ok := ev.data.(models.TransferProgress); ok {
				if p.SessionID == "src-cut" {
					sawSrcProg = true
				}
				if p.SessionID == "dst-cut" {
					sawDstProg = true
				}
			}
		} else if ev.name == "sftp:peer-done" {
			if m, ok := ev.data.(map[string]any); ok {
				if mv, _ := m["moved"].(bool); mv {
					sawPeerMoved = true
				}
			}
		}
	}
	sink.mu.Unlock()
	if !sawSrcProg || !sawDstProg || !sawPeerMoved {
		t.Fatalf("expected mirrored progress and moved peer-done: src=%v dst=%v moved=%v", sawSrcProg, sawDstProg, sawPeerMoved)
	}

	// 2. Cross-VPS Cut canceled mid-transfer preserves source and emits error to dst session.
	started := make(chan struct{})
	unblock := make(chan struct{})
	var closeOnce sync.Once
	release := func() { closeOnce.Do(func() { close(unblock) }) }
	defer release()
	slowFS := &blockingReadFS{
		memRWFS: &memRWFS{
			nodes: map[string]*memRWNode{
				"/":        {name: "/", mode: os.ModeDir | 0o755},
				"/big.bin": {name: "big.bin", mode: 0o644, data: bytes.Repeat([]byte("Q"), 512*1024)},
			},
		},
		started: started,
		unblock: unblock,
	}
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	slowSrv := sftp.NewRequestServer(rwPipe{c2sR, s2cW}, sftp.Handlers{
		FileGet: slowFS, FilePut: slowFS.memRWFS, FileCmd: slowFS.memRWFS, FileList: slowFS.memRWFS,
	})
	go func() { _ = slowSrv.Serve() }()
	slowCli, err := sftp.NewClientPipe(s2cR, c2sW)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		release()
		_ = c2sW.Close()
		_ = slowSrv.Close()
		_ = s2cW.Close()
		_ = slowCli.Close()
		_ = c2sR.Close()
		_ = s2cR.Close()
	}()
	cancelSink := &testEventSink{}
	cancelMgr := NewManager(st, cancelSink)
	cancelMgr.sessions["src-slow-cut"] = &sessionState{
		info:       models.SessionInfo{SessionID: "src-slow-cut", ServerID: "srv-a", Host: "10.0.1.1", Port: 22, Username: "root"},
		sftpClient: slowCli,
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}
	cancelMgr.sessions["dst-slow-cut"] = &sessionState{
		info:       models.SessionInfo{SessionID: "dst-slow-cut", ServerID: "srv-b", Host: "10.0.1.2", Port: 22, Username: "root"},
		sftpClient: newInMemorySFTPClient(t, dstFS),
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}
	errCh := make(chan error, 1)
	go func() {
		_, cErr := cancelMgr.SFTPTransferBetweenServers(context.Background(), models.SFTPPeerTransferRequest{
			SrcSessionID: "src-slow-cut",
			SrcPaths:     []string{"/big.bin"},
			DstSessionID: "dst-slow-cut",
			DstDir:       "/dst",
			DeleteSource: true,
		})
		errCh <- cErr
	}()
	<-started
	cancelMgr.CancelSFTPTransfer("dst-slow-cut")
	cancelErr := <-errCh
	release()
	if !errors.Is(cancelErr, errTransferCanceled) {
		t.Fatalf("expected errTransferCanceled, got %v", cancelErr)
	}
	slowFS.mu.Lock()
	if slowFS.nodes["/big.bin"] == nil {
		slowFS.mu.Unlock()
		t.Fatal("canceled cut must preserve source file")
	}
	slowFS.mu.Unlock()
	var sawDstErr bool
	cancelSink.mu.Lock()
	for _, ev := range cancelSink.events {
		if ev.name == "sftp:progress" {
			if p, ok := ev.data.(models.TransferProgress); ok && p.SessionID == "dst-slow-cut" && p.Status == "error" {
				sawDstErr = true
			}
		}
	}
	cancelSink.mu.Unlock()
	if !sawDstErr {
		t.Fatal("expected error progress event on dst session after canceled cut")
	}

	// 3. Same-VPS Cut moves via rename directly.
	sameFS := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":        {name: "/", mode: os.ModeDir | 0o755},
			"/a.txt":   {name: "a.txt", mode: 0o644, data: []byte("move-me")},
			"/archive": {name: "archive", mode: os.ModeDir | 0o755},
		},
	}
	sameMgr := NewManager(st, sink)
	sameMgr.sessions["same-1"] = &sessionState{
		info:       models.SessionInfo{SessionID: "same-1", ServerID: "srv-same", Host: "10.0.2.1", Port: 22, Username: "root"},
		sftpClient: newInMemorySFTPClient(t, sameFS),
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}
	sameRes, err := sameMgr.SFTPTransferBetweenServers(context.Background(), models.SFTPPeerTransferRequest{
		SrcSessionID: "same-1",
		SrcPaths:     []string{"/a.txt"},
		DstSessionID: "same-1",
		DstDir:       "/archive",
		DeleteSource: true,
	})
	if err != nil || !sameRes.Moved || sameRes.FilesTransferred != 1 {
		t.Fatalf("same-vps cut failed: res=%+v err=%v", sameRes, err)
	}
	sameFS.mu.Lock()
	if sameFS.nodes["/a.txt"] != nil || sameFS.nodes["/archive/a.txt"] == nil {
		sameFS.mu.Unlock()
		t.Fatal("expected /a.txt to be moved to /archive/a.txt")
	}
	sameFS.mu.Unlock()

	// 4. Strict cut rejects broken symlink without deleting source.
	symFS := &memRWFS{
		nodes: map[string]*memRWNode{
			"/":      {name: "/", mode: os.ModeDir | 0o755},
			"/dlink": {name: "dlink", mode: os.ModeSymlink | 0o777, target: "/missing"},
		},
	}
	symMgr := NewManager(st, sink)
	symMgr.sessions["sym-src"] = &sessionState{
		info:       models.SessionInfo{SessionID: "sym-src", ServerID: "srv-sym1", Host: "10.0.3.1", Port: 22, Username: "root"},
		sftpClient: newInMemorySFTPClient(t, symFS),
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}
	symMgr.sessions["sym-dst"] = &sessionState{
		info:       models.SessionInfo{SessionID: "sym-dst", ServerID: "srv-sym2", Host: "10.0.3.2", Port: 22, Username: "root"},
		sftpClient: newInMemorySFTPClient(t, dstFS),
		stopCh:     make(chan struct{}),
		dirCache:   make(map[string]dirCacheEntry),
	}
	if _, err := symMgr.SFTPTransferBetweenServers(context.Background(), models.SFTPPeerTransferRequest{
		SrcSessionID: "sym-src",
		SrcPaths:     []string{"/dlink"},
		DstSessionID: "sym-dst",
		DstDir:       "/dst",
		DeleteSource: true,
	}); err == nil || !strings.Contains(err.Error(), "剪切不支持") {
		t.Fatalf("expected strict cut error for broken symlink, got %v", err)
	}
	symFS.mu.Lock()
	if symFS.nodes["/dlink"] == nil {
		symFS.mu.Unlock()
		t.Fatal("broken symlink source must not be deleted on strict cut error")
	}
	symFS.mu.Unlock()
}
