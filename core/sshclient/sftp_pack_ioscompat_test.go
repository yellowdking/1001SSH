package sshclient

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestUnpackTarStreamAndPathTraversalGuardIOS(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	content := []byte("hello gravityssh")
	_ = tw.WriteHeader(&tar.Header{Name: "proj/", Typeflag: tar.TypeDir, Mode: 0o755})
	_ = tw.WriteHeader(&tar.Header{Name: "proj/app.conf", Typeflag: tar.TypeReg, Size: int64(len(content)), Mode: 0o644})
	_, _ = tw.Write(content)
	_ = tw.Close()

	dest := t.TempDir()
	n, err := unpackTarStream(&buf, dest)
	if err != nil || n != 1 {
		t.Fatalf("unpackTarStream failed: n=%d err=%v", n, err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "proj", "app.conf"))
	if err != nil || string(got) != "hello gravityssh" {
		t.Fatalf("unpacked content mismatch: %q err=%v", got, err)
	}

	// Reject path traversal
	var evil bytes.Buffer
	ew := tar.NewWriter(&evil)
	_ = ew.WriteHeader(&tar.Header{Name: "../../evil.txt", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644})
	_, _ = ew.Write([]byte("x"))
	_ = ew.Close()
	if _, err := unpackTarStream(&evil, dest); err == nil {
		t.Fatal("expected traversal path to be rejected")
	}

	// Drive/root, backslash traversal, NTFS ADS & invalid Windows filename char checks
	if runtime.GOOS == "windows" {
		if got, err := safeJoinLocal(`C:\`, "proj/app.conf"); err != nil || got != `C:\proj\app.conf` {
			t.Fatalf("safeJoinLocal on Windows drive root failed: got=%q err=%v", got, err)
		}
	} else {
		if got, err := safeJoinLocal("/", "proj/app.conf"); err != nil || got != "/proj/app.conf" {
			t.Fatalf("safeJoinLocal on POSIX root failed: got=%q err=%v", got, err)
		}
	}
	for _, bad := range []string{
		"../evil.txt",
		"sub/../../evil.txt",
		"bad\x00name",
		"dir/ctrl\x07.txt",
	} {
		if _, err := safeJoinLocal(dest, bad); err == nil {
			t.Fatalf("expected unsafe path %q to be rejected", bad)
		}
	}
	for _, winBad := range []string{
		`..\..\evil.txt`,
		"dir/sha256:abc",
		"file.txt:Zone.Identifier",
		"dir/a*b.txt",
		"dir/a?b.txt",
		`dir/a"b.txt`,
		"dir/a<b.txt",
		"dir/a>b.txt",
		"dir/a|b.txt",
		"dir/NUL.txt",
		"dir/COM1.log",
		"dir/trailing.",
	} {
		if _, err := safeJoinLocalForOS(dest, winBad, "windows"); err == nil {
			t.Fatalf("expected Windows unsafe path %q to be rejected", winBad)
		}
	}
	// macOS / iOS / Linux must allow colons in filenames (e.g. ISO-8601 timestamps, Maildir).
	if _, err := safeJoinLocalForOS(dest, "logs/2026-01-01T12:00:00Z.log", "darwin"); err != nil {
		t.Fatalf("expected colon filename allowed on darwin/ios, got: %v", err)
	}

	// Partial file cleanup on truncated tar copy error
	var trunc bytes.Buffer
	twTrunc := tar.NewWriter(&trunc)
	_ = twTrunc.WriteHeader(&tar.Header{Name: "partial/big.bin", Typeflag: tar.TypeReg, Size: 1024, Mode: 0o644})
	_, _ = twTrunc.Write([]byte("only-16-bytes---"))
	// Intentionally do not finish writing 1024 bytes or close tar writer -> io.ErrUnexpectedEOF mid-copy
	if _, err := unpackTarStream(&trunc, dest); err == nil {
		t.Fatal("expected truncated tar stream to fail")
	}
	if _, statErr := os.Stat(filepath.Join(dest, "partial", "big.bin")); !os.IsNotExist(statErr) {
		t.Fatalf("expected partial unpacked file to be removed on copy error, statErr=%v", statErr)
	}
}

func TestSFTPCompressEmptyDirAndExtractTreeCacheInvalidationIOS(t *testing.T) {
	var (
		cmdMu  sync.Mutex
		ranCmd string
	)
	cli := startMockSSHSFTPServer(t, &mFS{m: map[string]*mNode{}}, func(cmd string) (string, uint32) {
		cmdMu.Lock()
		ranCmd = cmd
		cmdMu.Unlock()
		return "", 0
	})
	m := NewManager(nil, nil)
	s := &sessionState{
		dialRes: &DialResult{Client: cli},
		stopCh:  make(chan struct{}),
		dirCache: map[string]dirCacheEntry{
			"/":           {entries: nil},
			"/work":       {entries: nil},
			"/work/sub":   {entries: nil},
			"/work/sub/a": {entries: nil},
			"/other":      {entries: nil},
		},
	}
	m.sessions["s1"] = s

	// Chrooted SFTP (sftpWD == "/" != ssh pwd) must be blocked from running remote shell archive commands.
	if _, err := m.SFTPCompress("s1", "/work", []string{"foo"}, "tar.gz"); err == nil {
		t.Fatal("expected chrooted SFTP session to reject SFTPCompress")
	}
	if _, err := m.SFTPExtractArchive("s1", "/work/pkg.tar.gz"); err == nil {
		t.Fatal("expected chrooted SFTP session to reject SFTPExtractArchive")
	}

	s.mu.Lock()
	s.sshSameFSChecked = true
	s.sshSameFS = true
	s.mu.Unlock()

	if _, err := m.SFTPCompress("s1", "", []string{"foo"}, "tar.gz"); err != nil {
		t.Fatalf("SFTPCompress with empty dir failed: %v", err)
	}
	cmdMu.Lock()
	gotCmd := ranCmd
	cmdMu.Unlock()
	if !strings.Contains(gotCmd, "cd -- '/' &&") {
		t.Fatalf("expected empty remoteDir to resolve to '/', got cmd: %q", gotCmd)
	}
	s.mu.Lock()
	_, rootCached := s.dirCache["/"]
	s.mu.Unlock()
	if rootCached {
		t.Fatal("expected '/' cache entry invalidated after SFTPCompress with empty remoteDir")
	}

	if _, err := m.SFTPExtractArchive("s1", "/work/pkg.tar.gz"); err != nil {
		t.Fatalf("SFTPExtractArchive failed: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, stale := range []string{"/work", "/work/sub", "/work/sub/a"} {
		if _, ok := s.dirCache[stale]; ok {
			t.Fatalf("expected tree cache entry %q invalidated after extract", stale)
		}
	}
	if _, ok := s.dirCache["/other"]; !ok {
		t.Fatal("expected unrelated /other cache entry preserved")
	}
}
