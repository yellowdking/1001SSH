package sshclient

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSFTPDownloadCleanupOnErrorAndOpenFileEventIOS(t *testing.T) {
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

	// 2. Mid-transfer read failure must remove the truncated local file.
	partialPath := filepath.Join(tmpDir, "partial.bin")
	if err := m.SFTPDownload("s1", "/large.bin", partialPath); err == nil {
		t.Fatal("expected mid-transfer download error")
	}
	if _, statErr := os.Stat(partialPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected truncated file %q to be removed on failure, statErr=%v", partialPath, statErr)
	}

	// 3. Existing local file must NOT be truncated or deleted when mid-transfer download fails.
	existingFile := filepath.Join(tmpDir, "keep-me.bin")
	if err := os.WriteFile(existingFile, []byte("existing-precious-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.SFTPDownload("s1", "/large.bin", existingFile); err == nil {
		t.Fatal("expected mid-transfer download error over existing file")
	}
	keptBytes, readErr := os.ReadFile(existingFile)
	if readErr != nil || string(keptBytes) != "existing-precious-data" {
		t.Fatalf("expected existing local file preserved on failed SFTPDownload, got %q err=%v", string(keptBytes), readErr)
	}
}
