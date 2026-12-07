package sshclient

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		for i := 0; i < 25; i++ {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return dir
}

func useTempKnownHostsIOS(t *testing.T) string {
	t.Helper()
	khPath := filepath.Join(testTempDir(t), ".ssh", "known_hosts")
	prev := setKnownHostsPathFunc(func() string { return khPath })
	t.Cleanup(func() { setKnownHostsPathFunc(prev) })
	return khPath
}
