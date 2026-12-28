package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/testkit"
)

var _ func(*App, string, []string, string) (int, error) = (*App).SFTPUploadPaths

func TestSFTPUploadPathsMixedDirectoryAndFiles(t *testing.T) {
	app, _ := newTestAppWithVault(t)
	khPath := filepath.Join(testAppTempDir(t), "known_hosts")
	app.sshMgr.SetKnownHostsPath(khPath)

	mock := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw"})
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "SFTP-Node",
		Host:     mock.Host,
		Port:     mock.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := app.ConnectServer(srv.ID, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer app.DisconnectSession(sess.SessionID)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, lErr := app.SFTPList(sess.SessionID, "/"); lErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	localRoot := testAppTempDir(t)
	subDir := filepath.Join(localRoot, "mydir", "nested")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fileInDir := filepath.Join(subDir, "inside.txt")
	regularAfterDir := filepath.Join(localRoot, "after.txt")
	if err := os.WriteFile(fileInDir, []byte("nested-body"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(regularAfterDir, []byte("after-body"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := app.SFTPMkdir(sess.SessionID, "/upload_test"); err != nil {
		t.Fatalf("SFTPMkdir failed: %v", err)
	}
	// Put directory FIRST and regular file SECOND to verify directory doesn't abort remaining regular files!
	count, err := app.SFTPUploadFiles(sess.SessionID, []string{filepath.Join(localRoot, "mydir"), regularAfterDir}, "/upload_test")
	if err != nil || count != 2 {
		t.Fatalf("SFTPUploadFiles mixed dir+file failed: count=%d err=%v", count, err)
	}

	c1, err := app.SFTPReadTextFile(sess.SessionID, "/upload_test/mydir/nested/inside.txt")
	if err != nil || c1.Content != "nested-body" {
		t.Fatalf("expected nested dir file uploaded, got %+v err=%v", c1, err)
	}
	c2, err := app.SFTPReadTextFile(sess.SessionID, "/upload_test/after.txt")
	if err != nil || c2.Content != "after-body" {
		t.Fatalf("expected regular file after dir uploaded, got %+v err=%v", c2, err)
	}
}
