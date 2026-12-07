package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/testkit"
)

func TestV222SuggestCommandsForSessionContainerNamesAndDirWait(t *testing.T) {
	app, _ := newTestAppWithVault(t)
	khPath := filepath.Join(testAppTempDir(t), "known_hosts")
	app.sshMgr.SetKnownHostsPath(khPath)

	mock := testkit.NewMockSSHServer(t, testkit.MockSSHOptions{Password: "pw"})
	srv, err := app.SaveServer(models.ServerSaveRequest{
		Name:     "AC-Node",
		Host:     mock.Host,
		Port:     mock.Port,
		Username: "root",
		AuthType: models.AuthPassword,
		Password: "pw",
	})
	if err != nil {
		t.Fatalf("SaveServer failed: %v", err)
	}
	sess, err := app.ConnectServer(srv.ID, 120, 32)
	if err != nil {
		t.Fatalf("ConnectServer failed: %v", err)
	}
	defer app.DisconnectSession(sess.SessionID)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, lErr := app.SFTPList(sess.SessionID, "/"); lErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := app.SFTPMkdir(sess.SessionID, "/ac_v222_dir"); err != nil {
		t.Fatalf("SFTPMkdir failed: %v", err)
	}

	// SuggestCommandsForSession must wait up to 180ms for cold directory warmup on path completion.
	dirItems, err := app.SuggestCommandsForSession("cd /ac_v22", srv.ID, sess.SessionID)
	if err != nil {
		t.Fatalf("SuggestCommandsForSession path failed: %v", err)
	}
	foundDir := false
	for _, it := range dirItems {
		if it.Source == "dir" && it.Command == "ac_v222_dir/" {
			foundDir = true
			break
		}
	}
	if !foundDir {
		t.Fatalf("expected ac_v222_dir/ in path suggestions, got %+v", dirItems)
	}

	// OpsInspect populates live cached container names, which SuggestCommandsForSession must forward!
	if _, err := app.OpsInspect(sess.SessionID, "docker"); err == nil {
		names := app.sshMgr.PeekCachedContainerNames(sess.SessionID)
		if len(names) > 0 {
			cItems, cErr := app.SuggestCommandsForSession("docker logs ", srv.ID, sess.SessionID)
			if cErr != nil {
				t.Fatalf("SuggestCommandsForSession docker logs failed: %v", cErr)
			}
			want := names[0]
			foundContainer := false
			for _, it := range cItems {
				if it.Command == want {
					foundContainer = true
					break
				}
			}
			if !foundContainer {
				t.Fatalf("expected container %q in docker logs suggestions, got %+v", want, cItems)
			}
		}
	}
}
