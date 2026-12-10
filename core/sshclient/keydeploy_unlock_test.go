package sshclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"github.com/yellowdking/GravitySSH/core/vault"
	"golang.org/x/crypto/ssh"
)

type mockUnlockNode struct {
	mu               sync.Mutex
	hostSigner       ssh.Signer
	allowedPubBlob   []byte
	passwordAuthOn   bool
	expectedPassword string
	failVerifyPass   bool
	removedKeySeen   bool
	rollbackSeen     bool
	cleanupSeen      bool
	lastStdinPW      string
}

func (n *mockUnlockNode) startListener(t *testing.T) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			n.mu.Lock()
			ok := n.allowedPubBlob != nil && bytes.Equal(k.Marshal(), n.allowedPubBlob)
			n.mu.Unlock()
			if ok {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("publickey rejected")
		},
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			n.mu.Lock()
			ok := n.passwordAuthOn && !n.failVerifyPass && string(pass) == n.expectedPassword
			n.mu.Unlock()
			if ok {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("password rejected")
		},
	}
	cfg.AddHostKey(n.hostSigner)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-stop:
					return
				default:
					return
				}
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go n.handleSession(ch, chReqs)
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	return host, port, func() {
		close(stop)
		_ = ln.Close()
		wg.Wait()
	}
}

func (n *mockUnlockNode) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" || len(req.Payload) < 4 {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
		cmd := string(req.Payload[4 : 4+cmdLen])
		if req.WantReply {
			_ = req.Reply(true, nil)
		}
		stdinBytes, _ := io.ReadAll(ch)
		exitCode := 0

		n.mu.Lock()
		switch {
		case cmd == "true":
			// post-verify ping
		case strings.Contains(cmd, "chpasswd") && strings.Contains(cmd, "PasswordAuthentication yes"):
			lines := strings.Split(strings.TrimSpace(string(stdinBytes)), "\n")
			if len(lines) > 0 && lines[0] != "" {
				n.lastStdinPW = lines[0]
				n.expectedPassword = lines[0]
				n.passwordAuthOn = true
			} else {
				exitCode = 48
			}
		case strings.Contains(cmd, "rollback_from_bak"):
			n.rollbackSeen = true
			n.passwordAuthOn = false
		case strings.Contains(cmd, "authorized_keys.gssh.rm"):
			n.removedKeySeen = true
			n.allowedPubBlob = nil
		case strings.Contains(cmd, ".gravityssh-bak"):
			n.cleanupSeen = true
		}
		n.mu.Unlock()

		var status [4]byte
		binary.BigEndian.PutUint32(status[:], uint32(exitCode))
		_, _ = ch.SendRequest("exit-status", false, status[:])
		return
	}
}

func TestRestorePasswordLoginForKeyHappyPathAndRollback(t *testing.T) {
	useTempKnownHosts(t)

	prevVerify := setKeyDeployVerifyTimeout(400 * time.Millisecond)
	prevBackoff := setKeyDeployRetryBackoff(15 * time.Millisecond)
	t.Cleanup(func() {
		setKeyDeployVerifyTimeout(prevVerify)
		setKeyDeployRetryBackoff(prevBackoff)
	})

	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "unlock-host", "")
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}

	store, err := vault.Open(filepath.Join(testSSHVaultTempDir(t), "vault.gsv"), testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	keyMeta, err := store.GenerateSSHKey("bound-key", "ed25519", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyMeta.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(store, nil)

	// Input validation
	if _, err := m.RestorePasswordLoginForKey(context.Background(), keyMeta.ID, []string{"s1"}, ""); err == nil {
		t.Fatal("expected error for empty password")
	}
	if _, err := m.RestorePasswordLoginForKey(context.Background(), keyMeta.ID, []string{"s1"}, "bad\npw"); err == nil {
		t.Fatal("expected error for newline password")
	}
	if _, err := m.RestorePasswordLoginForKey(context.Background(), keyMeta.ID, nil, "ValidPass1"); err == nil {
		t.Fatal("expected error for empty serverIDs")
	}

	// Happy path
	nodeOK := &mockUnlockNode{
		hostSigner:     hostSigner,
		allowedPubBlob: pubKey.Marshal(),
	}
	h1, p1, stop1 := nodeOK.startListener(t)
	defer stop1()

	srvOK, err := store.SaveServer(models.ServerSaveRequest{
		Name: "UnlockOK", Host: h1, Port: p1, Username: "root",
		AuthType: models.AuthKey, SSHKeyID: keyMeta.ID, TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Key is initially locked
	if err := store.DeleteSSHKey(keyMeta.ID); err == nil {
		t.Fatal("expected DeleteSSHKey to fail while bound")
	}

	resOK, err := m.RestorePasswordLoginForKey(context.Background(), keyMeta.ID, []string{srvOK.ID}, "Restored!2026")
	if err != nil || len(resOK) != 1 || !resOK[0].OK || resOK[0].Message != "已恢复密码登录" {
		t.Fatalf("expected restore success, got %+v err=%v", resOK, err)
	}
	if !nodeOK.removedKeySeen || !nodeOK.cleanupSeen || nodeOK.rollbackSeen || nodeOK.lastStdinPW != "Restored!2026" {
		t.Fatalf("unexpected remote execution state: removed=%v cleanup=%v rollback=%v pw=%q",
			nodeOK.removedKeySeen, nodeOK.cleanupSeen, nodeOK.rollbackSeen, nodeOK.lastStdinPW)
	}

	updatedSrv, err := store.GetServerInternal(srvOK.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updatedSrv.AuthType != models.AuthPassword || updatedSrv.Password != "Restored!2026" || updatedSrv.SSHKeyID != "" {
		t.Fatalf("expected Vault server switched to AuthPassword, got %+v", updatedSrv)
	}
	// Key is now unlocked and deletable!
	if err := store.DeleteSSHKey(keyMeta.ID); err != nil {
		t.Fatalf("expected key to unlock after restoring password login, got %v", err)
	}

	// Failure + rollback path
	keyFail, err := store.GenerateSSHKey("fail-key", "ed25519", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	pubFail, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyFail.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	nodeFail := &mockUnlockNode{
		hostSigner:     hostSigner,
		allowedPubBlob: pubFail.Marshal(),
		failVerifyPass: true,
	}
	h2, p2, stop2 := nodeFail.startListener(t)
	defer stop2()

	srvFail, err := store.SaveServer(models.ServerSaveRequest{
		Name: "UnlockFail", Host: h2, Port: p2, Username: "root",
		AuthType: models.AuthKey, SSHKeyID: keyFail.ID, TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	resFail, err := m.RestorePasswordLoginForKey(context.Background(), keyFail.ID, []string{srvFail.ID}, "NewPassFail1")
	if err != nil || len(resFail) != 1 || resFail[0].OK || resFail[0].Message != "密码复核失败，已回滚（认证失败）" {
		t.Fatalf("expected password verify failure rollback message, got %+v err=%v", resFail, err)
	}
	if !nodeFail.rollbackSeen || nodeFail.removedKeySeen {
		t.Fatalf("expected sshd rollback without removing authorized_keys, rollback=%v removed=%v",
			nodeFail.rollbackSeen, nodeFail.removedKeySeen)
	}
	srvStillKey, err := store.GetServerInternal(srvFail.ID)
	if err != nil {
		t.Fatal(err)
	}
	if srvStillKey.AuthType != models.AuthKey || srvStillKey.SSHKeyID != keyFail.ID {
		t.Fatalf("expected Vault auth untouched after rollback, got %+v", srvStillKey)
	}

	// Jump-only server reports clear refusal
	srvJumpOnly, err := store.SaveServer(models.ServerSaveRequest{
		Name: "JumpOnly", Host: "10.0.0.9", Port: 22, Username: "root",
		AuthType: models.AuthPassword, Password: "pw",
		JumpHost: models.JumpSaveReq{
			Mode: models.JumpCustom, Host: "10.0.0.10", Port: 22, Username: "jump",
			AuthType: models.AuthKey, SSHKeyID: keyFail.ID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	resJump, err := m.RestorePasswordLoginForKey(context.Background(), keyFail.ID, []string{srvJumpOnly.ID}, "Pass123")
	if err != nil || len(resJump) != 1 || resJump[0].OK || !strings.Contains(resJump[0].Message, "跳板机") {
		t.Fatalf("expected jump-only message, got %+v err=%v", resJump, err)
	}
}

func TestBuildRemovePublicKeyCommand(t *testing.T) {
	_, info, err := sshkey.GenerateKeyPair("ed25519", "alice@host", "")
	if err != nil {
		t.Fatal(err)
	}
	clean, err := sanitizeAuthorizedPublicKey(info.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cmd := buildRemovePublicKeyCommand(clean)
	fields := strings.Fields(clean)
	for _, want := range []string{"authorized_keys.gssh.rm", fields[0], fields[1], "chmod 600 --", "restorecon"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("expected remove pubkey cmd to contain %q, got:\n%s", want, cmd)
		}
	}
}

func TestSSHDRestorePasswordScriptPreservesPortInLinuxShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux shell script test runs on Linux")
	}
	shBin, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found")
	}

	rootDir := t.TempDir()
	sshDir := filepath.Join(rootDir, "etc", "ssh")
	confDDir := filepath.Join(sshDir, "sshd_config.d")
	binDir := filepath.Join(rootDir, "bin")
	if err := os.MkdirAll(confDDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	origSshdConfig := strings.Join([]string{
		"# BEGIN GravitySSH Hardening",
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"ChallengeResponseAuthentication no",
		"PermitRootLogin prohibit-password",
		"Port 55822",
		"# END GravitySSH Hardening",
		"Include /etc/ssh/sshd_config.d/*.conf",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(sshDir, "sshd_config"), []byte(origSshdConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDDir, "00-gravityssh.conf"), []byte("# BEGIN GravitySSH Hardening\nPasswordAuthentication no\n# END GravitySSH Hardening\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDDir, "50-cloud-init.conf"), []byte("PasswordAuthentication no\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Mock sshd, chpasswd, and service executables
	fakeSSHD := "#!/bin/sh\nfor a in \"$@\"; do\n  if [ \"$a\" = \"-T\" ]; then\n    printf 'passwordauthentication yes\\npermitrootlogin yes\\nport 55822\\n'\n    exit 0\n  fi\ndone\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "sshd"), []byte(fakeSSHD), 0o755); err != nil {
		t.Fatal(err)
	}
	chpasswdLog := filepath.Join(rootDir, "chpasswd.log")
	fakeChpasswd := "#!/bin/sh\ncat > " + shellQuote(chpasswdLog) + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "chpasswd"), []byte(fakeChpasswd), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeService := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "service"), []byte(fakeService), 0o755); err != nil {
		t.Fatal(err)
	}

	// Build runnable script replacing /etc/ssh with temp dir (safe in test)
	rawScript := strings.ReplaceAll(buildSSHDRestorePasswordScript(), "/etc/ssh", sshDir)
	rawScript = strings.ReplaceAll(rawScript, "/run/systemd/system", filepath.Join(rootDir, "no-systemd"))
	// Inject our fake binDir AFTER PATH=... initialization inside buildSSHDRestorePasswordScript
	rawScript = strings.Replace(rawScript, "export PATH\n", "export PATH\nPATH=\""+binDir+":$PATH\"; export PATH\n", 1)

	scriptPath := filepath.Join(rootDir, "run.sh")
	if err := os.WriteFile(scriptPath, []byte(rawScript), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(shBin, scriptPath, "tok1", "root", "")
	cmd.Stdin = strings.NewReader("SuperSecret!99\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restore script failed: %v\noutput:\n%s", err, string(out))
	}

	gotMain, err := os.ReadFile(filepath.Join(sshDir, "sshd_config"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotMain), "Port 55822") ||
		!strings.Contains(string(gotMain), "PasswordAuthentication yes") ||
		!strings.Contains(string(gotMain), "PermitRootLogin yes") {
		t.Fatalf("unexpected sshd_config:\n%s", string(gotMain))
	}
	gotDropIn, err := os.ReadFile(filepath.Join(confDDir, "00-gravityssh.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotDropIn), "Port ") || !strings.Contains(string(gotDropIn), "PasswordAuthentication yes") {
		t.Fatalf("expected 00-gravityssh.conf without Port and with PasswordAuthentication yes, got:\n%s", string(gotDropIn))
	}
	gotCloud, err := os.ReadFile(filepath.Join(confDDir, "50-cloud-init.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotCloud), "# [gssh-prev] PasswordAuthentication no") {
		t.Fatalf("expected conflicting drop-in commented out, got:\n%s", string(gotCloud))
	}
	gotChpasswd, err := os.ReadFile(chpasswdLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(gotChpasswd)) != "root:SuperSecret!99" {
		t.Fatalf("expected chpasswd stdin 'root:SuperSecret!99', got %q", string(gotChpasswd))
	}
}
