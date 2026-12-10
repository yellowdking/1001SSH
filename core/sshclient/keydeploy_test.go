package sshclient

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"github.com/yellowdking/GravitySSH/core/vault"
	"golang.org/x/crypto/ssh"
)

type testNoopProtector struct{}

func (testNoopProtector) Protect(p []byte) ([]byte, error)   { return append([]byte(nil), p...), nil }
func (testNoopProtector) Unprotect(c []byte) ([]byte, error) { return append([]byte(nil), c...), nil }
func (testNoopProtector) EngineName() string                 { return "test-noop" }
func (testNoopProtector) IsMachineBound() bool               { return false }
func (testNoopProtector) IsUserBound() bool                  { return false }

func testSSHVaultTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		for range 30 {
			if os.RemoveAll(dir) == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return dir
}

func TestSanitizeAuthorizedPublicKey(t *testing.T) {
	_, edInfo, err := sshkey.GenerateKeyPair("ed25519", "alice@laptop", "")
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	edPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(edInfo.PublicKey))
	if err != nil {
		t.Fatalf("parse ed25519 pubkey: %v", err)
	}
	edClean := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edPub)))

	got, err := sanitizeAuthorizedPublicKey("  " + edClean + " alice@laptop  ")
	if err != nil {
		t.Fatalf("expected valid key with comment to succeed, got: %v", err)
	}
	if got != edClean {
		t.Fatalf("expected clean %q, got %q", edClean, got)
	}

	badInputs := []string{
		"",
		"   ",
		edClean + "\n" + edClean,
		edClean + "\r",
		edClean + "\x00",
		`command="id",no-pty ` + edClean,
		`from="10.0.0.1" ` + edClean,
		`-f /etc/passwd`,
		edClean + " comment\nsecond-line",
		"ssh-ed25519 NOT_VALID_BASE64!!!",
	}
	for _, bad := range badInputs {
		if res, err := sanitizeAuthorizedPublicKey(bad); err == nil {
			t.Fatalf("expected %q to be rejected, but got %q", bad, res)
		}
	}
}

func TestBuildKeyDeployAndHardeningCommands(t *testing.T) {
	_, edInfo, err := sshkey.GenerateKeyPair("ed25519", "test", "")
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(edInfo.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	cleanKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edPub)))
	cmd := buildKeyDeployCommand(cleanKey)

	for _, want := range []string{
		"env LC_ALL=C sh -c ",
		"umask 077",
		"chmod go-w --",
		"chmod 700 --",
		"chmod 600 --",
		"grep -qxF --",
		"tail -c 1",
		"mv -f --",
		"flock -n 9",
		"restorecon",
		cleanKey,
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("expected deploy command to contain %q, got:\n%s", want, cmd)
		}
	}

	clearCmd := buildClearOldKeysCommand(cleanKey, "tok1234")
	for _, want := range []string{
		".authorized_keys.gssh.bak.$tok",
		".authorized_keys2.gssh.bak.$tok",
		"flock -n 9",
		"chmod 600 --",
		"restorecon",
		cleanKey,
		"tok1234",
	} {
		if !strings.Contains(clearCmd, want) {
			t.Fatalf("expected clearOldKeys command to contain %q, got:\n%s", want, clearCmd)
		}
	}

	restoreCmd := buildRestoreOldKeysCommand("tok1234")
	for _, want := range []string{
		".authorized_keys.gssh.bak.$tok",
		".authorized_keys2.gssh.bak.$tok",
		`mv -f -- "$bak" "$ak"`,
		`mv -f -- "$bak2" "$ak2"`,
		"chmod 600 --",
		"restorecon",
		"tok1234",
	} {
		if !strings.Contains(restoreCmd, want) {
			t.Fatalf("expected restoreOldKeys command to contain %q, got:\n%s", want, restoreCmd)
		}
	}

	cleanupAkCmd := buildCleanupOldKeysBackupCommand("tok1234")
	if !strings.Contains(cleanupAkCmd, ".authorized_keys.gssh.bak.$tok") || !strings.Contains(cleanupAkCmd, ".authorized_keys2.gssh.bak.$tok") {
		t.Fatalf("unexpected cleanupOldKeysBackup command:\n%s", cleanupAkCmd)
	}

	applyScript := buildSSHDApplyScript()
	for _, want := range []string{
		"exec </dev/null",
		"# BEGIN GravitySSH Hardening",
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitRootLogin prohibit-password",
		"zz-gravityssh-port.conf",
		`systemctl stop "$sv"`,
		`if [ "$np" -eq 0 ] || [ "$km" = "control-group" ]`,
		`PREV_PORTS=`,
		`BLK_AUTH=`,
		`BLK_MAIN=`,
		`00-gravityssh.conf`,
	} {
		if !strings.Contains(applyScript, want) {
			t.Fatalf("expected apply script to contain %q", want)
		}
	}
	if !strings.Contains(applyScript, `printf '%s\n' "$BLK_AUTH" > /etc/ssh/sshd_config.d/00-gravityssh.conf`) {
		t.Fatalf("expected 00-gravityssh.conf drop-in to receive BLK_AUTH (without duplicate Port)")
	}
}

func TestSSHDApplyScriptPreservesHardenedBlockPortInLinuxShell(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX sh/awk execution test runs on Linux CI")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh missing")
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk missing")
	}

	rawScript := buildSSHDApplyScript()
	startIdx := strings.Index(rawScript, "HAS_PORT=0;")
	endRel := -1
	if startIdx >= 0 {
		endRel = strings.Index(rawScript[startIdx:], "command -v restorecon")
	}
	if startIdx < 0 || endRel <= 0 {
		t.Fatalf("unexpected script boundaries: start=%d endRel=%d", startIdx, endRel)
	}
	snippet := rawScript[startIdx : startIdx+endRel]

	runScenario := func(newPort string) (mainCfg, dropinCfg string) {
		t.Helper()
		tmpDir := t.TempDir()
		etcSSH := filepath.Join(tmpDir, "etc", "ssh")
		confD := filepath.Join(etcSSH, "sshd_config.d")
		bakDir := filepath.Join(tmpDir, "bak")
		if err := os.MkdirAll(confD, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(bakDir, "conf.d"), 0o755); err != nil {
			t.Fatal(err)
		}
		origMain := `# BEGIN GravitySSH Hardening
PubkeyAuthentication yes
PasswordAuthentication yes
PermitRootLogin yes
Port 55822
# END GravitySSH Hardening
Include /etc/ssh/sshd_config.d/*.conf
#Port 22
`
		origDropin := `# BEGIN GravitySSH Hardening
PubkeyAuthentication yes
PasswordAuthentication no
Port 55822
# END GravitySSH Hardening
`
		if err := os.WriteFile(filepath.Join(etcSSH, "sshd_config"), []byte(origMain), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(confD, "00-gravityssh.conf"), []byte(origDropin), 0o644); err != nil {
			t.Fatal(err)
		}

		// Re-point /etc/ssh to tmpDir/etc/ssh and stub $BAK + rollback_from_bak cleanly.
		rewritten := strings.ReplaceAll(snippet, "/etc/ssh", etcSSH)
		prefix := "set -eu\nNEW_PORT=" + newPort + "\nHAS_CRA=0\nIS_ROOT=1\nBAK=" + shellQuote(bakDir) + "\nrollback_from_bak() { :; }\n"
		// Fix regex check inside rewritten snippet which inspects Include path in sshd_config (still mentions /etc/ssh/sshd_config.d/*.conf)
		rewritten = strings.ReplaceAll(rewritten, `if(tolower(s) ~ /^include[ \t]+.*`+strings.ReplaceAll(etcSSH, "/", `\/`), `if(tolower(s) ~ /^include[ \t]+.*`)

		out, err := exec.Command("sh", "-c", prefix+rewritten).CombinedOutput()
		if err != nil {
			t.Fatalf("sh execution failed (NEW_PORT=%s): %v\n%s", newPort, err, string(out))
		}
		mb, err := os.ReadFile(filepath.Join(etcSSH, "sshd_config"))
		if err != nil {
			t.Fatal(err)
		}
		db, err := os.ReadFile(filepath.Join(confD, "00-gravityssh.conf"))
		if err != nil {
			t.Fatal(err)
		}
		return string(mb), string(db)
	}

	// Case 1: NEW_PORT=0 (unchanged port) preserves single Port 55822 in sshd_config and omits Port from 00-gravityssh.conf
	main0, drop0 := runScenario("0")
	if strings.Count(main0, "Port 55822") != 1 || strings.Contains(main0, "# [gssh-prev] Port 55822") {
		t.Fatalf("expected exactly one Port 55822 in sshd_config:\n%s", main0)
	}
	if strings.Contains(drop0, "Port ") {
		t.Fatalf("00-gravityssh.conf must not duplicate Port:\n%s", drop0)
	}

	// Case 2: NEW_PORT=55999 replaces Port 55822 with single Port 55999 in sshd_config and omits Port from 00-gravityssh.conf
	main1, drop1 := runScenario("55999")
	if strings.Contains(main1, "Port 55822") || strings.Count(main1, "Port 55999") != 1 {
		t.Fatalf("expected Port 55999 only in sshd_config:\n%s", main1)
	}
	if strings.Contains(drop1, "Port ") {
		t.Fatalf("00-gravityssh.conf must not duplicate Port:\n%s", drop1)
	}
}

func TestDeploySSHKeyToServersSeparateExecTimeoutClosesConn(t *testing.T) {
	useTempKnownHosts(t)

	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "kd-host", "")
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	scfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pass) == "pw" {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
	}
	scfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var connClosed atomic.Bool
	connClosedCh := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() {
					_ = nc.Close()
					connClosed.Store(true)
					select {
					case connClosedCh <- struct{}{}:
					default:
					}
				}()
				sc, chs, reqs, err := ssh.NewServerConn(nc, scfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for chReq := range chs {
					ch, cr, err := chReq.Accept()
					if err != nil {
						return
					}
					go func(ch ssh.Channel, cr <-chan *ssh.Request) {
						defer ch.Close()
						for r := range cr {
							if r.Type == "exec" {
								_ = r.Reply(true, nil)
							}
						}
					}(ch, cr)
				}
			}(c)
		}
	}()

	store, err := vault.Open(filepath.Join(testSSHVaultTempDir(t), "vault.gsv"), testNoopProtector{})
	if err != nil {
		t.Fatalf("vault.Open: %v", err)
	}
	defer store.Close()

	keyMeta, err := store.GenerateSSHKey("deploy-key", "ed25519", "", "unit-test")
	if err != nil {
		t.Fatalf("GenerateSSHKey: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	srvView, err := store.SaveServer(models.ServerSaveRequest{
		Name:           "StallDeploySrv",
		Host:           addr.IP.String(),
		Port:           addr.Port,
		Username:       "root",
		AuthType:       models.AuthPassword,
		Password:       "pw",
		TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatalf("SaveServer: %v", err)
	}

	prevExecTimeout := setKeyDeployExecTimeout(200 * time.Millisecond)
	t.Cleanup(func() { setKeyDeployExecTimeout(prevExecTimeout) })

	m := NewManager(store, nil)
	start := time.Now()
	results, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srvView.ID}, 0, false)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DeploySSHKeyToServers returned top-level error: %v", err)
	}
	if len(results) != 1 || results[0].OK {
		t.Fatalf("expected 1 failed deploy result on exec timeout, got %+v", results)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("DeploySSHKeyToServers hung for %v past exec timeout", elapsed)
	}

	select {
	case <-connClosedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected deployKeyToOneServer to close single-use SSH connection when exec timed out")
	}
	if !connClosed.Load() {
		t.Fatal("expected underlying TCP connection closed")
	}
}

type mockHardeningNode struct {
	mu               sync.Mutex
	hostSigner       ssh.Signer
	allowPassword    bool
	allowedPubBlob   []byte
	deployedCleanKey string
	authKeys         []string
	authKeys2        []string
	bakAuthKeys      []string
	bakAuthKeys2     []string
	hasBakAuthKeys   bool
	hasBakAuthKeys2  bool
	failClearOldKeys bool
	rejectPreProbe   bool
	failPostVerify   bool
	hardened         bool
	dropPostVerifyN  int
	cmds             []string
	stdinPayloads    []string
	rollbackExecuted bool
	cleanupExecuted  bool
	akRestored       bool
	akCleaned        bool
}

func matchesAnyAuthorizedKeyLine(lines []string, candidate ssh.PublicKey) bool {
	candBytes := string(candidate.Marshal())
	for _, line := range lines {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err == nil && string(pk.Marshal()) == candBytes {
			return true
		}
	}
	return false
}

func (n *mockHardeningNode) startListener(t *testing.T, rejectAll bool) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if rejectAll {
		// Immediately close accepted connections or close listener to simulate blocked/closed port.
		addr := ln.Addr().(*net.TCPAddr)
		_ = ln.Close()
		return addr.IP.String(), addr.Port, func() {}
	}

	scfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			n.mu.Lock()
			ok := n.allowPassword && string(pass) == "sudo-secret-pw"
			n.mu.Unlock()
			if ok {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			n.mu.Lock()
			var ok bool
			if !n.rejectPreProbe {
				if n.hardened && n.dropPostVerifyN > 0 {
					n.dropPostVerifyN--
					n.mu.Unlock()
					return nil, ssh.ErrNoAuth
				}
				if len(n.authKeys) > 0 || len(n.authKeys2) > 0 {
					ok = matchesAnyAuthorizedKeyLine(n.authKeys, key) || matchesAnyAuthorizedKeyLine(n.authKeys2, key)
				} else {
					ok = len(n.allowedPubBlob) > 0 && string(key.Marshal()) == string(n.allowedPubBlob)
				}
			}
			n.mu.Unlock()
			if ok {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
	}
	scfg.AddHostKey(n.hostSigner)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				sc, chs, reqs, err := ssh.NewServerConn(nc, scfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for chReq := range chs {
					ch, cr, err := chReq.Accept()
					if err != nil {
						return
					}
					go func(ch ssh.Channel, cr <-chan *ssh.Request) {
						defer ch.Close()
						for r := range cr {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var cmd string
							if len(r.Payload) >= 4 {
								ln := binary.BigEndian.Uint32(r.Payload[:4])
								if int(4+ln) <= len(r.Payload) {
									cmd = string(r.Payload[4 : 4+ln])
								}
							}
							_ = r.Reply(true, nil)
							var stdinBytes []byte
							if strings.Contains(cmd, "sudo -S") {
								stdinBytes, _ = io.ReadAll(ch)
							}
							code := uint32(0)
							n.mu.Lock()
							n.cmds = append(n.cmds, cmd)
							if len(stdinBytes) > 0 {
								n.stdinPayloads = append(n.stdinPayloads, string(stdinBytes))
							}
							switch {
							case strings.Contains(cmd, ".authorized_keys.gssh.bak.$tok") && strings.Contains(cmd, `cp -pf -- "$ak" "$bak"`):
								n.bakAuthKeys = append([]string(nil), n.authKeys...)
								n.hasBakAuthKeys = true
								if len(n.authKeys2) > 0 {
									n.bakAuthKeys2 = append([]string(nil), n.authKeys2...)
									n.hasBakAuthKeys2 = true
								}
								if n.failClearOldKeys {
									code = 1
								} else {
									n.authKeys2 = nil
									if n.deployedCleanKey != "" {
										n.authKeys = []string{n.deployedCleanKey}
									}
									if n.failPostVerify {
										n.authKeys = nil
										n.allowedPubBlob = nil
									}
								}
							case strings.Contains(cmd, ".authorized_keys.gssh.bak.$tok") && strings.Contains(cmd, "rc=0"):
								n.akRestored = true
								if n.hasBakAuthKeys {
									n.authKeys = append([]string(nil), n.bakAuthKeys...)
									n.hasBakAuthKeys = false
									n.bakAuthKeys = nil
								}
								if n.hasBakAuthKeys2 {
									n.authKeys2 = append([]string(nil), n.bakAuthKeys2...)
									n.hasBakAuthKeys2 = false
									n.bakAuthKeys2 = nil
								}
							case strings.Contains(cmd, `rm -f -- "$d/.authorized_keys.gssh.bak.$tok"`):
								n.akCleaned = true
								n.hasBakAuthKeys = false
								n.bakAuthKeys = nil
								n.hasBakAuthKeys2 = false
								n.bakAuthKeys2 = nil
							case strings.Contains(cmd, "authorized_keys"):
								if n.deployedCleanKey != "" && !matchesStringSlice(n.authKeys, n.deployedCleanKey) {
									n.authKeys = append(n.authKeys, n.deployedCleanKey)
								}
							case strings.Contains(cmd, "# BEGIN GravitySSH Hardening"):
								n.allowPassword = false
								n.hardened = true
								if n.failPostVerify && len(n.authKeys) == 0 {
									n.allowedPubBlob = nil
								}
							case strings.Contains(cmd, "rollback_from_bak") && !strings.Contains(cmd, "# BEGIN GravitySSH Hardening"):
								n.rollbackExecuted = true
								n.allowPassword = true
							case strings.Contains(cmd, "rm -rf -- \"/etc/ssh/.gravityssh-bak."):
								n.cleanupExecuted = true
							}
							n.mu.Unlock()
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
							return
						}
					}(ch, cr)
				}
			}(c)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = ln.Close() }
}

func TestDeploySSHKeyHardeningPortSwitchRollbackKnownHostsAndPasswordWipe(t *testing.T) {
	khPath := useTempKnownHosts(t)

	prevVerify := setKeyDeployVerifyTimeout(400 * time.Millisecond)
	prevBackoff := setKeyDeployRetryBackoff(20 * time.Millisecond)
	t.Cleanup(func() {
		setKeyDeployVerifyTimeout(prevVerify)
		setKeyDeployRetryBackoff(prevBackoff)
	})

	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "harden-host", "")
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	stalePEM, _, _ := sshkey.GenerateKeyPair("ed25519", "stale-host", "")
	staleSigner, _ := ssh.ParsePrivateKey([]byte(stalePEM))

	store, err := vault.Open(filepath.Join(testSSHVaultTempDir(t), "vault.gsv"), testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	keyMeta, err := store.GenerateSSHKey("prod-ed25519", "ed25519", "", "ops")
	if err != nil {
		t.Fatal(err)
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyMeta.PublicKey))
	if err != nil {
		t.Fatal(err)
	}

	m := NewManager(store, nil)

	// 0. Invalid port validation
	if _, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{"s1"}, -1, false); err == nil {
		t.Fatal("expected negative port to be rejected")
	}
	if _, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{"s1"}, 70000, false); err == nil {
		t.Fatal("expected >65535 port to be rejected")
	}

	// 1. Pre-probe abort (Step B fails -> sshd_config never touched, Vault password intact!)
	node1 := &mockHardeningNode{
		hostSigner:     hostSigner,
		allowPassword:  true,
		allowedPubBlob: pubKey.Marshal(),
		rejectPreProbe: true,
	}
	h1, p1, stop1 := node1.startListener(t, false)
	defer stop1()
	srv1, err := store.SaveServer(models.ServerSaveRequest{
		Name: "AbortNode", Host: h1, Port: p1, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	res1, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srv1.ID}, 0, false)
	if err != nil || len(res1) != 1 || res1[0].OK || res1[0].Message != "密钥验证失败，未修改服务配置" {
		t.Fatalf("expected pre-probe abort message, got %+v err=%v", res1, err)
	}
	node1.mu.Lock()
	for _, c := range node1.cmds {
		if strings.Contains(c, "# BEGIN GravitySSH Hardening") {
			t.Fatal("sshd hardening must NOT execute when pre-probe fails")
		}
	}
	node1.mu.Unlock()
	if got1, _ := store.GetServerInternal(srv1.ID); got1.Password != "sudo-secret-pw" || got1.AuthType != models.AuthPassword {
		t.Fatalf("vault server config should remain untouched on pre-probe abort: %+v", got1)
	}

	// 2. Step E rollback on unreachable new port (conn1 stays open and executes rollback!)
	node2 := &mockHardeningNode{
		hostSigner:     hostSigner,
		allowPassword:  true,
		allowedPubBlob: pubKey.Marshal(),
	}
	h2, p2, stop2 := node2.startListener(t, false)
	defer stop2()
	_, closedPort, _ := node2.startListener(t, true)
	srv2, err := store.SaveServer(models.ServerSaveRequest{
		Name: "RollbackNode", Host: h2, Port: p2, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srv2.ID}, closedPort, false)
	if err != nil || len(res2) != 1 || res2[0].OK || !strings.Contains(res2[0].Message, "已回滚") {
		t.Fatalf("expected Step E port failure rollback result, got %+v err=%v", res2, err)
	}
	node2.mu.Lock()
	rolledBack := node2.rollbackExecuted
	node2.mu.Unlock()
	if !rolledBack {
		t.Fatal("expected Step E failure to execute remote rollback over conn1")
	}
	if got2, _ := store.GetServerInternal(srv2.ID); got2.Port != p2 || got2.Password != "sudo-secret-pw" {
		t.Fatalf("expected Vault port and password preserved after rollback, got %+v", got2)
	}

	// 3. Full Happy Path with Port Migration, sudo stdin password feed, stale known_hosts replacement, and Vault password wipe!
	node3 := &mockHardeningNode{
		hostSigner:     hostSigner,
		allowPassword:  true,
		allowedPubBlob: pubKey.Marshal(),
	}
	h3, oldPort3, stop3Old := node3.startListener(t, false)
	defer stop3Old()
	_, newPort3, stop3New := node3.startListener(t, false)
	defer stop3New()

	// Seed a stale host key at [h3]:newPort3 to verify MigrateKnownHostPort replaces it cleanly.
	_ = os.MkdirAll(filepath.Dir(khPath), 0o700)
	staleLine := "[" + h3 + "]:" + strings.TrimSpace(
		func() string { return net.JoinHostPort(h3, "") }()[:0],
	)
	_ = staleLine
	if err := os.WriteFile(khPath, []byte(
		"["+h3+"]:"+itoaTest(newPort3)+" "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(staleSigner.PublicKey())))+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	srv3, err := store.SaveServer(models.ServerSaveRequest{
		Name: "ProdNode", Host: h3, Port: oldPort3, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	res3, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srv3.ID, " " + srv3.ID + " ", "missing-id"}, newPort3, false)
	if err != nil || len(res3) != 2 {
		t.Fatalf("unexpected DeploySSHKeyToServers result: %+v err=%v", res3, err)
	}
	if !res3[0].OK || res3[0].Message != "已部署 · 端口 "+itoaTest(newPort3) {
		t.Fatalf("unexpected success message: %+v", res3[0])
	}
	if res3[1].OK || res3[1].ServerID != "missing-id" {
		t.Fatalf("expected missing-id failure, got %+v", res3[1])
	}

	node3.mu.Lock()
	cleaned := node3.cleanupExecuted
	stdinFeeds := append([]string(nil), node3.stdinPayloads...)
	allCmds := append([]string(nil), node3.cmds...)
	node3.mu.Unlock()
	if !cleaned {
		t.Fatal("expected backup cleanup script to run after Step E succeeded")
	}
	if len(stdinFeeds) == 0 || stdinFeeds[0] != "sudo-secret-pw\n" {
		t.Fatalf("expected sudo password passed via SSH stdin, got %#v", stdinFeeds)
	}
	for _, c := range allCmds {
		if strings.Contains(c, "sudo-secret-pw") {
			t.Fatalf("CRITICAL: plaintext sudo password leaked into remote command string: %s", c)
		}
	}

	// Vault ServerConfig must have AuthKey, SSHKeyID=keyMeta.ID, Port=newPort3, and Password=""!
	updated3, err := store.GetServerInternal(srv3.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated3.AuthType != models.AuthKey || updated3.SSHKeyID != keyMeta.ID || updated3.Port != newPort3 || updated3.Password != "" {
		t.Fatalf("unexpected hardened Vault ServerConfig: %+v", updated3)
	}

	// Subsequent standard TOFU DialServer & TestConnection on newPort3 must succeed (stale key replaced)
	// and TestConnection must return minimalist "已连通 <N>ms"!
	msg, err := m.TestConnection(context.Background(), models.ServerSaveRequest{
		ID:       srv3.ID,
		Host:     h3,
		Port:     newPort3,
		Username: "ubuntu",
		AuthType: models.AuthKey,
		SSHKeyID: keyMeta.ID,
	})
	if err != nil {
		t.Fatalf("TestConnection on migrated port failed (known_hosts not migrated?): %v", err)
	}
	if !strings.HasPrefix(msg, "已连通 ") || !strings.HasSuffix(msg, "ms") || strings.Contains(msg, h3) {
		t.Fatalf("TestConnection violated minimalist format: %q", msg)
	}

	// 4. Context cancellation while verifyHardenedEndpoint is in-flight MUST NOT close conn1 before rollback!
	tarpitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tarpitLn.Close()
	verifyEntered := make(chan struct{}, 1)
	tarpitConns := make(chan net.Conn, 4)
	go func() {
		for {
			c, aErr := tarpitLn.Accept()
			if aErr != nil {
				return
			}
			tarpitConns <- c
			select {
			case verifyEntered <- struct{}{}:
			default:
			}
		}
	}()
	defer func() {
		for {
			select {
			case c := <-tarpitConns:
				_ = c.Close()
			default:
				return
			}
		}
	}()

	node4 := &mockHardeningNode{
		hostSigner:     hostSigner,
		allowPassword:  true,
		allowedPubBlob: pubKey.Marshal(),
	}
	h4, p4, stop4 := node4.startListener(t, false)
	defer stop4()
	srv4, err := store.SaveServer(models.ServerSaveRequest{
		Name: "CancelMidVerifyNode", Host: h4, Port: p4, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	prevVerifyLong := setKeyDeployVerifyTimeout(5 * time.Second)
	defer func() { setKeyDeployVerifyTimeout(prevVerifyLong) }()

	cancelCtx, cancelDeploy := context.WithCancel(context.Background())
	go func() {
		<-verifyEntered
		cancelDeploy()
	}()
	tarpitPort := tarpitLn.Addr().(*net.TCPAddr).Port
	res4, err := m.DeploySSHKeyToServers(cancelCtx, keyMeta.ID, []string{srv4.ID}, tarpitPort, false)
	if err != nil || len(res4) != 1 || res4[0].OK || !strings.Contains(res4[0].Message, "已回滚") {
		t.Fatalf("expected clean rollback when ctx cancels mid-Step-E, got %+v err=%v", res4, err)
	}
	node4.mu.Lock()
	rolledBackOnCancel := node4.rollbackExecuted
	passRestored := node4.allowPassword
	node4.mu.Unlock()
	if !rolledBackOnCancel || !passRestored {
		t.Fatalf("expected rollback script to execute over open conn1 despite ctx cancel: rolledBack=%v passRestored=%v", rolledBackOnCancel, passRestored)
	}
}

func matchesStringSlice(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func dialWithPrivateKeyForTest(host string, port int, user string, privPEM string) error {
	signer, err := ssh.ParsePrivateKey([]byte(privPEM))
	if err != nil {
		return err
	}
	cli, err := ssh.Dial("tcp", net.JoinHostPort(host, itoaTest(port)), &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err != nil {
		return err
	}
	return cli.Close()
}

func TestDeploySSHKeyClearOldKeysPruneAndRollback(t *testing.T) {
	useTempKnownHosts(t)

	prevVerify := setKeyDeployVerifyTimeout(400 * time.Millisecond)
	prevBackoff := setKeyDeployRetryBackoff(20 * time.Millisecond)
	t.Cleanup(func() {
		setKeyDeployVerifyTimeout(prevVerify)
		setKeyDeployRetryBackoff(prevBackoff)
	})

	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "clear-host", "")
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}

	oldPEM1, oldInfo1, err := sshkey.GenerateKeyPair("ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	oldPEM2, oldInfo2, err := sshkey.GenerateKeyPair("ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	oldLine1, _ := sanitizeAuthorizedPublicKey(oldInfo1.PublicKey)
	oldLine2, _ := sanitizeAuthorizedPublicKey(oldInfo2.PublicKey)

	store, err := vault.Open(filepath.Join(testSSHVaultTempDir(t), "vault.gsv"), testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	newKeyMeta, err := store.GenerateSSHKey("", "ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	newKeyRec, err := store.GetSSHKeyInternal(newKeyMeta.ID)
	if err != nil {
		t.Fatal(err)
	}
	cleanNewPub, err := sanitizeAuthorizedPublicKey(newKeyMeta.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	m := NewManager(store, nil)

	// Case 1: clearOldKeys=true, Step D2 fails -> restores authorized_keys & authorized_keys2 AND runs sshd rollback!
	nodeD2Fail := &mockHardeningNode{
		hostSigner:       hostSigner,
		allowPassword:    true,
		deployedCleanKey: cleanNewPub,
		authKeys:         []string{oldLine1},
		authKeys2:        []string{oldLine2},
		failClearOldKeys: true,
	}
	hD2, pD2, stopD2 := nodeD2Fail.startListener(t, false)
	defer stopD2()
	srvD2, err := store.SaveServer(models.ServerSaveRequest{
		Name: "D2FailSrv", Host: hD2, Port: pD2, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	resD2, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvD2.ID}, 0, true)
	if err != nil || len(resD2) != 1 || resD2[0].OK || resD2[0].Message != "清理原有密钥失败，已回滚" {
		t.Fatalf("expected Step D2 failure rollback message, got %+v err=%v", resD2, err)
	}
	nodeD2Fail.mu.Lock()
	d2Restored := nodeD2Fail.akRestored && nodeD2Fail.rollbackExecuted && nodeD2Fail.allowPassword
	nodeD2Fail.mu.Unlock()
	if !d2Restored {
		t.Fatal("expected Step D2 failure to restore authorized_keys backups AND rollback sshd")
	}
	if err := dialWithPrivateKeyForTest(hD2, pD2, "ubuntu", oldPEM1); err != nil {
		t.Fatalf("expected oldKey1 still usable after Step D2 rollback: %v", err)
	}
	if err := dialWithPrivateKeyForTest(hD2, pD2, "ubuntu", oldPEM2); err != nil {
		t.Fatalf("expected authorized_keys2 oldKey2 still usable after Step D2 rollback: %v", err)
	}

	// Case 2: clearOldKeys=true, Step E (finalPort probe) fails -> restores BOTH old keys AND sshd config/port!
	nodeStepEFail := &mockHardeningNode{
		hostSigner:       hostSigner,
		allowPassword:    true,
		deployedCleanKey: cleanNewPub,
		authKeys:         []string{oldLine1},
		authKeys2:        []string{oldLine2},
	}
	hE, pE, stopE := nodeStepEFail.startListener(t, false)
	defer stopE()
	_, closedPortE, _ := nodeStepEFail.startListener(t, true)
	srvE, err := store.SaveServer(models.ServerSaveRequest{
		Name: "StepERollbackSrv", Host: hE, Port: pE, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	resE, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvE.ID}, closedPortE, true)
	if err != nil || len(resE) != 1 || resE[0].OK || !strings.Contains(resE[0].Message, "已回滚") {
		t.Fatalf("expected Step E port failure rollback with clearOldKeys=true, got %+v err=%v", resE, err)
	}
	nodeStepEFail.mu.Lock()
	stepERestored := nodeStepEFail.akRestored && nodeStepEFail.rollbackExecuted && nodeStepEFail.allowPassword
	nodeStepEFail.mu.Unlock()
	if !stepERestored {
		t.Fatal("expected Step E failure with clearOldKeys=true to restore BOTH authorized_keys (+authorized_keys2) AND sshd")
	}
	if err := dialWithPrivateKeyForTest(hE, pE, "ubuntu", oldPEM1); err != nil {
		t.Fatalf("ZERO-LOCKOUT VIOLATION: oldKey1 failed after Step E rollback: %v", err)
	}
	if err := dialWithPrivateKeyForTest(hE, pE, "ubuntu", oldPEM2); err != nil {
		t.Fatalf("ZERO-LOCKOUT VIOLATION: authorized_keys2 oldKey2 failed after Step E rollback: %v", err)
	}
	if gotSrvE, _ := store.GetServerInternal(srvE.ID); gotSrvE.Port != pE || gotSrvE.Password != "sudo-secret-pw" {
		t.Fatalf("expected Vault server untouched after Step E rollback, got %+v", gotSrvE)
	}

	// Case 3: clearOldKeys=true, happy path (same port AND port migration) -> prunes old keys + authorized_keys2, cleans backups, sets minimalist message!
	nodePruneSame := &mockHardeningNode{
		hostSigner:       hostSigner,
		allowPassword:    true,
		deployedCleanKey: cleanNewPub,
		authKeys:         []string{oldLine1},
		authKeys2:        []string{oldLine2},
	}
	hPS, pPS, stopPS := nodePruneSame.startListener(t, false)
	defer stopPS()
	srvPS, err := store.SaveServer(models.ServerSaveRequest{
		Name: "PruneSamePortSrv", Host: hPS, Port: pPS, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	resPS, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvPS.ID}, 0, true)
	if err != nil || len(resPS) != 1 || !resPS[0].OK || resPS[0].Message != "已部署 · 已清除旧密钥" {
		t.Fatalf("unexpected clearOldKeys=true same-port result: %+v err=%v", resPS, err)
	}
	nodePruneSame.mu.Lock()
	psCleaned := nodePruneSame.cleanupExecuted && nodePruneSame.akCleaned && len(nodePruneSame.authKeys) == 1 && len(nodePruneSame.authKeys2) == 0
	nodePruneSame.mu.Unlock()
	if !psCleaned {
		t.Fatal("expected old keys and backup files cleaned on successful clearOldKeys=true deploy")
	}
	if err := dialWithPrivateKeyForTest(hPS, pPS, "ubuntu", oldPEM1); err == nil {
		t.Fatal("expected oldKey1 to be rejected after clearOldKeys=true deploy")
	}
	if err := dialWithPrivateKeyForTest(hPS, pPS, "ubuntu", oldPEM2); err == nil {
		t.Fatal("expected oldKey2 in authorized_keys2 to be rejected after clearOldKeys=true deploy")
	}
	if err := dialWithPrivateKeyForTest(hPS, pPS, "ubuntu", newKeyRec.PrivateKeyPEM); err != nil {
		t.Fatalf("expected newKey to succeed after clearOldKeys=true deploy: %v", err)
	}

	// Port migration + clearOldKeys=true message check: "已部署 · 端口 X · 已清除旧密钥"
	nodePrunePort := &mockHardeningNode{
		hostSigner:       hostSigner,
		allowPassword:    true,
		deployedCleanKey: cleanNewPub,
		authKeys:         []string{oldLine1},
	}
	hPP, oldPP, stopPPOld := nodePrunePort.startListener(t, false)
	defer stopPPOld()
	_, newPP, stopPPNew := nodePrunePort.startListener(t, false)
	defer stopPPNew()
	srvPP, err := store.SaveServer(models.ServerSaveRequest{
		Name: "PruneNewPortSrv", Host: hPP, Port: oldPP, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	resPP, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvPP.ID}, newPP, true)
	wantPPMsg := "已部署 · 端口 " + itoaTest(newPP) + " · 已清除旧密钥"
	if err != nil || len(resPP) != 1 || !resPP[0].OK || resPP[0].Message != wantPPMsg {
		t.Fatalf("expected %q, got %+v err=%v", wantPPMsg, resPP, err)
	}
}

func TestDeploySSHKeyPostVerifyRetriesAndBriefRollbackReason(t *testing.T) {
	useTempKnownHosts(t)

	prevVerify := setKeyDeployVerifyTimeout(400 * time.Millisecond)
	prevBackoff := setKeyDeployRetryBackoff(15 * time.Millisecond)
	t.Cleanup(func() {
		setKeyDeployVerifyTimeout(prevVerify)
		setKeyDeployRetryBackoff(prevBackoff)
	})

	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "retry-host", "")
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

	keyMeta, err := store.GenerateSSHKey("retry-key", "ed25519", "", "test")
	if err != nil {
		t.Fatal(err)
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(keyMeta.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(store, nil)

	// 1. Slow sshd reload: first 3 post-verify probes fail, 4th succeeds -> overall deploy MUST succeed.
	nodeRetryOK := &mockHardeningNode{
		hostSigner:      hostSigner,
		allowPassword:   true,
		allowedPubBlob:  pubKey.Marshal(),
		dropPostVerifyN: 3,
	}
	h1, p1, stop1 := nodeRetryOK.startListener(t, false)
	defer stop1()
	srv1, err := store.SaveServer(models.ServerSaveRequest{
		Name: "SlowReload", Host: h1, Port: p1, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	res1, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srv1.ID}, 0, false)
	if err != nil || len(res1) != 1 || !res1[0].OK || res1[0].Message != "已部署" {
		t.Fatalf("expected deploy to succeed after 3 post-verify retries, got %+v err=%v", res1, err)
	}

	// 2. Persistent post-verify auth failure on same port -> rollback message includes brief reason.
	nodeFail := &mockHardeningNode{
		hostSigner:     hostSigner,
		allowPassword:  true,
		allowedPubBlob: pubKey.Marshal(),
		failPostVerify: true,
	}
	h2, p2, stop2 := nodeFail.startListener(t, false)
	defer stop2()
	srv2, err := store.SaveServer(models.ServerSaveRequest{
		Name: "AlwaysFail", Host: h2, Port: p2, Username: "ubuntu",
		AuthType: models.AuthPassword, Password: "sudo-secret-pw", TimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srv2.ID}, 0, false)
	if err != nil || len(res2) != 1 || res2[0].OK || res2[0].Message != "密钥复核失败，已回滚（认证失败）" {
		t.Fatalf("expected rollback message with brief reason, got %+v err=%v", res2, err)
	}
}

func itoaTest(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
