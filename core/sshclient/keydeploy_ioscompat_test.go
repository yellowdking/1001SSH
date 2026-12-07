package sshclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshkey"
	"github.com/yellowdking/GravitySSH/core/vault"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuildKeyDeployCommandHardening(t *testing.T) {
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
}

func TestDeploySSHKeyToServersSeparateExecTimeoutClosesConnIOS(t *testing.T) {
	useTempKnownHostsIOS(t)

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

	store, err := vault.Open(filepath.Join(testTempDir(t), "vault.gsv"), testNoopProtector{})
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
		t.Fatal("expected deployKeyToOneServer to close single-use SSH connection when execCtx timed out")
	}
	if !connClosed.Load() {
		t.Fatal("expected underlying TCP connection closed")
	}
}

type mockHardeningHost struct {
	t                *testing.T
	hostSigner       ssh.Signer
	mu               sync.Mutex
	installedPubKey  ssh.PublicKey
	authorizedKeys   []ssh.PublicKey
	authorizedKeys2  []ssh.PublicKey
	bakKeys          []ssh.PublicKey
	bakKeys2         []ssh.PublicKey
	hasBak           bool
	hasBak2          bool
	allowKeyAuth     bool
	allowPassAuth    bool
	failHardening    bool
	failClearOldKeys bool
	hardenApplied    bool
	clearOldCalled   bool
	restoreOldCalled bool
	cleanupOldCalled bool
	rollbackCalled   bool
	cleanupCalled    bool
	lastSudoStdin    string
	lnOld            net.Listener
	lnNew            net.Listener
	openNewPort      bool
}

func newMockHardeningHost(t *testing.T, allowKeyOnProbe1, openNewPortOnApply bool) *mockHardeningHost {
	t.Helper()
	hostPEM, _, err := sshkey.GenerateKeyPair("ed25519", "harden-host", "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	lnOld, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lnOld.Close() })

	mh := &mockHardeningHost{
		t:             t,
		hostSigner:    signer,
		allowKeyAuth:  allowKeyOnProbe1,
		allowPassAuth: true,
		lnOld:         lnOld,
		openNewPort:   openNewPortOnApply,
	}
	go mh.acceptLoop(lnOld)
	return mh
}

func (mh *mockHardeningHost) serverCfg() *ssh.ServerConfig {
	scfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			mh.mu.Lock()
			ok := mh.allowPassAuth && c.User() == "ubuntu" && string(pass) == "sudo-pw-777"
			mh.mu.Unlock()
			if ok {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			mh.mu.Lock()
			ok := false
			if mh.allowKeyAuth && c.User() == "ubuntu" {
				raw := key.Marshal()
				for _, ak := range mh.authorizedKeys {
					if bytes.Equal(raw, ak.Marshal()) {
						ok = true
						break
					}
				}
				if !ok {
					for _, ak2 := range mh.authorizedKeys2 {
						if bytes.Equal(raw, ak2.Marshal()) {
							ok = true
							break
						}
					}
				}
			}
			mh.mu.Unlock()
			if ok {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
	}
	scfg.AddHostKey(mh.hostSigner)
	return scfg
}

func (mh *mockHardeningHost) acceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go mh.serveConn(c)
	}
}

func (mh *mockHardeningHost) serveConn(nc net.Conn) {
	defer nc.Close()
	sc, chs, reqs, err := ssh.NewServerConn(nc, mh.serverCfg())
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
				cmd := ""
				if len(r.Payload) >= 4 {
					n := binary.BigEndian.Uint32(r.Payload[:4])
					if int(4+n) <= len(r.Payload) {
						cmd = string(r.Payload[4 : 4+n])
					}
				}
				_ = r.Reply(true, nil)
				code := mh.handleExec(cmd, ch)
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
				return
			}
		}(ch, cr)
	}
}

func (mh *mockHardeningHost) handleExec(cmd string, ch ssh.Channel) uint32 {
	if cmd == "true" {
		return 0
	}
	if strings.Contains(cmd, ".authorized_keys.gssh.bak.$tok") && strings.Contains(cmd, `cp -pf -- "$ak" "$bak"`) {
		mh.mu.Lock()
		defer mh.mu.Unlock()
		mh.clearOldCalled = true
		mh.bakKeys = append([]ssh.PublicKey(nil), mh.authorizedKeys...)
		mh.hasBak = true
		if len(mh.authorizedKeys2) > 0 {
			mh.bakKeys2 = append([]ssh.PublicKey(nil), mh.authorizedKeys2...)
			mh.authorizedKeys2 = nil
			mh.hasBak2 = true
		}
		if mh.failClearOldKeys {
			return 1
		}
		idx := strings.LastIndex(cmd, "'ssh-")
		if idx >= 0 {
			rawKey := cmd[idx+1:]
			if e := strings.Index(rawKey, "'"); e >= 0 {
				rawKey = rawKey[:e]
			}
			if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rawKey)); err == nil {
				mh.installedPubKey = pk
				mh.authorizedKeys = []ssh.PublicKey{pk}
			}
		}
		return 0
	}
	if strings.Contains(cmd, ".authorized_keys.gssh.bak.$tok") && strings.Contains(cmd, "rc=0") {
		mh.mu.Lock()
		defer mh.mu.Unlock()
		mh.restoreOldCalled = true
		if mh.hasBak {
			mh.authorizedKeys = append([]ssh.PublicKey(nil), mh.bakKeys...)
			mh.bakKeys = nil
			mh.hasBak = false
		}
		if mh.hasBak2 {
			mh.authorizedKeys2 = append([]ssh.PublicKey(nil), mh.bakKeys2...)
			mh.bakKeys2 = nil
			mh.hasBak2 = false
		}
		return 0
	}
	if strings.Contains(cmd, `rm -f -- "$d/.authorized_keys.gssh.bak.$tok"`) {
		mh.mu.Lock()
		mh.cleanupOldCalled = true
		mh.bakKeys = nil
		mh.bakKeys2 = nil
		mh.hasBak = false
		mh.hasBak2 = false
		mh.mu.Unlock()
		return 0
	}
	if strings.Contains(cmd, "authorized_keys") {
		idx := strings.LastIndex(cmd, "'ssh-")
		if idx >= 0 {
			rawKey := strings.Trim(cmd[idx:], "'")
			if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rawKey)); err == nil {
				mh.mu.Lock()
				mh.installedPubKey = pk
				mh.authorizedKeys = append(mh.authorizedKeys, pk)
				mh.mu.Unlock()
			}
		}
		return 0
	}
	stdinBytes, _ := io.ReadAll(ch)
	mh.mu.Lock()
	defer mh.mu.Unlock()
	if len(stdinBytes) > 0 {
		mh.lastSudoStdin = string(stdinBytes)
	}
	switch {
	case strings.Contains(cmd, "# BEGIN GravitySSH Hardening"):
		if mh.failHardening {
			return 45
		}
		mh.hardenApplied = true
		mh.allowPassAuth = false
		if mh.openNewPort && mh.lnNew != nil {
			go mh.acceptLoop(mh.lnNew)
		}
		return 0
	case strings.Contains(cmd, "rollback_from_bak") && !strings.Contains(cmd, "# BEGIN GravitySSH Hardening"):
		mh.rollbackCalled = true
		mh.allowPassAuth = true
		return 0
	case strings.Contains(cmd, "rm -rf -- \"/etc/ssh/.gravityssh-bak."):
		mh.cleanupCalled = true
		return 0
	default:
		return 0
	}
}

func TestDeploySSHKeyPreProbeAbortHardeningPortSwitchAndStepERollback(t *testing.T) {
	khPath := useTempKnownHostsIOS(t)

	prevPostProbe := setKeyDeployPostProbeDialTimeout(300 * time.Millisecond)
	t.Cleanup(func() { setKeyDeployPostProbeDialTimeout(prevPostProbe) })

	store, err := vault.Open(filepath.Join(testTempDir(t), "vault.gsv"), testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	keyMeta, err := store.GenerateSSHKey("prod-ed25519", "ed25519", "", "ops")
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(store, nil)
	m.SetKnownHostsPath(khPath)

	// Invalid port validation.
	if _, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{"x"}, 70000, false); err == nil {
		t.Fatal("expected invalid port 70000 to be rejected")
	}

	// 1. Pre-probe failure (Step B): must abort BEFORE Step D without touching sshd_config or wiping Vault password.
	mh1 := newMockHardeningHost(t, false, false)
	addr1 := mh1.lnOld.Addr().(*net.TCPAddr)
	srv1, err := store.SaveServer(models.ServerSaveRequest{
		Name: "PreProbeFail", Host: addr1.IP.String(), Port: addr1.Port,
		Username: "ubuntu", AuthType: models.AuthPassword, Password: "sudo-pw-777", TimeoutSeconds: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	res1, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srv1.ID}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res1) != 1 || res1[0].OK || res1[0].Message != "密钥验证失败，未修改服务配置" {
		t.Fatalf("unexpected Step B abort result: %+v", res1)
	}
	mh1.mu.Lock()
	applied1 := mh1.hardenApplied
	mh1.mu.Unlock()
	if applied1 {
		t.Fatal("CRITICAL: Step D ran despite Step B key-auth probe failure!")
	}
	gotSrv1, _ := store.GetServerInternal(srv1.ID)
	if gotSrv1.Password != "sudo-pw-777" || gotSrv1.AuthType != models.AuthPassword {
		t.Fatalf("expected Vault server untouched on Step B abort, got %+v", gotSrv1)
	}

	// 2. Full Hardening + Port Migration (Steps A->F): stdin sudo password, known_hosts migration, Vault password wipe!
	mh2 := newMockHardeningHost(t, true, true)
	lnNew2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnNew2.Close()
	mh2.lnNew = lnNew2
	oldAddr2 := mh2.lnOld.Addr().(*net.TCPAddr)
	newPort2 := lnNew2.Addr().(*net.TCPAddr).Port

	srv2, err := store.SaveServer(models.ServerSaveRequest{
		Name: "HardenedPortSwitch", Host: oldAddr2.IP.String(), Port: oldAddr2.Port,
		Username: "ubuntu", AuthType: models.AuthPassword, Password: "sudo-pw-777", TimeoutSeconds: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srv2.ID, " " + srv2.ID + " "}, newPort2, false)
	if err != nil {
		t.Fatal(err)
	}
	wantMsg2 := fmt.Sprintf("已部署 · 端口 %d", newPort2)
	if len(res2) != 1 || !res2[0].OK || res2[0].Message != wantMsg2 {
		t.Fatalf("unexpected port-switch deploy result: %+v (want %q)", res2, wantMsg2)
	}
	mh2.mu.Lock()
	if !mh2.hardenApplied || !mh2.cleanupCalled || mh2.rollbackCalled || mh2.lastSudoStdin != "sudo-pw-777\n" {
		t.Fatalf("unexpected hardening host state: applied=%v cleanup=%v rb=%v stdin=%q", mh2.hardenApplied, mh2.cleanupCalled, mh2.rollbackCalled, mh2.lastSudoStdin)
	}
	mh2.mu.Unlock()

	gotSrv2, err := store.GetServerInternal(srv2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSrv2.AuthType != models.AuthKey || gotSrv2.SSHKeyID != keyMeta.ID || gotSrv2.Password != "" || gotSrv2.Port != newPort2 {
		t.Fatalf("expected hardened server AuthKey, empty Password, Port=%d; got %+v", newPort2, gotSrv2)
	}
	khRaw, err := os.ReadFile(khPath)
	if err != nil {
		t.Fatal(err)
	}
	wantHostToken := fmt.Sprintf("[%s]:%d", oldAddr2.IP.String(), newPort2)
	if !strings.Contains(string(khRaw), wantHostToken) {
		t.Fatalf("expected known_hosts to contain migrated %s, got:\n%s", wantHostToken, string(khRaw))
	}

	// 3. Post-probe failure (Step E): new port closed/blocked -> automatic rollback over conn1 & Vault unchanged!
	mh3 := newMockHardeningHost(t, true, false)
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	blockedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	oldAddr3 := mh3.lnOld.Addr().(*net.TCPAddr)
	srv3, err := store.SaveServer(models.ServerSaveRequest{
		Name: "RollbackSrv", Host: oldAddr3.IP.String(), Port: oldAddr3.Port,
		Username: "ubuntu", AuthType: models.AuthPassword, Password: "sudo-pw-777", TimeoutSeconds: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	res3, err := m.DeploySSHKeyToServers(context.Background(), keyMeta.ID, []string{srv3.ID}, blockedPort, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res3) != 1 || res3[0].OK || !strings.Contains(res3[0].Message, fmt.Sprintf("端口 %d 未连通，已回滚", blockedPort)) {
		t.Fatalf("expected Step E rollback message, got %+v", res3)
	}
	mh3.mu.Lock()
	rb3 := mh3.rollbackCalled
	mh3.mu.Unlock()
	if !rb3 {
		t.Fatal("CRITICAL: expected Step E failure to execute remote rollback script over conn1!")
	}
	gotSrv3, _ := store.GetServerInternal(srv3.ID)
	if gotSrv3.Port != oldAddr3.Port || gotSrv3.Password != "sudo-pw-777" || gotSrv3.AuthType != models.AuthPassword {
		t.Fatalf("expected Vault server unchanged after Step E rollback, got %+v", gotSrv3)
	}
}

func TestDeploySSHKeyClearOldKeysPruningAndZeroLockoutRollback(t *testing.T) {
	khPath := useTempKnownHostsIOS(t)

	prevPostProbe := setKeyDeployPostProbeDialTimeout(300 * time.Millisecond)
	t.Cleanup(func() { setKeyDeployPostProbeDialTimeout(prevPostProbe) })

	store, err := vault.Open(filepath.Join(testTempDir(t), "vault.gsv"), testNoopProtector{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	oldKeyMeta, err := store.GenerateSSHKey("old-key", "ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	oldPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(oldKeyMeta.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	legacyKey2Meta, err := store.GenerateSSHKey("legacy-ak2", "ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}
	legacyPub2, _, _, _, err := ssh.ParseAuthorizedKey([]byte(legacyKey2Meta.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	newKeyMeta, err := store.GenerateSSHKey("", "ed25519", "", "")
	if err != nil {
		t.Fatal(err)
	}

	// Verify script commands include flock, backups for authorized_keys & authorized_keys2, chmod 600, restorecon
	pruneCmd := buildClearOldKeysCommand("abcd1234ef567890", strings.TrimSpace(newKeyMeta.PublicKey))
	for _, needle := range []string{"flock -n 9", ".authorized_keys.gssh.bak.$tok", ".authorized_keys2.gssh.bak.$tok", "chmod 600", "restorecon"} {
		if !strings.Contains(pruneCmd, needle) {
			t.Fatalf("expected pruneCmd to contain %q, got:\n%s", needle, pruneCmd)
		}
	}

	m := NewManager(store, nil)
	m.SetKnownHostsPath(khPath)

	// Case 1: Step B probe fails with clearOldKeys=true -> old keys in authorized_keys & authorized_keys2 MUST stay untouched!
	mhStepB := newMockHardeningHost(t, false, false)
	mhStepB.authorizedKeys = []ssh.PublicKey{oldPub}
	mhStepB.authorizedKeys2 = []ssh.PublicKey{legacyPub2}
	addrB := mhStepB.lnOld.Addr().(*net.TCPAddr)
	srvB, _ := store.SaveServer(models.ServerSaveRequest{
		Name: "ClearStepBAbort", Host: addrB.IP.String(), Port: addrB.Port,
		Username: "ubuntu", AuthType: models.AuthPassword, Password: "sudo-pw-777", TimeoutSeconds: 3,
	})
	resB, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvB.ID}, 0, true)
	if err != nil || len(resB) != 1 || resB[0].OK {
		t.Fatalf("expected Step B failure, got %+v err=%v", resB, err)
	}
	mhStepB.mu.Lock()
	if mhStepB.clearOldCalled || len(mhStepB.authorizedKeys2) != 1 {
		t.Fatalf("Step D2 must NOT run when Step B fails: clearOldCalled=%v ak2=%d", mhStepB.clearOldCalled, len(mhStepB.authorizedKeys2))
	}
	mhStepB.mu.Unlock()

	// Case 2: Step C/D fails with clearOldKeys=true -> old keys remain untouched!
	mhStepD := newMockHardeningHost(t, true, false)
	mhStepD.failHardening = true
	mhStepD.authorizedKeys = []ssh.PublicKey{oldPub}
	mhStepD.authorizedKeys2 = []ssh.PublicKey{legacyPub2}
	addrD := mhStepD.lnOld.Addr().(*net.TCPAddr)
	srvD, _ := store.SaveServer(models.ServerSaveRequest{
		Name: "ClearStepDAbort", Host: addrD.IP.String(), Port: addrD.Port,
		Username: "ubuntu", AuthType: models.AuthPassword, Password: "sudo-pw-777", TimeoutSeconds: 3,
	})
	resD, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvD.ID}, 0, true)
	if err != nil || len(resD) != 1 || resD[0].OK {
		t.Fatalf("expected Step D failure, got %+v err=%v", resD, err)
	}
	mhStepD.mu.Lock()
	if mhStepD.clearOldCalled || len(mhStepD.authorizedKeys2) != 1 {
		t.Fatalf("Step D2 must NOT run when Step C/D fails: clearOldCalled=%v ak2=%d", mhStepD.clearOldCalled, len(mhStepD.authorizedKeys2))
	}
	mhStepD.mu.Unlock()

	// Case 3: Step D2 fails -> restores authorized_keys & authorized_keys2 backups AND runs sshHardeningRollbackScript!
	mhStepD2 := newMockHardeningHost(t, true, false)
	mhStepD2.failClearOldKeys = true
	mhStepD2.authorizedKeys = []ssh.PublicKey{oldPub}
	mhStepD2.authorizedKeys2 = []ssh.PublicKey{legacyPub2}
	addrD2 := mhStepD2.lnOld.Addr().(*net.TCPAddr)
	srvD2, _ := store.SaveServer(models.ServerSaveRequest{
		Name: "ClearStepD2Rollback", Host: addrD2.IP.String(), Port: addrD2.Port,
		Username: "ubuntu", AuthType: models.AuthPassword, Password: "sudo-pw-777", TimeoutSeconds: 3,
	})
	resD2, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvD2.ID}, 0, true)
	if err != nil || len(resD2) != 1 || resD2[0].OK || resD2[0].Message != "清理原有密钥失败，已回滚" {
		t.Fatalf("expected Step D2 rollback message '清理原有密钥失败，已回滚', got %+v err=%v", resD2, err)
	}
	mhStepD2.mu.Lock()
	if !mhStepD2.restoreOldCalled || !mhStepD2.rollbackCalled || !mhStepD2.allowPassAuth || len(mhStepD2.authorizedKeys2) != 1 {
		t.Fatalf("Step D2 rollback incomplete: restoreOld=%v rb=%v pass=%v ak2=%d", mhStepD2.restoreOldCalled, mhStepD2.rollbackCalled, mhStepD2.allowPassAuth, len(mhStepD2.authorizedKeys2))
	}
	mhStepD2.mu.Unlock()

	// Case 4: Step E fails on blocked port with clearOldKeys=true -> restores BOTH authorized_keys (+ authorized_keys2) AND sshd!
	mhStepE := newMockHardeningHost(t, true, false)
	mhStepE.authorizedKeys = []ssh.PublicKey{oldPub}
	mhStepE.authorizedKeys2 = []ssh.PublicKey{legacyPub2}
	closedLn, _ := net.Listen("tcp", "127.0.0.1:0")
	blockedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()
	addrE := mhStepE.lnOld.Addr().(*net.TCPAddr)
	srvE, _ := store.SaveServer(models.ServerSaveRequest{
		Name: "ClearStepERollback", Host: addrE.IP.String(), Port: addrE.Port,
		Username: "ubuntu", AuthType: models.AuthPassword, Password: "sudo-pw-777", TimeoutSeconds: 3,
	})
	resE, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvE.ID}, blockedPort, true)
	if err != nil || len(resE) != 1 || resE[0].OK {
		t.Fatalf("expected Step E failure, got %+v err=%v", resE, err)
	}
	mhStepE.mu.Lock()
	hasOldRestored := false
	for _, ak := range mhStepE.authorizedKeys {
		if bytes.Equal(ak.Marshal(), oldPub.Marshal()) {
			hasOldRestored = true
		}
	}
	if !mhStepE.clearOldCalled || !mhStepE.restoreOldCalled || !mhStepE.rollbackCalled || !hasOldRestored || len(mhStepE.authorizedKeys2) != 1 {
		t.Fatalf("CRITICAL: Step E failure did not restore old keys + authorized_keys2 + sshd: clear=%v restore=%v rb=%v oldRestored=%v ak2=%d",
			mhStepE.clearOldCalled, mhStepE.restoreOldCalled, mhStepE.rollbackCalled, hasOldRestored, len(mhStepE.authorizedKeys2))
	}
	mhStepE.mu.Unlock()

	// Case 5: Full success with clearOldKeys=true (default port & custom port) -> prunes old keys + authorized_keys2 & cleans backups!
	mhOK := newMockHardeningHost(t, true, true)
	mhOK.authorizedKeys = []ssh.PublicKey{oldPub}
	mhOK.authorizedKeys2 = []ssh.PublicKey{legacyPub2}
	lnNewOK, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnNewOK.Close()
	mhOK.lnNew = lnNewOK
	addrOK := mhOK.lnOld.Addr().(*net.TCPAddr)
	newPortOK := lnNewOK.Addr().(*net.TCPAddr).Port

	srvOK, _ := store.SaveServer(models.ServerSaveRequest{
		Name: "ClearSuccess", Host: addrOK.IP.String(), Port: addrOK.Port,
		Username: "ubuntu", AuthType: models.AuthPassword, Password: "sudo-pw-777", TimeoutSeconds: 3,
	})
	resOK, err := m.DeploySSHKeyToServers(context.Background(), newKeyMeta.ID, []string{srvOK.ID}, newPortOK, true)
	if err != nil {
		t.Fatal(err)
	}
	wantOKMsg := fmt.Sprintf("已部署 · 端口 %d · 已清除旧密钥", newPortOK)
	if len(resOK) != 1 || !resOK[0].OK || resOK[0].Message != wantOKMsg {
		t.Fatalf("expected %q, got %+v", wantOKMsg, resOK)
	}
	if gotDefaultMsg := formatKeyDeploySuccessMessage(0, 22, true); gotDefaultMsg != "已部署 · 已清除旧密钥" {
		t.Fatalf("unexpected default-port clearOldKeys message: %q", gotDefaultMsg)
	}
	mhOK.mu.Lock()
	if !mhOK.clearOldCalled || !mhOK.cleanupOldCalled || !mhOK.cleanupCalled || len(mhOK.authorizedKeys) != 1 || len(mhOK.authorizedKeys2) != 0 || mhOK.hasBak || mhOK.hasBak2 {
		t.Fatalf("expected only 1 authorized key and 0 backups after clearOldKeys deploy, got ak=%d ak2=%d hasBak=%v hasBak2=%v cleanupOld=%v",
			len(mhOK.authorizedKeys), len(mhOK.authorizedKeys2), mhOK.hasBak, mhOK.hasBak2, mhOK.cleanupOldCalled)
	}
	mhOK.mu.Unlock()

	// Verify old key can no longer authenticate while new key succeeds!
	if err := m.probeKeyAuthOnce(context.Background(), &models.ServerConfig{
		Host: addrOK.IP.String(), Port: newPortOK, Username: "ubuntu",
	}, oldKeyMeta.ID, newPortOK, mhOK.hostSigner.PublicKey(), 2*time.Second); err == nil {
		t.Fatal("CRITICAL: pruned old key was still accepted by target server!")
	}
	if err := m.probeKeyAuthOnce(context.Background(), &models.ServerConfig{
		Host: addrOK.IP.String(), Port: newPortOK, Username: "ubuntu",
	}, newKeyMeta.ID, newPortOK, mhOK.hostSigner.PublicKey(), 2*time.Second); err != nil {
		t.Fatalf("expected newly deployed key to authenticate cleanly, got: %v", err)
	}
}
