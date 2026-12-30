package sshclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/ssh"
)

func TestGenerateEphemeralTransferKey(t *testing.T) {
	key, err := generateEphemeralTransferKey()
	if err != nil {
		t.Fatalf("generateEphemeralTransferKey failed: %v", err)
	}
	if !bytes.Contains(key.privPEM, []byte("BEGIN OPENSSH PRIVATE KEY")) {
		t.Fatalf("expected OPENSSH private key PEM, got: %q", string(key.privPEM))
	}
	if !strings.HasPrefix(key.pubAuthorized, "ssh-ed25519 ") {
		t.Fatalf("expected ssh-ed25519 public key, got: %q", key.pubAuthorized)
	}
	if !strings.HasPrefix(key.tag, "1001ssh-xfer-") || len(key.tag) != len("1001ssh-xfer-")+12 {
		t.Fatalf("unexpected key tag: %q", key.tag)
	}
	signer, err := ssh.ParsePrivateKey(key.privPEM)
	if err != nil {
		t.Fatalf("failed to parse generated private key: %v", err)
	}
	gotPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if gotPub != key.pubAuthorized {
		t.Fatalf("public key mismatch: got %q want %q", gotPub, key.pubAuthorized)
	}
}

func TestBuildTarPackArgs(t *testing.T) {
	got, err := buildTarPackArgs([]string{
		"/tmp/my dir/a file.txt",
		"/tmp/my dir/it's.txt",
		"/var/data/-weird",
	})
	if err != nil {
		t.Fatalf("buildTarPackArgs failed: %v", err)
	}
	want := `-C '/tmp/my dir' './a file.txt' './it'\''s.txt' -C '/var/data' './-weird'`
	if got != want {
		t.Fatalf("buildTarPackArgs mismatch:\ngot:  %s\nwant: %s", got, want)
	}

	for _, bad := range [][]string{
		{},
		{"/"},
		{"relative/path"},
		{"/tmp/bad\nname"},
		{"/tmp/bad\rname"},
		{"/tmp/bad\x00name"},
	} {
		if _, err := buildTarPackArgs(bad); err == nil {
			t.Fatalf("expected error for %v, got nil", bad)
		}
	}
}

func TestFormatAuthorizedKeysLine(t *testing.T) {
	key, err := generateEphemeralTransferKey()
	if err != nil {
		t.Fatal(err)
	}
	line, err := formatAuthorizedKeysLine(`tar -xpof - -C '/tmp/a "b"\c'`, key)
	if err != nil {
		t.Fatalf("formatAuthorizedKeysLine failed: %v", err)
	}
	if !strings.HasPrefix(line, `no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty,command="tar -xpof - -C '/tmp/a \"b\"\\c'" `) {
		t.Fatalf("unexpected prefix/escaping: %q", line)
	}
	if !strings.HasSuffix(line, " "+key.pubAuthorized+" "+key.tag+"\n") {
		t.Fatalf("unexpected suffix: %q", line)
	}
	if _, err := formatAuthorizedKeysLine("bad\ncmd", key); err == nil {
		t.Fatal("expected error for newline in forced command")
	}
}

func TestFormatKnownHostsLine(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	keyText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	if got := formatKnownHostsLine("1.2.3.4", 22, sshPub); got != "1.2.3.4 "+keyText+"\n" {
		t.Fatalf("port 22 mismatch: %q", got)
	}
	if got := formatKnownHostsLine("1.2.3.4", 35882, sshPub); got != "[1.2.3.4]:35882 "+keyText+"\n" {
		t.Fatalf("custom port mismatch: %q", got)
	}
	if got := formatKnownHostsLine("[::1]", 2222, sshPub); got != "[::1]:2222 "+keyText+"\n" {
		t.Fatalf("IPv6 mismatch: %q", got)
	}
	if got := formatKnownHostsLine("1.2.3.4", 22, nil); got != "" {
		t.Fatalf("expected empty line for nil key, got %q", got)
	}
}

func TestBuildDirectScriptsSafety(t *testing.T) {
	meta := peerTargetMeta{host: "10.0.0.2", port: 2222, username: "root"}
	tarArgs := "-C '/tmp' './a.bin'"

	push := buildDirectPushScript(tarArgs, meta, true)
	pull := buildDirectPullScript("/tmp/dst dir", meta, false)

	for name, s := range map[string]string{"push": push, "pull": pull} {
		for _, mustHave := range []string{
			"mktemp -d /tmp/.gssh-xfer-XXXXXX",
			`trap 'rm -rf "$TD"' EXIT HUP INT TERM`,
			"-o BatchMode=yes",
			"-o ConnectTimeout=6",
			"-o IdentitiesOnly=yes",
			directXferKeySplitMarker,
			"2222",
			"'root@10.0.0.2'",
		} {
			if !strings.Contains(s, mustHave) {
				t.Fatalf("%s script missing %q:\n%s", name, mustHave, s)
			}
		}
		if strings.Contains(s, "BEGIN OPENSSH PRIVATE KEY") {
			t.Fatalf("%s script must not embed raw private key", name)
		}
	}
	if !strings.Contains(push, "StrictHostKeyChecking=yes") {
		t.Fatalf("push with knownHosts must pin host key:\n%s", push)
	}
	if !strings.Contains(pull, "StrictHostKeyChecking=no") {
		t.Fatalf("pull without knownHosts should fallback cleanly:\n%s", pull)
	}
}

func TestBuildTempSetipScripts(t *testing.T) {
	v4 := netip.MustParseAddr("198.51.100.10")
	v6 := netip.MustParseAddr("2001:db8::42")
	tag := "1001ssh-xfer-abc123"

	allow, ok := buildTempSetipAllowScript([]netip.Addr{v4, v6}, 35882, tag)
	if !ok {
		t.Fatal("expected buildTempSetipAllowScript ok=true")
	}
	for _, want := range []string{
		"$NFT list chain inet setip_geoip geoip_filter",
		"$NFT -f - <<'EOF'",
		`insert rule inet setip_geoip geoip_filter ip saddr 198.51.100.10 tcp dport 35882 accept comment "1001ssh-xfer-abc123"`,
		`insert rule inet setip_geoip geoip_filter ip6 saddr 2001:db8::42 tcp dport 35882 accept comment "1001ssh-xfer-abc123"`,
	} {
		if !strings.Contains(allow, want) {
			t.Fatalf("allow script missing %q:\n%s", want, allow)
		}
	}

	rm, ok := buildTempSetipRemoveScript(tag)
	if !ok {
		t.Fatal("expected buildTempSetipRemoveScript ok=true")
	}
	for _, want := range []string{
		`$NFT -a list chain inet setip_geoip geoip_filter`,
		`'"1001ssh-xfer-abc123"'`,
		`$NFT delete rule inet setip_geoip geoip_filter handle "$h"`,
	} {
		if !strings.Contains(rm, want) {
			t.Fatalf("remove script missing %q:\n%s", want, rm)
		}
	}

	if _, ok := buildTempSetipAllowScript(nil, 22, tag); ok {
		t.Fatal("expected ok=false for empty IP list")
	}
	if _, ok := buildTempSetipAllowScript([]netip.Addr{v4}, 22, "bad\ntag"); ok {
		t.Fatal("expected ok=false for control char tag")
	}
	if _, ok := buildTempSetipRemoveScript(`bad"tag`); ok {
		t.Fatal("expected ok=false for quoted tag")
	}
}

func TestResolvePeerCandidateIPs(t *testing.T) {
	ctx := context.Background()
	if got := resolvePeerCandidateIPs(ctx, peerTargetMeta{host: "198.51.100.10"}); len(got) != 1 || got[0].String() != "198.51.100.10" {
		t.Fatalf("IPv4 literal mismatch: %v", got)
	}
	if got := resolvePeerCandidateIPs(ctx, peerTargetMeta{host: "[2001:db8::42]"}); len(got) != 1 || got[0].String() != "2001:db8::42" {
		t.Fatalf("bracketed IPv6 literal mismatch: %v", got)
	}
	if got := resolvePeerCandidateIPs(ctx, peerTargetMeta{host: "127.0.0.1"}); len(got) != 0 {
		t.Fatalf("loopback IPv4 must be ignored: %v", got)
	}
	if got := resolvePeerCandidateIPs(ctx, peerTargetMeta{host: "::1"}); len(got) != 0 {
		t.Fatalf("loopback IPv6 must be ignored: %v", got)
	}
}

func TestLivePeerDirectPushAndPull(t *testing.T) {
	host1 := os.Getenv("LIVE_E2E_VPS1")
	host2 := os.Getenv("LIVE_E2E_VPS2")
	port, _ := strconv.Atoi(os.Getenv("LIVE_E2E_PORT"))
	user := os.Getenv("LIVE_E2E_USER")
	pass := os.Getenv("LIVE_E2E_PASS")
	if host1 == "" || host2 == "" || port == 0 || user == "" || pass == "" {
		t.Skip("LIVE_E2E_VPS1/VPS2 env vars not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	cfg1 := &models.ServerConfig{Host: host1, Port: port, Username: user, AuthType: models.AuthPassword, Password: pass, TimeoutSeconds: 15}
	cfg2 := &models.ServerConfig{Host: host2, Port: port, Username: user, AuthType: models.AuthPassword, Password: pass, TimeoutSeconds: 15}
	d1, err := DialServer(ctx, cfg1, nil)
	if err != nil {
		t.Fatalf("dial vps1: %v", err)
	}
	defer d1.Close()
	d2, err := DialServer(ctx, cfg2, nil)
	if err != nil {
		t.Fatalf("dial vps2: %v", err)
	}
	defer d2.Close()

	base := fmt.Sprintf("/tmp/1001ssh-live-direct-%d", time.Now().UnixNano())
	defer func() {
		_, _ = runSSHExec(context.Background(), d1.Client, "rm -rf "+shellQuotePOSIX(base), 10*time.Second, true)
		_, _ = runSSHExec(context.Background(), d2.Client, "rm -rf "+shellQuotePOSIX(base), 10*time.Second, true)
	}()

	payload := make([]byte, 5*1024*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	sumBytes := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sumBytes[:])

	localFile := filepath.Join(t.TempDir(), "blob.bin")
	if err := os.WriteFile(localFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	sc1, err := newSFTPClientWithContext(ctx, d1.Client)
	if err != nil {
		t.Fatalf("sftp vps1: %v", err)
	}
	defer sc1.Close()
	if err := sc1.MkdirAll(base + "/src"); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	f, err := sc1.Create(base + "/src/blob.bin")
	if err != nil {
		t.Fatalf("create remote blob: %v", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		t.Fatalf("write remote blob: %v", err)
	}
	_ = f.Close()
	_ = sc1.Chmod(base+"/src/blob.bin", 0o755)

	meta1 := peerTargetMeta{host: host1, port: port, username: user, sshClient: d1.Client, hostKey: d1.PeerHostKey}
	meta2 := peerTargetMeta{host: host2, port: port, username: user, sshClient: d2.Client, hostKey: d2.PeerHostKey}
	tarArgs, err := buildTarPackArgs([]string{base + "/src/blob.bin"})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		dst  string
		fn   func() error
	}{
		{"direct_push", base + "/push_dst", func() error {
			_, _ = runSSHExec(ctx, d2.Client, "mkdir -p "+shellQuotePOSIX(base+"/push_dst"), 10*time.Second, true)
			return tryDirectPeerPush(ctx, meta1, meta2, tarArgs, base+"/push_dst")
		}},
		{"direct_pull", base + "/pull_dst", func() error {
			_, _ = runSSHExec(ctx, d2.Client, "mkdir -p "+shellQuotePOSIX(base+"/pull_dst"), 10*time.Second, true)
			return tryDirectPeerPull(ctx, meta1, meta2, tarArgs, base+"/pull_dst")
		}},
	} {
		t0 := time.Now()
		if err := tc.fn(); err != nil {
			t.Fatalf("%s failed: %v", tc.name, err)
		}
		elapsed := time.Since(t0)
		out, err := runSSHExec(ctx, d2.Client, "sha256sum "+shellQuotePOSIX(tc.dst+"/blob.bin")+" | awk '{print $1}'", 10*time.Second, true)
		if err != nil {
			t.Fatalf("%s sha256sum failed: %v (%s)", tc.name, err, string(out))
		}
		gotSHA := strings.TrimSpace(string(out))
		if gotSHA != wantSHA {
			t.Fatalf("%s SHA mismatch: got %s want %s", tc.name, gotSHA, wantSHA)
		}
		mbps := (float64(len(payload)) / (1024 * 1024)) / elapsed.Seconds()
		t.Logf("PASS %s: 5 MiB in %v (%.2f MiB/s), sha256=%s", tc.name, elapsed.Round(time.Millisecond), mbps, gotSHA[:12])
	}

	for name, cli := range map[string]*ssh.Client{"vps1": d1.Client, "vps2": d2.Client} {
		checkOut, _ := runSSHExec(ctx, cli, `echo "KEYS=$(grep -c '1001ssh-xfer-' "$HOME/.ssh/authorized_keys" 2>/dev/null || echo 0)"; echo "DIRS=$(ls -d /tmp/.gssh-xfer-* 2>/dev/null | wc -l)"; echo "NFT=$(nft -a list chain inet setip_geoip geoip_filter 2>/dev/null | grep -c '1001ssh-xfer-' || echo 0)"`, 10*time.Second, true)
		s := string(checkOut)
		if !strings.Contains(s, "KEYS=0") || !strings.Contains(s, "DIRS=0") || !strings.Contains(s, "NFT=0") {
			t.Fatalf("%s residual artifacts found:\n%s", name, s)
		}
		t.Logf("PASS %s zero residuals: %s", name, strings.ReplaceAll(strings.TrimSpace(s), "\n", " "))
	}
}
