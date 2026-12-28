package sshclient

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/ssh"
)

func makeOpenSSHHash(salt []byte, target string) string {
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(target))
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestSSHCacheClearHostPlainBracketCommaAndHashed(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts")
	oldPath := khPath + ".old"

	salt1 := []byte("01234567890123456789")
	salt2 := []byte("abcdefghijklmnopqrst")
	hashedTarget := makeOpenSSHHash(salt1, "10.0.0.5")
	hashedTargetPort := makeOpenSSHHash(salt2, "[10.0.0.5]:2222")
	hashedOther := makeOpenSSHHash(salt1, "192.168.1.99")

	initial := strings.Join([]string{
		"# user comment line",
		"",
		"10.0.0.5 ssh-ed25519 AAAAC3NzaPlain",
		"[10.0.0.5]:2222 ssh-ed25519 AAAAC3NzaPort2222",
		"[10.0.0.5]:3333 ssh-ed25519 AAAAC3NzaPort3333",
		"app.internal,10.0.0.5 ssh-rsa AAAAB3CommaKeep",
		"10.0.0.5,[10.0.0.5]:2222 ssh-ed25519 AAAAC3NzaCommaDropAll",
		hashedTarget + " ssh-ed25519 AAAAC3NzaHashPlain",
		hashedTargetPort + " ssh-ed25519 AAAAC3NzaHashPort",
		hashedOther + " ssh-ed25519 AAAAC3NzaHashOther",
		"5.6.7.8 ssh-ed25519 AAAAC3NzaKeepOther",
	}, "\n") + "\n"

	if err := os.WriteFile(khPath, []byte(initial), 0600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	if err := os.WriteFile(oldPath, []byte("10.0.0.5 ssh-ed25519 AAAAOld\n8.8.8.8 ssh-ed25519 AAAAKeepOld\n"), 0600); err != nil {
		t.Fatalf("write known_hosts.old: %v", err)
	}

	if got := CountKnownHosts(khPath); got != 9 {
		t.Fatalf("CountKnownHosts = %d, want 9", got)
	}

	removed, err := ClearKnownHostsHost(khPath, "10.0.0.5", 2222)
	if err != nil {
		t.Fatalf("ClearKnownHostsHost error: %v", err)
	}
	// 6 matching entries in known_hosts + 1 in known_hosts.old
	if removed != 7 {
		t.Fatalf("removed = %d, want 7", removed)
	}

	rawAfter, err := os.ReadFile(khPath)
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	after := string(rawAfter)

	for _, want := range []string{
		"# user comment line",
		"[10.0.0.5]:3333 ssh-ed25519 AAAAC3NzaPort3333",
		"app.internal ssh-rsa AAAAB3CommaKeep",
		hashedOther + " ssh-ed25519 AAAAC3NzaHashOther",
		"5.6.7.8 ssh-ed25519 AAAAC3NzaKeepOther",
	} {
		if !strings.Contains(after, want) {
			t.Errorf("expected known_hosts to preserve %q, got:\n%s", want, after)
		}
	}

	for _, gone := range []string{
		"AAAAC3NzaPlain",
		"AAAAC3NzaPort2222",
		"AAAAC3NzaCommaDropAll",
		"AAAAC3NzaHashPlain",
		"AAAAC3NzaHashPort",
		"app.internal,10.0.0.5",
	} {
		if strings.Contains(after, gone) {
			t.Errorf("expected known_hosts to remove %q, got:\n%s", gone, after)
		}
	}

	rawOld, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatalf("read known_hosts.old: %v", err)
	}
	if strings.Contains(string(rawOld), "10.0.0.5") || !strings.Contains(string(rawOld), "8.8.8.8") {
		t.Fatalf("unexpected known_hosts.old content:\n%s", string(rawOld))
	}
}

func TestSSHCacheClearHostPortZeroMatchesAllPorts(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts")
	content := "1.2.3.4 ssh-ed25519 AAAA1\n[1.2.3.4]:2222 ssh-ed25519 AAAA2\n9.9.9.9 ssh-ed25519 AAAA3\n"
	if err := os.WriteFile(khPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	removed, err := ClearKnownHostsHost(khPath, "1.2.3.4", 0)
	if err != nil {
		t.Fatalf("ClearKnownHostsHost error: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	after, _ := os.ReadFile(khPath)
	if strings.TrimSpace(string(after)) != "9.9.9.9 ssh-ed25519 AAAA3" {
		t.Fatalf("unexpected content: %q", string(after))
	}
}

func TestSSHCacheClearAllCreatesOneTimeBackup(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts")
	original := "# header\n1.1.1.1 ssh-ed25519 AAAA1\n2.2.2.2 ssh-ed25519 AAAA2\n"
	if err := os.WriteFile(khPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	removed, err := ClearAllKnownHosts(khPath)
	if err != nil {
		t.Fatalf("ClearAllKnownHosts error: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	if got := CountKnownHosts(khPath); got != 0 {
		t.Fatalf("CountKnownHosts after clear = %d, want 0", got)
	}

	bakBytes, err := os.ReadFile(khPath + ".gssh.bak")
	if err != nil {
		t.Fatalf("expected backup file: %v", err)
	}
	if string(bakBytes) != original {
		t.Fatalf("backup mismatch: got %q", string(bakBytes))
	}

	// Second clear with new content should NOT overwrite the original .gssh.bak.
	if err := os.WriteFile(khPath, []byte("3.3.3.3 ssh-ed25519 AAAA3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ClearAllKnownHosts(khPath); err != nil {
		t.Fatalf("second ClearAllKnownHosts error: %v", err)
	}
	bakBytes2, _ := os.ReadFile(khPath + ".gssh.bak")
	if string(bakBytes2) != original {
		t.Fatalf("backup was overwritten on second clear")
	}
}

func TestSSHCacheManagerDirCacheAndMetricsReset(t *testing.T) {
	mgr := NewManager(nil, nil)
	mgr.sessions["s1"] = &sessionState{
		info: models.SessionInfo{SessionID: "s1", Host: "10.0.0.5", Port: 22},
		dirCache: map[string]dirCacheEntry{
			"/root": {fetchedAt: time.Now()},
			"/tmp":  {fetchedAt: time.Now()},
		},
		prevCPU:      &cpuSample{total: 100, idle: 50},
		prevNet:      &netSample{rx: 10, tx: 20},
		prevSampleAt: time.Now(),
	}
	mgr.sessions["s2"] = &sessionState{
		info: models.SessionInfo{SessionID: "s2", Host: "10.0.0.6", Port: 22},
		dirCache: map[string]dirCacheEntry{
			"/var": {fetchedAt: time.Now()},
		},
	}

	info := mgr.GetSSHCacheInfo()
	if info.DirCacheCount != 3 {
		t.Fatalf("DirCacheCount = %d, want 3", info.DirCacheCount)
	}

	if cleared := mgr.clearSessionCaches("10.0.0.5"); cleared != 2 {
		t.Fatalf("cleared for 10.0.0.5 = %d, want 2", cleared)
	}
	if mgr.sessions["s1"].prevCPU != nil || mgr.sessions["s1"].prevNet != nil || !mgr.sessions["s1"].prevSampleAt.IsZero() {
		t.Fatalf("expected s1 cached metrics to be reset")
	}
	if len(mgr.sessions["s2"].dirCache) != 1 {
		t.Fatalf("expected s2 dirCache untouched")
	}

	if cleared := mgr.clearSessionCaches(""); cleared != 1 {
		t.Fatalf("cleared all remaining = %d, want 1", cleared)
	}
}

func TestFindHostFieldSpanUnicodeWhitespaceNoPanic(t *testing.T) {
	for _, line := range []string{
		"\u00a0",
		"\u3000\u00a0",
		"\v\f",
		"@revoked\u00a0",
		"@cert-authority   \v",
		"  \u00a0# comment",
	} {
		if _, _, ok := findHostFieldSpan(line); ok {
			t.Fatalf("expected ok=false for %q", line)
		}
	}
	s, e, ok := findHostFieldSpan("@revoked\u00a010.0.0.1\u00a0ssh-ed25519 AAAA")
	if !ok || "@revoked\u00a010.0.0.1\u00a0ssh-ed25519 AAAA"[s:e] != "10.0.0.1" {
		t.Fatalf("unexpected span for unicode-separated @revoked line: ok=%v s=%d e=%d", ok, s, e)
	}
}

func TestManagerCacheUsesKnownHostsPath(t *testing.T) {
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(khPath, []byte("10.1.2.3 ssh-ed25519 AAAA1\n10.9.9.9 ssh-ed25519 AAAA2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(nil, nil)
	mgr.knownHostsPathFn = func() string { return khPath }
	mgr.sessions["s1"] = &sessionState{
		info:     models.SessionInfo{SessionID: "s1", Host: "10.1.2.3", Port: 22},
		dirCache: map[string]dirCacheEntry{"/": {fetchedAt: time.Now()}},
	}

	info := mgr.GetSSHCacheInfo()
	if info.KnownHostsPath != khPath || info.KnownHostCount != 2 || info.DirCacheCount != 1 {
		t.Fatalf("unexpected GetSSHCacheInfo: %+v", info)
	}
	res, err := mgr.ClearSSHHostCache("10.1.2.3", 22)
	if err != nil || res.KnownHostsPath != khPath || res.RemovedKnownHosts != 1 || res.ClearedDirCaches != 1 {
		t.Fatalf("unexpected ClearSSHHostCache: %+v err=%v", res, err)
	}
	allRes, err := mgr.ClearAllSSHCache()
	if err != nil || allRes.KnownHostsPath != khPath || allRes.RemovedKnownHosts != 1 {
		t.Fatalf("unexpected ClearAllSSHCache: %+v err=%v", allRes, err)
	}
}

func TestKnownHostsBracketedPortWildcardMatcher(t *testing.T) {
	// Bracketed [host]:port wildcards must treat '[' and ']' literally, NOT as path.Match char classes.
	if !matchWildcard("[10.0.0.*]:2222", "[10.0.0.5]:2222") {
		t.Fatal("expected [10.0.0.*]:2222 to match [10.0.0.5]:2222")
	}
	if !matchWildcard("[10.0.0.?]:2222", "[10.0.0.5]:2222") {
		t.Fatal("expected [10.0.0.?]:2222 to match [10.0.0.5]:2222")
	}
	if matchWildcard("[10.0.0.?]:2222", "[10.0.0.50]:2222") {
		t.Fatal("did not expect [10.0.0.?]:2222 to match [10.0.0.50]:2222")
	}
	if !matchWildcard("[::1]:*", "[::1]:2222") {
		t.Fatal("expected [::1]:* to match [::1]:2222")
	}
	if !hostFieldMatchesTargets("[10.0.0.*]:2222,![10.0.0.9]:2222", []string{"[10.0.0.5]:2222"}) {
		t.Fatal("expected positive bracketed wildcard match")
	}
	if hostFieldMatchesTargets("[10.0.0.*]:2222,![10.0.0.9]:2222", []string{"[10.0.0.9]:2222"}) {
		t.Fatal("expected negated bracketed pattern to reject [10.0.0.9]:2222")
	}
}

func TestMigrateKnownHostPortPreservesWildcardsAndPrunesExactHashed(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts")

	newTestSSHKey := func() string {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sp, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
	}
	pubOld, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spOld, err := ssh.NewPublicKey(pubOld)
	if err != nil {
		t.Fatal(err)
	}
	authOld := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spOld)))

	pubVerified, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spVerified, err := ssh.NewPublicKey(pubVerified)
	if err != nil {
		t.Fatal(err)
	}
	authVerified := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(spVerified)))

	wildcardKey := newTestSSHKey()
	staleKey := newTestSSHKey()
	salt := []byte("01234567890123456789")
	hashedNewPort := makeOpenSSHHash(salt, "[app.corp.internal]:2222")

	initial := strings.Join([]string{
		"*.corp.internal " + wildcardKey,
		"[*.corp.internal]:2222 " + wildcardKey,
		"* " + wildcardKey,
		"app.corp.internal " + authOld,
		"[app.corp.internal]:2222 " + staleKey,
		hashedNewPort + " " + staleKey,
		"other.example.com " + wildcardKey,
	}, "\n") + "\n"
	if err := os.WriteFile(khPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := MigrateKnownHostPort(khPath, "app.corp.internal", 22, 2222, spVerified); err != nil {
		t.Fatalf("MigrateKnownHostPort failed: %v", err)
	}
	afterBytes, err := os.ReadFile(khPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)

	for _, mustKeep := range []string{
		"*.corp.internal " + wildcardKey,
		"[*.corp.internal]:2222 " + wildcardKey,
		"* " + wildcardKey,
		"app.corp.internal " + authOld,
		"other.example.com " + wildcardKey,
		"[app.corp.internal]:2222 " + authVerified,
		"[app.corp.internal]:2222 " + authOld,
	} {
		if !strings.Contains(after, mustKeep) {
			t.Fatalf("expected known_hosts to contain %q, got:\n%s", mustKeep, after)
		}
	}
	if strings.Contains(after, staleKey) {
		t.Fatalf("expected stale exact/hashed newPort entries to be pruned, got:\n%s", after)
	}
}

func TestSSHCacheClearResultRemovedTotalConsistency(t *testing.T) {
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	content := "10.1.1.1 ssh-ed25519 AAAA1\n10.2.2.2 ssh-ed25519 AAAA2\n10.3.3.3 ssh-ed25519 AAAA3\n"
	if err := os.WriteFile(khPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(nil, nil)
	mgr.SetKnownHostsPath(khPath)
	mgr.sessions["s1"] = &sessionState{
		info:     models.SessionInfo{SessionID: "s1", Host: "10.1.1.1", Port: 22},
		dirCache: map[string]dirCacheEntry{"/": {fetchedAt: time.Now()}, "/var": {fetchedAt: time.Now()}},
	}
	mgr.sessions["s2"] = &sessionState{
		info:     models.SessionInfo{SessionID: "s2", Host: "10.2.2.2", Port: 22},
		dirCache: map[string]dirCacheEntry{"/": {fetchedAt: time.Now()}},
	}
	mgr.sessions["s3"] = &sessionState{
		info:     models.SessionInfo{SessionID: "s3", Host: "10.3.3.3", Port: 22},
		dirCache: map[string]dirCacheEntry{"/": {fetchedAt: time.Now()}, "/etc": {fetchedAt: time.Now()}},
	}

	r1, err := mgr.ClearKnownHosts("10.1.1.1", 22)
	if err != nil || r1.RemovedKnownHosts != 1 || r1.ClearedDirCaches != 2 || r1.Removed != 3 {
		t.Fatalf("ClearKnownHosts inconsistent Removed: %+v err=%v", r1, err)
	}
	r2, err := mgr.DeleteKnownHost("10.2.2.2:22")
	if err != nil || r2.RemovedKnownHosts != 1 || r2.ClearedDirCaches != 1 || r2.Removed != 2 {
		t.Fatalf("DeleteKnownHost inconsistent Removed: %+v err=%v", r2, err)
	}
	r3, err := mgr.ClearSSHCache()
	if err != nil || r3.RemovedKnownHosts != 1 || r3.ClearedDirCaches != 2 || r3.Removed != 3 {
		t.Fatalf("ClearSSHCache inconsistent Removed: %+v err=%v", r3, err)
	}
}
