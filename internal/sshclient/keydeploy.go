package sshclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/GravitySSH/internal/models"
	"golang.org/x/crypto/ssh"
)

var (
	keyDeployDialTimeout     = 20 * time.Second
	keyDeployExecTimeout     = 15 * time.Second
	keyDeployProbeTimeout    = 15 * time.Second
	keyDeployProbeCmdTimeout = 5 * time.Second
	keyDeployHardenTimeout   = 45 * time.Second
	keyDeployVerifyTimeout   = 8 * time.Second
	keyDeployRetryBackoff    = 350 * time.Millisecond
	keyDeployRollbackTimeout = 25 * time.Second
)

// sanitizeAuthorizedPublicKey validates a single OpenSSH public key without options
// or control characters and rebuilds a clean "<type> <base64>" line.
func sanitizeAuthorizedPublicKey(raw string) (string, error) {
	if strings.ContainsAny(raw, "\x00\r\n") {
		return "", errors.New("公钥格式无效：不支持包含空字符或换行符的公钥")
	}
	pubKey := strings.TrimSpace(raw)
	if pubKey == "" {
		return "", errors.New("所选密钥缺少有效公钥内容")
	}
	parsedKey, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(pubKey))
	if err != nil {
		return "", fmt.Errorf("公钥格式无效：%w", err)
	}
	if len(options) > 0 {
		return "", errors.New("公钥格式无效：不允许包含 authorized_keys 选项前缀")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return "", errors.New("公钥格式无效：仅支持单个标准公钥")
	}
	clean := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(parsedKey)))
	if clean == "" || strings.ContainsAny(clean, "\x00\r\n") {
		return "", errors.New("公钥格式无效")
	}
	return clean, nil
}

func buildKeyDeployCommand(cleanPubKey string) string {
	script := `umask 077
h=$(cd ~ && pwd -P 2>/dev/null || printf '%s' "$HOME")
[ -n "$h" ] && [ "$h" != "/" ] && chmod go-w -- "$h" 2>/dev/null || true
d=~/.ssh; ak="$d/authorized_keys"; pub="$1"
mkdir -p -- "$d" && chmod 700 -- "$d" || exit 1
lockdir=""
if command -v flock >/dev/null 2>&1; then
  exec 9>"$d/.authorized_keys.gssh.lock"; i=0
  while ! flock -n 9 2>/dev/null; do
    [ "$i" -ge 100 ] && { echo "无法获取写锁" >&2; exit 1; }
    if sleep 0.1 2>/dev/null; then i=$((i + 1)); else i=$((i + 10)); fi
  done
else
  lockdir="$d/.authorized_keys.gssh.lockdir"; i=0
  while ! mkdir -- "$lockdir" 2>/dev/null; do
    [ "$i" -ge 100 ] && { echo "无法获取写锁" >&2; exit 1; }
    if sleep 0.1 2>/dev/null; then i=$((i + 1)); else i=$((i + 10)); fi
  done
fi
tmp="$d/.authorized_keys.gssh.tmp.$$"
trap 'rm -f -- "$tmp"; [ -n "$lockdir" ] && rmdir -- "$lockdir" 2>/dev/null || true' EXIT INT TERM HUP
if [ -f "$ak" ] && grep -qxF -- "$pub" "$ak" 2>/dev/null; then
  chmod 600 -- "$ak"
  command -v restorecon >/dev/null 2>&1 && restorecon -Rv -- "$d" >/dev/null 2>&1 || true
  exit 0
fi
if [ -f "$ak" ]; then
  cat -- "$ak" > "$tmp" || exit 1
  [ -s "$tmp" ] && [ -n "$(tail -c 1 "$tmp" 2>/dev/null)" ] && { printf '\n' >> "$tmp" || exit 1; }
else
  : > "$tmp" || exit 1
fi
printf '%s\n' "$pub" >> "$tmp" || exit 1
chmod 600 -- "$tmp" && mv -f -- "$tmp" "$ak" || exit 1
command -v restorecon >/dev/null 2>&1 && restorecon -Rv -- "$d" >/dev/null 2>&1 || true`
	return fmt.Sprintf("env LC_ALL=C sh -c %s _ %s", shellQuote(script), shellQuote(cleanPubKey))
}

// DeploySSHKeyToServers installs the selected key's public key into ~/.ssh/authorized_keys,
// verifies key login, hardens sshd to disable password login, optionally migrates the SSH port,
// and updates known_hosts + Vault server config atomically with zero-lockout rollback.
func (m *Manager) DeploySSHKeyToServers(ctx context.Context, keyID string, serverIDs []string, newPort int) ([]models.KeyDeployResult, error) {
	if newPort != 0 && (newPort < 1 || newPort > 65535) {
		return nil, errors.New("端口无效 (1-65535)")
	}
	keyRec, err := m.store.GetSSHKeyInternal(keyID)
	if err != nil {
		return nil, err
	}
	pubKey, err := sanitizeAuthorizedPublicKey(keyRec.PublicKey)
	if err != nil {
		return nil, err
	}

	uniqueIDs := make([]string, 0, len(serverIDs))
	seen := make(map[string]bool)
	for _, id := range serverIDs {
		if id = strings.TrimSpace(id); id != "" && !seen[id] {
			seen[id] = true
			uniqueIDs = append(uniqueIDs, id)
		}
	}
	if len(uniqueIDs) == 0 {
		return nil, errors.New("请至少选择一台目标服务器")
	}

	var (
		hostLocksMu sync.Mutex
		hostLocks   = make(map[string]*sync.Mutex)
	)
	acquireHost := func(rawHost string) func() {
		nh, _ := normalizeHostAndPort(rawHost, 0)
		if nh == "" {
			nh = strings.ToLower(strings.TrimSpace(rawHost))
		}
		if nh == "" {
			return func() {}
		}
		hostLocksMu.Lock()
		hm, ok := hostLocks[nh]
		if !ok {
			hm = &sync.Mutex{}
			hostLocks[nh] = hm
		}
		hostLocksMu.Unlock()
		hm.Lock()
		return hm.Unlock
	}

	results := make([]models.KeyDeployResult, len(uniqueIDs))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, sid := range uniqueIDs {
		wg.Add(1)
		go func(idx int, serverID string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = models.KeyDeployResult{ServerID: serverID, ServerName: serverID, Message: "部署已取消"}
				return
			}
			results[idx] = m.deployKeyToOneServer(ctx, serverID, keyID, pubKey, newPort, acquireHost)
		}(i, sid)
	}
	wg.Wait()
	return results, nil
}

func (m *Manager) deployKeyToOneServer(ctx context.Context, serverID, keyID, pubKey string, newPort int, acquireHost func(string) func()) models.KeyDeployResult {
	srv, err := m.store.GetServerInternal(serverID)
	if err != nil {
		return models.KeyDeployResult{ServerID: serverID, ServerName: serverID, Message: "服务器配置不存在"}
	}
	unlockHost := acquireHost(srv.Host)
	defer unlockHost()
	if ctx.Err() != nil {
		return models.KeyDeployResult{ServerID: srv.ID, ServerName: srv.Name, Message: "部署已取消"}
	}

	res := models.KeyDeployResult{ServerID: srv.ID, ServerName: srv.Name}
	oldPort := defaultPort(srv.Port)
	finalPort, portArg := oldPort, 0
	if newPort > 0 {
		finalPort = newPort
		if newPort != oldPort {
			portArg = newPort
		}
	}

	dialTimeout := keyDeployDialTimeout
	if srv.TimeoutSeconds > 0 {
		dialTimeout = time.Duration(srv.TimeoutSeconds) * time.Second
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, dialTimeout)
	dialRes, err := DialServer(dialCtx, srv, m.store)
	cancelDial()
	if err != nil {
		res.Message = fmt.Sprintf("连接失败: %v", err)
		return res
	}
	stopClose := context.AfterFunc(ctx, dialRes.Close)
	defer func() { stopClose(); dialRes.Close() }()

	if out, runErr := runSSHExec(ctx, dialRes.Client, buildKeyDeployCommand(pubKey), keyDeployExecTimeout, true); runErr != nil {
		res.Message = formatExecError("写入公钥失败", out, runErr, 180).Error()
		return res
	}
	if err := m.probeDeployedKey(ctx, srv, oldPort, keyID, dialRes.PeerHostKey, keyDeployProbeTimeout); err != nil {
		res.Message = "密钥验证失败，未修改服务配置"
		return res
	}

	token, err := generateDeployToken()
	if err != nil {
		res.Message = fmt.Sprintf("生成事务标识失败: %v", err)
		return res
	}
	if ctx.Err() != nil {
		res.Message = "部署已取消"
		return res
	}
	// Disarm parent ctx AfterFunc before mutating sshd so ctx cancellation never closes conn1
	// mid-apply or before Step E rollback completes (defer dialRes.Close() still closes conn1 on exit).
	stopClose()
	applyCtx, applyCancel := context.WithTimeout(context.Background(), keyDeployHardenTimeout)
	applyErr := execRootScript(applyCtx, dialRes.Client, buildSSHDApplyScript(), token, portArg, srv.Username, srv.Password, keyDeployHardenTimeout)
	applyCancel()
	if applyErr != nil {
		res.Message = applyErr.Error()
		return res
	}

	if !m.verifyHardenedEndpoint(ctx, srv, finalPort, keyID, dialRes.PeerHostKey) {
		rbCtx, rbCancel := context.WithTimeout(context.Background(), keyDeployRollbackTimeout)
		rbErr := execRootScript(rbCtx, dialRes.Client, buildSSHDRollbackScript(), token, portArg, srv.Username, srv.Password, keyDeployRollbackTimeout)
		rbCancel()
		if portArg > 0 {
			if rbErr != nil {
				res.Message = fmt.Sprintf("端口 %d 未连通，回滚异常: %v", newPort, rbErr)
			} else {
				res.Message = fmt.Sprintf("端口 %d 未连通，已回滚（请先放行防火墙/安全组）", newPort)
			}
		} else if rbErr != nil {
			res.Message = fmt.Sprintf("密钥复核失败，回滚异常: %v", rbErr)
		} else {
			res.Message = "密钥复核失败，已回滚"
		}
		return res
	}

	cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = execRootScript(cleanCtx, dialRes.Client, buildSSHDCleanupScript(), token, 0, srv.Username, srv.Password, 10*time.Second)
	cleanCancel()
	if portArg > 0 {
		_ = MigrateKnownHostPort(m.knownHostsPath(), srv.Host, oldPort, newPort, dialRes.PeerHostKey)
	}
	if err := m.store.ApplyHardenedKeyDeploy(srv.ID, keyID, newPort); err != nil {
		res.Message = fmt.Sprintf("更新本地配置失败: %v", err)
		return res
	}
	res.OK = true
	if newPort > 0 {
		res.Message = fmt.Sprintf("已部署 · 端口 %d", finalPort)
	} else {
		res.Message = "已部署"
	}
	return res
}
