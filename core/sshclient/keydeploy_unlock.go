package sshclient

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"golang.org/x/crypto/ssh"
)

func buildRestorePasswordPrivilegeWrapper(rootScript, token, targetUser string, hasSudoPass bool) string {
	hasPass := "0"
	if hasSudoPass {
		hasPass = "1"
	}
	wrapper := `IFS= read -r NEW_PW || { echo "ERR_NO_NEW_PW" >&2; exit 48; }
SUDO_PW=""
if [ "$4" = "1" ]; then IFS= read -r SUDO_PW || true; fi
if [ "$(id -u)" -eq 0 ]; then
  printf '%s\n' "$NEW_PW" | sh -c "$1" _ "$2" "$3" ""
  exit $?
fi
if ! command -v sudo >/dev/null 2>&1; then echo "ERR_NO_SUDO" >&2; exit 31; fi
if sudo -n true </dev/null >/dev/null 2>&1; then
  printf '%s\n' "$NEW_PW" | sudo -n -- sh -c "$1" _ "$2" "$3" ""
  exit $?
fi
if [ "$4" != "1" ]; then echo "ERR_SUDO_PASS_REQUIRED" >&2; exit 32; fi
pwf=""
cleanup_pwf() { [ -n "$pwf" ] && rm -f -- "$pwf" 2>/dev/null || true; }
trap cleanup_pwf EXIT INT TERM HUP
umask 077
pwf=$(mktemp /tmp/.gssh.pw.XXXXXX 2>/dev/null || printf '/tmp/.gssh.pw.%s' "$$")
printf '%s\n' "$NEW_PW" > "$pwf" && chmod 600 -- "$pwf" || exit 48
printf '%s\n' "$SUDO_PW" | sudo -S -p "" -- sh -c "$1" _ "$2" "$3" "$pwf"
rc=$?
cleanup_pwf
exit "$rc"`
	return fmt.Sprintf("env LC_ALL=C sh -c %s _ %s %s %s %s",
		shellQuote(wrapper), shellQuote(rootScript), shellQuote(token), shellQuote(targetUser), hasPass)
}

func buildSSHDRestorePasswordScript() string {
	return "PATH=\"/usr/local/sbin:/usr/sbin:/sbin:$PATH\"; export PATH\numask 077\nTOKEN=\"$1\"; TARGET_USER=\"$2\"; PW_FILE=\"$3\"\nBAK=\"/etc/ssh/.gravityssh-bak.${TOKEN}\"\nif [ -n \"$PW_FILE\" ] && [ -f \"$PW_FILE\" ]; then\n  IFS= read -r NEW_PW < \"$PW_FILE\" || { rm -f -- \"$PW_FILE\" 2>/dev/null || true; exit 48; }\n  rm -f -- \"$PW_FILE\" 2>/dev/null || true\nelse\n  IFS= read -r NEW_PW || exit 48\nfi\nexec </dev/null\n[ -n \"$NEW_PW\" ] || exit 48\n[ -n \"$TARGET_USER\" ] || exit 48\n" + sshdCommonHelpers + `
SSHD_BIN=$(command -v sshd 2>/dev/null || true)
for p in /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do [ -z "$SSHD_BIN" ] && [ -x "$p" ] && SSHD_BIN="$p"; done
[ -n "$SSHD_BIN" ] || exit 41
[ -f /etc/ssh/sshd_config ] || exit 42
mkdir -p "$BAK/conf.d" && cp -p /etc/ssh/sshd_config "$BAK/sshd_config" || exit 44
HAD_GSSH_DROPIN=0
[ -f /etc/ssh/sshd_config.d/00-gravityssh.conf ] && { HAD_GSSH_DROPIN=1; cp -p /etc/ssh/sshd_config.d/00-gravityssh.conf "$BAK/conf.d/00-gravityssh.conf" || exit 44; }
SOCK_UNIT=""; HAD_SOCK_DROPIN=0; ADDED_UFW=0; ADDED_FWD=0; NEW_PORT=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  for u in ssh.socket sshd.socket; do
    if systemctl is-active --quiet "$u" 2>/dev/null || systemctl is-enabled --quiet "$u" 2>/dev/null; then SOCK_UNIT="$u"; break; fi
  done
fi
[ -n "$SOCK_UNIT" ] && [ -f "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" ] && { HAD_SOCK_DROPIN=1; cp -p "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" "$BAK/zz-gravityssh-port.conf" || exit 44; }
printf 'HAD_GSSH_DROPIN=%s\nSOCK_UNIT=%s\nHAD_SOCK_DROPIN=%s\nADDED_UFW=%s\nADDED_FWD=%s\nNEW_PORT=0\n' "$HAD_GSSH_DROPIN" "$SOCK_UNIT" "$HAD_SOCK_DROPIN" "$ADDED_UFW" "$ADDED_FWD" > "$BAK/meta"
if command -v chpasswd >/dev/null 2>&1; then
  printf '%s:%s\n' "$TARGET_USER" "$NEW_PW" | chpasswd >/dev/null 2>&1 || { rm -rf -- "$BAK" 2>/dev/null || true; exit 48; }
elif command -v passwd >/dev/null 2>&1; then
  printf '%s\n%s\n' "$NEW_PW" "$NEW_PW" | passwd "$TARGET_USER" >/dev/null 2>&1 || { rm -rf -- "$BAK" 2>/dev/null || true; exit 48; }
else
  rm -rf -- "$BAK" 2>/dev/null || true; exit 48
fi
NEW_PW=""
[ -d /run ] && mkdir -p /run/sshd && chmod 0755 /run/sshd 2>/dev/null || true
HAS_CRA=0; "$SSHD_BIN" -t -f /etc/ssh/sshd_config -o ChallengeResponseAuthentication=yes >/dev/null 2>&1 && HAS_CRA=1
IS_ROOT=0; [ "$TARGET_USER" = "root" ] && IS_ROOT=1
PREV_PORTS=$(
  set -- /etc/ssh/sshd_config
  if [ -d /etc/ssh/sshd_config.d ]; then
    for cf in /etc/ssh/sshd_config.d/*.conf; do
      [ -f "$cf" ] && set -- "$@" "$cf"
    done
  fi
  awk '
    FNR==1{b=0}
    /^# BEGIN GravitySSH Hardening[ \t\r]*$/{b=1;next}
    /^# END GravitySSH Hardening[ \t\r]*$/{b=0;next}
    {
      s=$0; sub(/^[ \t]+/,"",s); sub(/[ \t\r]+$/,"",s)
      if(s==""||substr(s,1,1)=="#") next
      split(s,t,/[ \t=#]+/)
      if(tolower(t[1])=="port" && t[2] ~ /^[0-9]+$/){
        p=t[2]
        if(b==1 || FILENAME ~ /\/00-gravityssh\.conf$/){
          if(!(p in seen_in)){seen_in[p]=1; order[++n]=p}
        } else {
          out_port[p]=1
        }
      }
    }
    END{
      res=""
      for(i=1;i<=n;i++){
        p=order[i]
        if(!(p in out_port)) res=(res==""?p:res" "p)
      }
      print res
    }' "$@" 2>/dev/null || true
)
BLK_AUTH=$(printf 'PubkeyAuthentication yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes')
[ "$HAS_CRA" = "1" ] && BLK_AUTH=$(printf '%s\nChallengeResponseAuthentication yes' "$BLK_AUTH")
[ "$IS_ROOT" = "1" ] && BLK_AUTH=$(printf '%s\nPermitRootLogin yes' "$BLK_AUTH")
BLK_MAIN_BODY="$BLK_AUTH"
if [ -n "$PREV_PORTS" ]; then
  for pp in $PREV_PORTS; do
    BLK_MAIN_BODY=$(printf '%s\nPort %s' "$BLK_MAIN_BODY" "$pp")
  done
fi
BLK_AUTH=$(printf '# BEGIN GravitySSH Hardening\n%s\n# END GravitySSH Hardening' "$BLK_AUTH")
BLK_MAIN=$(printf '# BEGIN GravitySSH Hardening\n%s\n# END GravitySSH Hardening' "$BLK_MAIN_BODY")
filter_cfg() {
  awk -v ir="$IS_ROOT" 'BEGIN{b=0} /^# BEGIN GravitySSH Hardening[ \t\r]*$/{b=1;next} /^# END GravitySSH Hardening[ \t\r]*$/{b=0;next} b{next} {s=$0; sub(/^[ \t]+/,"",s); split(s,t,/[ \t=]+/); k=tolower(t[1]); if(k=="pubkeyauthentication"||k=="passwordauthentication"||k=="kbdinteractiveauthentication"||k=="challengeresponseauthentication"||(ir=="1"&&k=="permitrootlogin")){print "# [gssh-prev] "$0; next} print $0}' "$1"
}
cp -p /etc/ssh/sshd_config "$BAK/sshd_config.new" && { printf '%s\n' "$BLK_MAIN"; filter_cfg /etc/ssh/sshd_config; } > "$BAK/sshd_config.new" && mv -f "$BAK/sshd_config.new" /etc/ssh/sshd_config
chmod 0644 /etc/ssh/sshd_config 2>/dev/null || true
if [ -d /etc/ssh/sshd_config.d ]; then
  for cf in /etc/ssh/sshd_config.d/*.conf; do
    [ -f "$cf" ] && [ "$(basename "$cf")" != "00-gravityssh.conf" ] || continue
    cp -p "$cf" "$BAK/conf.d/$(basename "$cf")" || { rollback_from_bak; exit 44; }
    cp -p "$cf" "${cf}.gssh.tmp" && filter_cfg "$cf" > "${cf}.gssh.tmp" && mv -f "${cf}.gssh.tmp" "$cf"
  done
  if awk '{s=$0; sub(/^[ \t]+/,"",s); if(tolower(s) ~ /^include[ \t]+.*sshd_config\.d/) ok=1} END{exit !ok}' /etc/ssh/sshd_config; then
    printf '%s\n' "$BLK_AUTH" > /etc/ssh/sshd_config.d/00-gravityssh.conf && chmod 0644 /etc/ssh/sshd_config.d/00-gravityssh.conf
  fi
fi
command -v restorecon >/dev/null 2>&1 && restorecon -RF /etc/ssh >/dev/null 2>&1 || true
"$SSHD_BIN" -t >/dev/null 2>&1 || { rollback_from_bak; exit 45; }
eff=$("$SSHD_BIN" -T -C "user=${TARGET_USER},host=localhost,addr=127.0.0.1" 2>/dev/null || "$SSHD_BIN" -T 2>/dev/null || true)
[ -n "$eff" ] && {
  printf '%s\n' "$eff" | awk -v ir="$IS_ROOT" 'tolower($1)=="passwordauthentication"&&tolower($2)=="yes"{p=1} tolower($1)=="permitrootlogin"&&tolower($2)=="yes"{r=1} END{exit !(p && (ir!="1" || r))}' || { rollback_from_bak; exit 46; }
  if [ -n "$PREV_PORTS" ]; then
    for pp in $PREV_PORTS; do
      printf '%s\n' "$eff" | awk -v p="$pp" 'tolower($1)=="port"&&$2==p{ok=1} END{exit !ok}' || { rollback_from_bak; exit 46; }
    done
  fi
}
restart_or_reload_sshd "$SOCK_UNIT" 0 || { rollback_from_bak; exit 47; }
`
}

func buildRemovePublicKeyCommand(cleanPubKey string) string {
	fields := strings.Fields(cleanPubKey)
	if len(fields) < 2 {
		return "true"
	}
	script := `umask 077
d=~/.ssh; ak="$d/authorized_keys"; kt="$1"; kd="$2"
[ -f "$ak" ] || exit 0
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
tmp="$d/.authorized_keys.gssh.rm.$$"
trap 'rm -f -- "$tmp"; [ -n "$lockdir" ] && rmdir -- "$lockdir" 2>/dev/null || true' EXIT INT TERM HUP
awk -v kt="$kt" -v kd="$kd" '{if($1==kt && $2==kd) next; print}' "$ak" > "$tmp" || exit 1
chmod 600 -- "$tmp" && mv -f -- "$tmp" "$ak" || exit 1
command -v restorecon >/dev/null 2>&1 && restorecon -Rv -- "$d" >/dev/null 2>&1 || true`
	return fmt.Sprintf("env LC_ALL=C sh -c %s _ %s %s", shellQuote(script), shellQuote(fields[0]), shellQuote(fields[1]))
}

func execRestorePasswordRootScript(ctx context.Context, client *ssh.Client, token, targetUser, currentPassword, newPassword string, timeout time.Duration) error {
	cmd := buildRestorePasswordPrivilegeWrapper(buildSSHDRestorePasswordScript(), token, targetUser, currentPassword != "")
	var b strings.Builder
	b.WriteString(newPassword)
	b.WriteByte('\n')
	if currentPassword != "" {
		b.WriteString(currentPassword)
		b.WriteByte('\n')
	}
	stdinBuf := []byte(b.String())
	defer clear(stdinBuf)
	out, runErr := runSSHExecWithStdin(ctx, client, cmd, stdinBuf, timeout, true)
	if runErr == nil {
		return nil
	}
	return mapHardeningExecError(out, runErr, 0)
}

func (m *Manager) probePasswordAuth(ctx context.Context, base *models.ServerConfig, port int, newPassword string, expectedHostKey ssh.PublicKey, dialTimeout time.Duration) error {
	probeCfg := *base
	probeCfg.Port = port
	probeCfg.AuthType = models.AuthPassword
	probeCfg.SSHKeyID = ""
	probeCfg.Password = newPassword
	if dialTimeout > 0 {
		probeCfg.TimeoutSeconds = max(1, int((dialTimeout+time.Second-1)/time.Second))
	}
	pCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	probeRes, err := dialServerWithExpectedHostKey(pCtx, &probeCfg, m.store, expectedHostKey)
	cancel()
	if err != nil {
		return err
	}
	defer probeRes.Close()
	_, err = runSSHExec(ctx, probeRes.Client, "true", getKeyDeployProbeCmdTimeout(), true)
	return err
}

func (m *Manager) verifyPasswordEndpointErr(ctx context.Context, base *models.ServerConfig, port int, newPassword string, expectedHostKey ssh.PublicKey) error {
	verifyTimeout := getKeyDeployVerifyTimeout()
	if verifyTimeout >= time.Second && base != nil && base.TimeoutSeconds > 0 {
		srvTimeout := min(30*time.Second, time.Duration(base.TimeoutSeconds)*time.Second)
		if srvTimeout > verifyTimeout {
			verifyTimeout = srvTimeout
		}
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := m.probePasswordAuth(ctx, base, port, newPassword, expectedHostKey, verifyTimeout)
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt < 4 {
			backoff := getKeyDeployRetryBackoff() * time.Duration(attempt+1)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("password verification failed")
	}
	return lastErr
}

// RestorePasswordLoginForKey unlocks a key-bound server by configuring a new login password,
// re-enabling sshd password authentication (while keeping custom ports), verifying fresh
// password-only SSH login, removing the key from authorized_keys, and switching Vault auth.
func (m *Manager) RestorePasswordLoginForKey(ctx context.Context, keyID string, serverIDs []string, newPassword string) ([]models.KeyDeployResult, error) {
	if newPassword == "" {
		return nil, errors.New("请输入新密码")
	}
	if strings.ContainsAny(newPassword, "\x00\r\n") {
		return nil, errors.New("密码不能包含换行或空字符")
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
				results[idx] = models.KeyDeployResult{ServerID: serverID, ServerName: serverID, Message: "操作已取消"}
				return
			}
			results[idx] = m.restorePasswordForOneServer(ctx, serverID, keyID, pubKey, newPassword, acquireHost)
		}(i, sid)
	}
	wg.Wait()
	return results, nil
}

func (m *Manager) restorePasswordForOneServer(ctx context.Context, serverID, keyID, pubKey, newPassword string, acquireHost func(string) func()) models.KeyDeployResult {
	srv, err := m.store.GetServerInternal(serverID)
	if err != nil {
		return models.KeyDeployResult{ServerID: serverID, ServerName: serverID, Message: "服务器配置不存在"}
	}
	mainUsed := srv.AuthType != models.AuthPassword && srv.SSHKeyID == keyID
	jumpUsed := srv.JumpHost.Mode == models.JumpCustom && srv.JumpHost.AuthType != models.AuthPassword && srv.JumpHost.SSHKeyID == keyID
	if !mainUsed {
		if jumpUsed {
			return models.KeyDeployResult{ServerID: srv.ID, ServerName: srv.Name, Message: "仅跳板机使用此密钥，请在编辑服务器中修改"}
		}
		return models.KeyDeployResult{ServerID: srv.ID, ServerName: srv.Name, Message: "该服务器未绑定此密钥"}
	}

	unlockHost := acquireHost(srv.Host)
	defer unlockHost()
	if ctx.Err() != nil {
		return models.KeyDeployResult{ServerID: srv.ID, ServerName: srv.Name, Message: "操作已取消"}
	}

	res := models.KeyDeployResult{ServerID: srv.ID, ServerName: srv.Name}
	opStart := time.Now()
	currentPort := defaultPort(srv.Port)

	dialTimeout := getKeyDeployDialTimeout()
	if srv.TimeoutSeconds > 0 {
		dialTimeout = time.Duration(srv.TimeoutSeconds) * time.Second
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, dialTimeout)
	dialRes, err := DialServer(dialCtx, srv, m.store)
	cancelDial()
	if err != nil {
		res.Message = fmt.Sprintf("连接失败: %v", kdFail("keyunlock.dial", opStart, diag.ErrSSHDial, err))
		return res
	}
	stopClose := context.AfterFunc(ctx, dialRes.Close)
	defer func() { stopClose(); dialRes.Close() }()

	token, err := generateDeployToken()
	if err != nil {
		res.Message = fmt.Sprintf("生成事务标识失败: %v", kdFail("keyunlock.token", opStart, diag.ErrSSHKeyDeploy, err))
		return res
	}
	if ctx.Err() != nil {
		res.Message = "操作已取消"
		return res
	}

	stopClose()
	hardenTimeout := getKeyDeployHardenTimeout()
	applyCtx, applyCancel := context.WithTimeout(context.Background(), hardenTimeout)
	applyErr := execRestorePasswordRootScript(applyCtx, dialRes.Client, token, srv.Username, srv.Password, newPassword, hardenTimeout)
	applyCancel()
	if applyErr != nil {
		res.Message = kdFail("keyunlock.apply", opStart, diag.ErrSSHKeyDeploy, applyErr).Error()
		return res
	}

	if verifyErr := m.verifyPasswordEndpointErr(ctx, srv, currentPort, newPassword, dialRes.PeerHostKey); verifyErr != nil {
		rbTimeout := getKeyDeployRollbackTimeout()
		rbCtx, rbCancel := context.WithTimeout(context.Background(), rbTimeout)
		rbErr := execRootScript(rbCtx, dialRes.Client, buildSSHDRollbackScript(), token, 0, srv.Username, srv.Password, rbTimeout)
		rbCancel()
		kdFail("keyunlock.verify", opStart, diag.ErrSSHKeyDeploy, verifyErr)
		if rbErr != nil {
			res.Message = "密码复核失败，回滚异常: " + rollbackDetail(nil, rbErr)
			return res
		}
		if reason := briefVerifyErrorReason(verifyErr); reason != "" {
			res.Message = "密码复核失败，已回滚（" + reason + "）"
			return res
		}
		res.Message = "密码复核失败，已回滚"
		return res
	}

	rmTimeout := getKeyDeployExecTimeout()
	rmCtx, rmCancel := context.WithTimeout(context.Background(), rmTimeout)
	_, rmErr := runSSHExec(rmCtx, dialRes.Client, buildRemovePublicKeyCommand(pubKey), rmTimeout, true)
	rmCancel()

	cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = execRootScript(cleanCtx, dialRes.Client, buildSSHDCleanupScript(), token, 0, srv.Username, srv.Password, 10*time.Second)
	cleanCancel()

	if err := m.store.RestoreServerPasswordAuth(srv.ID, keyID, newPassword); err != nil {
		res.Message = fmt.Sprintf("更新本地配置失败: %v", kdFail("keyunlock.persist", opStart, diag.ErrSSHKeyDeploy, err))
		return res
	}
	res.OK = true
	if rmErr != nil {
		res.Message = "已恢复密码登录（旧公钥清理失败）"
	} else {
		res.Message = "已恢复密码登录"
	}
	kdInfo("keyunlock.done", opStart, "port="+strconv.Itoa(currentPort))
	return res
}
