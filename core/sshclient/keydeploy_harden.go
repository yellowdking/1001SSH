package sshclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"golang.org/x/crypto/ssh"
)

func generateDeployToken() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (m *Manager) probeDeployedKey(ctx context.Context, base *models.ServerConfig, port int, keyID string, expectedHostKey ssh.PublicKey, dialTimeout time.Duration) error {
	probeCfg := *base
	probeCfg.Port, probeCfg.AuthType, probeCfg.SSHKeyID, probeCfg.Password = port, models.AuthKey, keyID, ""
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

// verifyHardenedEndpoint verifies key login on the final port with adaptive retries.
func (m *Manager) verifyHardenedEndpoint(ctx context.Context, base *models.ServerConfig, port int, keyID string, expectedHostKey ssh.PublicKey) bool {
	return m.verifyHardenedEndpointErr(ctx, base, port, false, keyID, expectedHostKey) == nil
}

func (m *Manager) verifyHardenedEndpointErr(ctx context.Context, base *models.ServerConfig, port int, portChanged bool, keyID string, expectedHostKey ssh.PublicKey) error {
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
		err := m.probeDeployedKey(ctx, base, port, keyID, expectedHostKey, verifyTimeout)
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if portChanged && errors.Is(err, context.DeadlineExceeded) && attempt >= 1 {
			return lastErr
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
		lastErr = errors.New("post-hardening verification failed")
	}
	return lastErr
}

func buildPrivilegeWrapperCommand(rootScript, token string, newPort int, targetUser string, hasPassword bool) string {
	hasPass := "0"
	if hasPassword {
		hasPass = "1"
	}
	wrapper := `if [ "$(id -u)" -eq 0 ]; then exec sh -c "$1" _ "$2" "$3" "$4"; fi
if ! command -v sudo >/dev/null 2>&1; then echo "ERR_NO_SUDO" >&2; exit 31; fi
if sudo -n true </dev/null >/dev/null 2>&1; then exec sudo -n -- sh -c "$1" _ "$2" "$3" "$4"; fi
if [ "$5" != "1" ]; then echo "ERR_SUDO_PASS_REQUIRED" >&2; exit 32; fi
exec sudo -S -p "" -- sh -c "$1" _ "$2" "$3" "$4"`
	return fmt.Sprintf("env LC_ALL=C sh -c %s _ %s %s %s %s %s",
		shellQuote(wrapper), shellQuote(rootScript), shellQuote(token), shellQuote(strconv.Itoa(newPort)), shellQuote(targetUser), hasPass)
}

func execRootScript(ctx context.Context, client *ssh.Client, rootScript, token string, newPort int, targetUser, password string, timeout time.Duration) error {
	cmd := buildPrivilegeWrapperCommand(rootScript, token, newPort, targetUser, password != "")
	var stdinBuf []byte
	if password != "" {
		stdinBuf = []byte(password + "\n")
		defer clear(stdinBuf)
	}
	out, runErr := runSSHExecWithStdin(ctx, client, cmd, stdinBuf, timeout, true)
	if runErr == nil {
		return nil
	}
	return mapHardeningExecError(out, runErr, newPort)
}

func mapHardeningExecError(out []byte, runErr error, newPort int) error {
	outStr := strings.TrimSpace(string(out))
	var exitErr *ssh.ExitError
	if errors.As(runErr, &exitErr) {
		switch exitErr.ExitStatus() {
		case 31:
			return errors.New("需要 root 或 sudo 权限")
		case 32:
			return errors.New("需要 sudo 密码")
		case 41:
			return errors.New("未找到 sshd 服务")
		case 42:
			return errors.New("未找到 sshd_config")
		case 43:
			return fmt.Errorf("端口 %d 已被占用", newPort)
		case 44:
			return errors.New("备份配置失败")
		case 45:
			return errors.New("配置校验失败，已回滚")
		case 46:
			return errors.New("配置生效检查失败，已回滚")
		case 47:
			return errors.New("重载服务失败，已回滚")
		case 48:
			return errors.New("设置系统密码失败")
		}
	}
	if strings.Contains(outStr, "ERR_NO_SUDO") {
		return errors.New("需要 root 或 sudo 权限")
	}
	if strings.Contains(outStr, "ERR_SUDO_PASS_REQUIRED") {
		return errors.New("需要 sudo 密码")
	}
	low := strings.ToLower(outStr)
	if strings.Contains(low, "sorry, try again") || strings.Contains(low, "incorrect password") || strings.Contains(low, "authentication failure") {
		return errors.New("sudo 验证失败")
	}
	return formatExecError("加固配置失败", out, runErr, 180)
}

const sshdCommonHelpers = `restart_or_reload_sshd() {
  su="$1"; np="$2"
  if [ -n "$su" ]; then
    sv="${su%.socket}.service"; systemctl daemon-reload 2>/dev/null || true
    if [ "$np" -gt 0 ]; then systemctl stop "$sv" 2>/dev/null || true; systemctl restart "$su"
    else systemctl reload "$sv" 2>/dev/null || { systemctl stop "$sv" 2>/dev/null || true; systemctl restart "$su"; }; fi
    return $?
  fi
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    sv=""
    for u in sshd.service ssh.service; do
      if systemctl is-active --quiet "$u" 2>/dev/null || systemctl is-enabled --quiet "$u" 2>/dev/null; then sv="$u"; break; fi
    done
    [ -z "$sv" ] && systemctl list-unit-files sshd.service >/dev/null 2>&1 && sv="sshd.service"
    [ -z "$sv" ] && systemctl list-unit-files ssh.service >/dev/null 2>&1 && sv="ssh.service"
    if [ -n "$sv" ]; then
      km=$(systemctl show -p KillMode --value "$sv" 2>/dev/null || true)
      if [ "$np" -eq 0 ] || [ "$km" = "control-group" ] || [ "$km" = "mixed" ]; then systemctl reload "$sv" || systemctl restart "$sv"
      else systemctl restart "$sv" || systemctl reload "$sv"; fi
      return $?
    fi
  fi
  command -v rc-service >/dev/null 2>&1 && rc-service sshd status >/dev/null 2>&1 && { rc-service sshd restart || rc-service sshd reload; return $?; }
  command -v service >/dev/null 2>&1 && { service sshd restart 2>/dev/null || service ssh restart 2>/dev/null || service sshd reload 2>/dev/null || service ssh reload 2>/dev/null; return $?; }
  for d in /etc/init.d/sshd /etc/init.d/ssh /etc/rc.d/sshd; do [ -x "$d" ] && { "$d" restart || "$d" reload; return $?; }; done
  return 1
}
rollback_from_bak() {
  [ -d "$BAK" ] || return 1
  [ -f "$BAK/meta" ] && . "$BAK/meta"
  [ -f "$BAK/sshd_config" ] && cp -pf "$BAK/sshd_config" /etc/ssh/sshd_config
  if [ -d "$BAK/conf.d" ]; then
    for bf in "$BAK/conf.d"/*.conf; do [ -f "$bf" ] && cp -pf "$bf" "/etc/ssh/sshd_config.d/$(basename "$bf")"; done
  fi
  [ "${HAD_GSSH_DROPIN:-0}" != "1" ] && rm -f /etc/ssh/sshd_config.d/00-gravityssh.conf
  if [ -n "${SOCK_UNIT:-}" ]; then
    sd="/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf"
    if [ "${HAD_SOCK_DROPIN:-0}" = "1" ] && [ -f "$BAK/zz-gravityssh-port.conf" ]; then
      mkdir -p "/etc/systemd/system/${SOCK_UNIT}.d" && cp -pf "$BAK/zz-gravityssh-port.conf" "$sd"
    else rm -f "$sd"; fi
  fi
  [ "${ADDED_UFW:-0}" = "1" ] && [ "${NEW_PORT:-0}" -gt 0 ] && command -v ufw >/dev/null 2>&1 && { ufw delete allow "${NEW_PORT}/tcp" >/dev/null 2>&1 || true; }
  if [ "${ADDED_FWD:-0}" = "1" ] && [ "${NEW_PORT:-0}" -gt 0 ] && command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --remove-port="${NEW_PORT}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --permanent --remove-port="${NEW_PORT}/tcp" >/dev/null 2>&1 || true
  fi
  command -v restorecon >/dev/null 2>&1 && restorecon -RF /etc/ssh >/dev/null 2>&1 || true
  restart_or_reload_sshd "${SOCK_UNIT:-}" "${NEW_PORT:-0}" || true
  rm -rf -- "$BAK" 2>/dev/null || true
}
`

func buildSSHDApplyScript() string {
	return "exec </dev/null\nPATH=\"/usr/local/sbin:/usr/sbin:/sbin:$PATH\"; export PATH\numask 077\nTOKEN=\"$1\"; NEW_PORT=\"$2\"; TARGET_USER=\"$3\"\n[ -z \"$NEW_PORT\" ] && NEW_PORT=0\nBAK=\"/etc/ssh/.gravityssh-bak.${TOKEN}\"\n" + sshdCommonHelpers + `
SSHD_BIN=$(command -v sshd 2>/dev/null || true)
for p in /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do [ -z "$SSHD_BIN" ] && [ -x "$p" ] && SSHD_BIN="$p"; done
[ -n "$SSHD_BIN" ] || exit 41
[ -f /etc/ssh/sshd_config ] || exit 42
if [ "$NEW_PORT" -gt 0 ] && command -v ss >/dev/null 2>&1; then
  occ=$(ss -H -tlnp "sport = :$NEW_PORT" 2>/dev/null || true)
  if [ -n "$occ" ] && ! printf '%s\n' "$occ" | awk '/sshd|systemd/{ok=1} END{exit !ok}'; then exit 43; fi
fi
mkdir -p "$BAK/conf.d" && cp -p /etc/ssh/sshd_config "$BAK/sshd_config" || exit 44
HAD_GSSH_DROPIN=0
[ -f /etc/ssh/sshd_config.d/00-gravityssh.conf ] && { HAD_GSSH_DROPIN=1; cp -p /etc/ssh/sshd_config.d/00-gravityssh.conf "$BAK/conf.d/00-gravityssh.conf" || exit 44; }
SOCK_UNIT=""; HAD_SOCK_DROPIN=0; ADDED_UFW=0; ADDED_FWD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  for u in ssh.socket sshd.socket; do
    if systemctl is-active --quiet "$u" 2>/dev/null || systemctl is-enabled --quiet "$u" 2>/dev/null; then SOCK_UNIT="$u"; break; fi
  done
fi
[ -n "$SOCK_UNIT" ] && [ -f "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" ] && { HAD_SOCK_DROPIN=1; cp -p "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" "$BAK/zz-gravityssh-port.conf" || exit 44; }
save_meta() { printf 'HAD_GSSH_DROPIN=%s\nSOCK_UNIT=%s\nHAD_SOCK_DROPIN=%s\nADDED_UFW=%s\nADDED_FWD=%s\nNEW_PORT=%s\n' "$HAD_GSSH_DROPIN" "$SOCK_UNIT" "$HAD_SOCK_DROPIN" "$ADDED_UFW" "$ADDED_FWD" "$NEW_PORT" > "$BAK/meta"; }
save_meta
[ -d /run ] && mkdir -p /run/sshd && chmod 0755 /run/sshd 2>/dev/null || true
HAS_CRA=0; "$SSHD_BIN" -t -f /etc/ssh/sshd_config -o ChallengeResponseAuthentication=no >/dev/null 2>&1 && HAS_CRA=1
IS_ROOT=0; [ "$TARGET_USER" = "root" ] && IS_ROOT=1
HAS_PORT=0; [ "$NEW_PORT" -gt 0 ] && HAS_PORT=1
PREV_PORTS=""
if [ "$HAS_PORT" != "1" ]; then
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
fi
BLK_AUTH=$(printf 'PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no')
[ "$HAS_CRA" = "1" ] && BLK_AUTH=$(printf '%s\nChallengeResponseAuthentication no' "$BLK_AUTH")
[ "$IS_ROOT" = "1" ] && BLK_AUTH=$(printf '%s\nPermitRootLogin prohibit-password' "$BLK_AUTH")
BLK_MAIN_BODY="$BLK_AUTH"
if [ "$HAS_PORT" = "1" ]; then
  BLK_MAIN_BODY=$(printf '%s\nPort %s' "$BLK_MAIN_BODY" "$NEW_PORT")
elif [ -n "$PREV_PORTS" ]; then
  for pp in $PREV_PORTS; do
    BLK_MAIN_BODY=$(printf '%s\nPort %s' "$BLK_MAIN_BODY" "$pp")
  done
fi
BLK_AUTH=$(printf '# BEGIN GravitySSH Hardening\n%s\n# END GravitySSH Hardening' "$BLK_AUTH")
BLK_MAIN=$(printf '# BEGIN GravitySSH Hardening\n%s\n# END GravitySSH Hardening' "$BLK_MAIN_BODY")
filter_cfg() {
  awk -v ir="$IS_ROOT" -v hp="$HAS_PORT" 'BEGIN{b=0} /^# BEGIN GravitySSH Hardening[ \t\r]*$/{b=1;next} /^# END GravitySSH Hardening[ \t\r]*$/{b=0;next} b{next} {s=$0; sub(/^[ \t]+/,"",s); split(s,t,/[ \t=]+/); k=tolower(t[1]); if(k=="pubkeyauthentication"||k=="passwordauthentication"||k=="kbdinteractiveauthentication"||k=="challengeresponseauthentication"||(ir=="1"&&k=="permitrootlogin")||(hp=="1"&&k=="port")){print "# [gssh-prev] "$0; next} print $0}' "$1"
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
  printf '%s\n' "$eff" | awk 'tolower($1)=="passwordauthentication"&&tolower($2)=="no"{p=1} tolower($1)=="pubkeyauthentication"&&tolower($2)=="yes"{k=1} END{exit !(p&&k)}' || { rollback_from_bak; exit 46; }
  if [ "$HAS_PORT" = "1" ]; then
    printf '%s\n' "$eff" | awk -v p="$NEW_PORT" 'tolower($1)=="port"&&$2==p{ok=1} END{exit !ok}' || { rollback_from_bak; exit 46; }
  elif [ -n "$PREV_PORTS" ]; then
    for pp in $PREV_PORTS; do
      printf '%s\n' "$eff" | awk -v p="$pp" 'tolower($1)=="port"&&$2==p{ok=1} END{exit !ok}' || { rollback_from_bak; exit 46; }
    done
  fi
}
if [ "$NEW_PORT" -gt 0 ]; then
  if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active'; then
    LC_ALL=C ufw status 2>/dev/null | grep -Eq "(^|[[:space:]])${NEW_PORT}(/tcp)?([[:space:]]|$)" || { ufw allow "${NEW_PORT}/tcp" >/dev/null 2>&1 && ADDED_UFW=1; }
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --query-port="${NEW_PORT}/tcp" >/dev/null 2>&1 || { firewall-cmd --add-port="${NEW_PORT}/tcp" >/dev/null 2>&1 && firewall-cmd --permanent --add-port="${NEW_PORT}/tcp" >/dev/null 2>&1 && ADDED_FWD=1; }
  fi
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] && command -v semanage >/dev/null 2>&1; then
    semanage port -a -t ssh_port_t -p tcp "$NEW_PORT" >/dev/null 2>&1 || semanage port -m -t ssh_port_t -p tcp "$NEW_PORT" >/dev/null 2>&1 || true
  fi
  save_meta
  if [ -n "$SOCK_UNIT" ]; then
    mkdir -p "/etc/systemd/system/${SOCK_UNIT}.d"
    printf '[Socket]\nListenStream=\nListenStream=%s\n' "$NEW_PORT" > "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf"
    chmod 0644 "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf"
  fi
fi
restart_or_reload_sshd "$SOCK_UNIT" "$NEW_PORT" || { rollback_from_bak; exit 47; }
`
}

func buildSSHDRollbackScript() string {
	return "exec </dev/null\nPATH=\"/usr/local/sbin:/usr/sbin:/sbin:$PATH\"; export PATH\nTOKEN=\"$1\"; NEW_PORT=\"$2\"\nBAK=\"/etc/ssh/.gravityssh-bak.${TOKEN}\"\n" + sshdCommonHelpers + "rollback_from_bak\n"
}

func buildSSHDCleanupScript() string {
	return "exec </dev/null\nrm -rf -- \"/etc/ssh/.gravityssh-bak.$1\" 2>/dev/null || true\n"
}
