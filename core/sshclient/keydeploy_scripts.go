package sshclient

import "strings"

const sshClearOldKeysScript = `umask 077
tok="$1"
pub="$2"
[ -n "$tok" ] && [ -n "$pub" ] || exit 1
h=$(cd ~ && pwd -P 2>/dev/null || printf '%s' "$HOME")
[ -n "$h" ] && [ "$h" != "/" ] && chmod go-w -- "$h" 2>/dev/null || true
d=~/.ssh
ak="$d/authorized_keys"
ak2="$d/authorized_keys2"
bak="$d/.authorized_keys.gssh.bak.$tok"
bak2="$d/.authorized_keys2.gssh.bak.$tok"
mkdir -p -- "$d" && chmod 700 -- "$d" || exit 1
lockdir=""
if command -v flock >/dev/null 2>&1; then
  exec 9>"$d/.authorized_keys.gssh.lock"
  i=0
  while ! flock -n 9 2>/dev/null; do
    [ "$i" -ge 100 ] && { echo "无法获取写锁" >&2; exit 1; }
    if sleep 0.1 2>/dev/null; then i=$((i + 1)); else i=$((i + 10)); fi
  done
else
  lockdir="$d/.authorized_keys.gssh.lockdir"
  i=0
  while ! mkdir -- "$lockdir" 2>/dev/null; do
    [ "$i" -ge 100 ] && { echo "无法获取写锁" >&2; exit 1; }
    if sleep 0.1 2>/dev/null; then i=$((i + 1)); else i=$((i + 10)); fi
  done
fi
tmp="$d/.authorized_keys.gssh.prune.$$"
trap 'rm -f -- "$tmp"; [ -n "$lockdir" ] && rmdir -- "$lockdir" 2>/dev/null || true' EXIT INT TERM HUP
rm -f -- "$bak" "$bak2" 2>/dev/null || true
if [ -f "$ak" ]; then
  (cp -p -- "$ak" "$bak" || cp -- "$ak" "$bak") && chmod 600 -- "$bak" || exit 1
fi
if [ -e "$ak2" ] || [ -L "$ak2" ]; then
  mv -f -- "$ak2" "$bak2" || { rm -f -- "$bak" 2>/dev/null || true; exit 1; }
fi
if ! { printf '%s\n' "$pub" > "$tmp" && chmod 600 -- "$tmp" && mv -f -- "$tmp" "$ak"; }; then
  [ -f "$bak" ] && mv -f -- "$bak" "$ak" 2>/dev/null || true
  if [ -e "$bak2" ] || [ -L "$bak2" ]; then mv -f -- "$bak2" "$ak2" 2>/dev/null || true; fi
  command -v restorecon >/dev/null 2>&1 && restorecon -Rv -- "$d" >/dev/null 2>&1 || true
  exit 1
fi
command -v restorecon >/dev/null 2>&1 && restorecon -Rv -- "$d" >/dev/null 2>&1 || true`

const sshRestoreOldKeysScript = `umask 077
# gssh-restore-old-keys
tok="$1"
[ -n "$tok" ] || exit 1
d=~/.ssh
[ -d "$d" ] || exit 0
ak="$d/authorized_keys"
ak2="$d/authorized_keys2"
bak="$d/.authorized_keys.gssh.bak.$tok"
bak2="$d/.authorized_keys2.gssh.bak.$tok"
lockdir=""
if command -v flock >/dev/null 2>&1; then
  exec 9>"$d/.authorized_keys.gssh.lock"
  i=0
  while ! flock -n 9 2>/dev/null; do
    [ "$i" -ge 100 ] && break
    if sleep 0.1 2>/dev/null; then i=$((i + 1)); else i=$((i + 10)); fi
  done
else
  lockdir="$d/.authorized_keys.gssh.lockdir"
  i=0
  while ! mkdir -- "$lockdir" 2>/dev/null; do
    [ "$i" -ge 100 ] && break
    if sleep 0.1 2>/dev/null; then i=$((i + 1)); else i=$((i + 10)); fi
  done
fi
trap '[ -n "$lockdir" ] && rmdir -- "$lockdir" 2>/dev/null || true' EXIT INT TERM HUP
rc=0
if [ -f "$bak" ]; then
  chmod 600 -- "$bak" 2>/dev/null || true
  mv -f -- "$bak" "$ak" || cp -f -- "$bak" "$ak" || rc=1
  chmod 600 -- "$ak" 2>/dev/null || true
  [ "$rc" -eq 0 ] && rm -f -- "$bak" 2>/dev/null || true
fi
if [ -e "$bak2" ] || [ -L "$bak2" ]; then
  mv -f -- "$bak2" "$ak2" || cp -f -- "$bak2" "$ak2" || rc=1
fi
command -v restorecon >/dev/null 2>&1 && restorecon -Rv -- "$d" >/dev/null 2>&1 || true
exit "$rc"`

const sshCleanupOldKeysBackupScript = `exec </dev/null
d=~/.ssh
rm -f -- "$d/.authorized_keys.gssh.bak.$1" "$d/.authorized_keys2.gssh.bak.$1" 2>/dev/null || true`

const sshHardeningCleanupScript = `exec </dev/null
rm -rf -- "/etc/ssh/.gravityssh-bak.$1" 2>/dev/null || true`

const sshHardeningRollbackScript = `exec </dev/null
umask 077
PATH="/usr/local/sbin:/usr/sbin:/sbin:${PATH:-/usr/bin:/bin}"; export PATH
BAK="/etc/ssh/.gravityssh-bak.$1"
[ -d "$BAK" ] || exit 0
HAD_GSSH_DROPIN=0; SOCK_UNIT=""; HAD_SOCK_DROPIN=0; ADDED_UFW=0; ADDED_FWD=0; SAVED_PORT=0
if [ -f "$BAK/meta" ]; then
  while IFS='=' read -r k v; do
    case "$k" in
      HAD_GSSH_DROPIN) HAD_GSSH_DROPIN="$v" ;;
      SOCK_UNIT) SOCK_UNIT="$v" ;;
      HAD_SOCK_DROPIN) HAD_SOCK_DROPIN="$v" ;;
      ADDED_UFW) ADDED_UFW="$v" ;;
      ADDED_FWD) ADDED_FWD="$v" ;;
      NEW_PORT) SAVED_PORT="$v" ;;
    esac
  done < "$BAK/meta"
fi
if [ -f "$BAK/sshd_config" ]; then
  rtmp="/etc/ssh/.sshd_config.gssh.rb.$$"
  (cp -p -- "$BAK/sshd_config" "$rtmp" || cp -- "$BAK/sshd_config" "$rtmp") && mv -f -- "$rtmp" /etc/ssh/sshd_config
  command -v restorecon >/dev/null 2>&1 && restorecon -F /etc/ssh/sshd_config >/dev/null 2>&1 || true
fi
if [ -d "$BAK/conf.d" ]; then
  for bf in "$BAK/conf.d"/*; do
    [ -f "$bf" ] || continue
    bn="$(basename "$bf")"
    rtmp="/etc/ssh/sshd_config.d/.gssh.rb.${bn}.$$"
    (cp -p -- "$bf" "$rtmp" || cp -- "$bf" "$rtmp") && mv -f -- "$rtmp" "/etc/ssh/sshd_config.d/$bn"
  done
fi
if [ "$HAD_GSSH_DROPIN" = "1" ] && [ -f "$BAK/00-gravityssh.conf" ]; then
  (cp -p -- "$BAK/00-gravityssh.conf" /etc/ssh/sshd_config.d/00-gravityssh.conf || cp -- "$BAK/00-gravityssh.conf" /etc/ssh/sshd_config.d/00-gravityssh.conf)
else
  rm -f -- /etc/ssh/sshd_config.d/00-gravityssh.conf 2>/dev/null || true
fi
if [ -n "$SOCK_UNIT" ]; then
  if [ "$HAD_SOCK_DROPIN" = "1" ] && [ -f "$BAK/zz-gravityssh-port.conf" ]; then
    mkdir -p -- "/etc/systemd/system/${SOCK_UNIT}.d"
    cp -f -- "$BAK/zz-gravityssh-port.conf" "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf"
  else
    rm -f -- "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" 2>/dev/null || true
  fi
fi
if [ "$ADDED_UFW" = "1" ] && [ "${SAVED_PORT:-0}" -gt 0 ] 2>/dev/null; then
  ufw delete allow "${SAVED_PORT}/tcp" >/dev/null 2>&1 || true
fi
if [ "$ADDED_FWD" = "1" ] && [ "${SAVED_PORT:-0}" -gt 0 ] 2>/dev/null; then
  firewall-cmd --remove-port="${SAVED_PORT}/tcp" >/dev/null 2>&1 || true
  firewall-cmd --permanent --remove-port="${SAVED_PORT}/tcp" >/dev/null 2>&1 || true
fi
if [ -n "$SOCK_UNIT" ] && command -v systemctl >/dev/null 2>&1; then
  SVC_UNIT="${SOCK_UNIT%.socket}.service"
  systemctl daemon-reload 2>/dev/null || true
  systemctl stop "$SVC_UNIT" 2>/dev/null || true
  systemctl restart "$SOCK_UNIT" 2>/dev/null || true
elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  for u in sshd.service ssh.service; do
    if systemctl is-active --quiet "$u" 2>/dev/null || systemctl is-enabled --quiet "$u" 2>/dev/null; then
      km="$(systemctl show -p KillMode --value "$u" 2>/dev/null || true)"
      if [ "$km" = "control-group" ] || [ "$km" = "mixed" ]; then
        systemctl reload "$u" 2>/dev/null || systemctl restart "$u" 2>/dev/null || true
      else
        systemctl restart "$u" 2>/dev/null || systemctl reload "$u" 2>/dev/null || true
      fi
      break
    fi
  done
else
  rc-service sshd restart >/dev/null 2>&1 || service sshd restart >/dev/null 2>&1 || service ssh restart >/dev/null 2>&1 || /etc/init.d/sshd restart >/dev/null 2>&1 || /etc/init.d/ssh restart >/dev/null 2>&1 || true
fi
rm -rf -- "$BAK" 2>/dev/null || true`

var sshHardeningApplyScript = `exec </dev/null
umask 077
PATH="/usr/local/sbin:/usr/sbin:/sbin:${PATH:-/usr/bin:/bin}"; export PATH
TOKEN="$1"; NEW_PORT="$2"; TARGET_USER="$3"; OLD_PORT="$4"
SSHD_BIN="$(command -v sshd 2>/dev/null || true)"
if [ -z "$SSHD_BIN" ]; then
  for p in /usr/sbin/sshd /sbin/sshd /usr/local/sbin/sshd; do [ -x "$p" ] && { SSHD_BIN="$p"; break; }; done
fi
[ -n "$SSHD_BIN" ] && [ -f /etc/ssh/sshd_config ] || exit 44
if [ "$NEW_PORT" -gt 0 ] && [ "$NEW_PORT" != "$OLD_PORT" ] && command -v ss >/dev/null 2>&1; then
  occ="$(ss -H -tlnp "sport = :$NEW_PORT" 2>/dev/null || true)"
  if [ -n "$occ" ]; then case "$occ" in *sshd*|*systemd*) ;; *) exit 43 ;; esac; fi
fi
BAK="/etc/ssh/.gravityssh-bak.${TOKEN}"
rm -rf -- "$BAK" 2>/dev/null || true
mkdir -p -- "$BAK/conf.d" || exit 1
(cp -p -- /etc/ssh/sshd_config "$BAK/sshd_config" || cp -- /etc/ssh/sshd_config "$BAK/sshd_config") || exit 1
HAD_GSSH_DROPIN=0
if [ -f /etc/ssh/sshd_config.d/00-gravityssh.conf ]; then
  HAD_GSSH_DROPIN=1
  (cp -p -- /etc/ssh/sshd_config.d/00-gravityssh.conf "$BAK/00-gravityssh.conf" || cp -- /etc/ssh/sshd_config.d/00-gravityssh.conf "$BAK/00-gravityssh.conf") || exit 1
fi
SOCK_UNIT=""; HAD_SOCK_DROPIN=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  for u in ssh.socket sshd.socket; do
    if systemctl is-active --quiet "$u" 2>/dev/null || systemctl is-enabled --quiet "$u" 2>/dev/null; then SOCK_UNIT="$u"; break; fi
  done
fi
if [ -n "$SOCK_UNIT" ] && [ -f "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" ]; then
  HAD_SOCK_DROPIN=1
  cp -f -- "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" "$BAK/zz-gravityssh-port.conf" || exit 1
fi
ADDED_UFW=0; ADDED_FWD=0
write_meta() {
  printf 'HAD_GSSH_DROPIN=%s\nSOCK_UNIT=%s\nHAD_SOCK_DROPIN=%s\nADDED_UFW=%s\nADDED_FWD=%s\nNEW_PORT=%s\n' \
    "$HAD_GSSH_DROPIN" "$SOCK_UNIT" "$HAD_SOCK_DROPIN" "$ADDED_UFW" "$ADDED_FWD" "$NEW_PORT" > "$BAK/meta"
}
rollback_now() { write_meta; sh -c "$RB_SCRIPT" _ "$TOKEN" >/dev/null 2>&1 || true; }
RB_SCRIPT='` + strings.ReplaceAll(sshHardeningRollbackScript, "'", `'\''`) + `'
[ -d /run ] && mkdir -p /run/sshd && chmod 0755 /run/sshd 2>/dev/null || true
HAS_CRA=0
"$SSHD_BIN" -t -f /etc/ssh/sshd_config -o ChallengeResponseAuthentication=no >/dev/null 2>&1 && HAS_CRA=1 || true
IS_ROOT=0; [ "$TARGET_USER" = "root" ] && IS_ROOT=1
SET_PORT=0; [ "$NEW_PORT" -gt 0 ] && SET_PORT=1
PREV_PORTS=""
if [ "$SET_PORT" != "1" ]; then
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
build_block() {
  with_port="$1"
  echo "# BEGIN GravitySSH Hardening"
  echo "PubkeyAuthentication yes"
  echo "PasswordAuthentication no"
  echo "KbdInteractiveAuthentication no"
  [ "$HAS_CRA" = "1" ] && echo "ChallengeResponseAuthentication no"
  [ "$IS_ROOT" = "1" ] && echo "PermitRootLogin prohibit-password"
  if [ "$with_port" = "1" ]; then
    if [ "$SET_PORT" = "1" ]; then
      echo "Port ${NEW_PORT}"
    elif [ -n "$PREV_PORTS" ]; then
      for pp in $PREV_PORTS; do
        echo "Port ${pp}"
      done
    fi
  fi
  echo "# END GravitySSH Hardening"
}
AWK_PROG='/^# BEGIN GravitySSH Hardening$/{skip=1;next} /^# END GravitySSH Hardening$/{skip=0;next} skip{next} {
  line=$0; sub(/^[[:space:]]+/,"",line)
  if(line==""||substr(line,1,1)=="#"){print $0;next}
  split(line,t,/[[:space:]=]+/); kw=tolower(t[1])
  if(kw=="pubkeyauthentication"||kw=="passwordauthentication"||kw=="kbdinteractiveauthentication"||kw=="challengeresponseauthentication"){print "# [gssh-prev] "$0;next}
  if(is_root=="1"&&kw=="permitrootlogin"){print "# [gssh-prev] "$0;next}
  if(set_port=="1"&&kw=="port"){print "# [gssh-prev] "$0;next}
  print $0
}'
tmpcfg="/etc/ssh/.sshd_config.gssh.tmp.$$"
(cp -p -- /etc/ssh/sshd_config "$tmpcfg" || cp -- /etc/ssh/sshd_config "$tmpcfg") || { rollback_now; exit 1; }
{ build_block 1; awk -v is_root="$IS_ROOT" -v set_port="$SET_PORT" "$AWK_PROG" /etc/ssh/sshd_config; } > "$tmpcfg" || { rm -f -- "$tmpcfg"; rollback_now; exit 1; }
mv -f -- "$tmpcfg" /etc/ssh/sshd_config || { rm -f -- "$tmpcfg"; rollback_now; exit 1; }
command -v restorecon >/dev/null 2>&1 && restorecon -F /etc/ssh/sshd_config >/dev/null 2>&1 || true
if [ -d /etc/ssh/sshd_config.d ]; then
  for cf in /etc/ssh/sshd_config.d/*.conf; do
    [ -f "$cf" ] || continue
    bn="$(basename "$cf")"
    [ "$bn" = "00-gravityssh.conf" ] && continue
    (cp -p -- "$cf" "$BAK/conf.d/$bn" || cp -- "$cf" "$BAK/conf.d/$bn") || { rollback_now; exit 1; }
    ctmp="/etc/ssh/sshd_config.d/.gssh.tmp.${bn}.$$"
    (cp -p -- "$cf" "$ctmp" || cp -- "$cf" "$ctmp") || { rollback_now; exit 1; }
    awk -v is_root="$IS_ROOT" -v set_port="$SET_PORT" "$AWK_PROG" "$cf" > "$ctmp" && mv -f -- "$ctmp" "$cf" || { rm -f -- "$ctmp"; rollback_now; exit 1; }
    command -v restorecon >/dev/null 2>&1 && restorecon -F "$cf" >/dev/null 2>&1 || true
  done
  if grep -qiE '^[[:space:]]*Include[[:space:]].*sshd_config\.d' /etc/ssh/sshd_config 2>/dev/null; then
    dtmp="/etc/ssh/sshd_config.d/.00-gravityssh.tmp.$$"
    build_block 0 > "$dtmp" && chmod 0644 "$dtmp" && mv -f -- "$dtmp" /etc/ssh/sshd_config.d/00-gravityssh.conf || { rm -f -- "$dtmp"; rollback_now; exit 1; }
    command -v restorecon >/dev/null 2>&1 && restorecon -F /etc/ssh/sshd_config.d/00-gravityssh.conf >/dev/null 2>&1 || true
  fi
fi
"$SSHD_BIN" -t >/dev/null 2>&1 || { rollback_now; exit 45; }
eff="$("$SSHD_BIN" -T -C "user=${TARGET_USER},host=localhost,addr=127.0.0.1" 2>/dev/null || true)"
if [ -n "$eff" ]; then
  printf '%s\n' "$eff" | grep -qiE '^passwordauthentication[[:space:]]+no$' || { rollback_now; exit 46; }
  printf '%s\n' "$eff" | grep -qiE '^pubkeyauthentication[[:space:]]+yes$' || { rollback_now; exit 46; }
  if [ "$SET_PORT" = "1" ]; then
    printf '%s\n' "$eff" | awk -v p="$NEW_PORT" 'tolower($1)=="port"&&$2==p{ok=1} END{exit !ok}' || { rollback_now; exit 46; }
  elif [ -n "$PREV_PORTS" ]; then
    for pp in $PREV_PORTS; do
      printf '%s\n' "$eff" | awk -v p="$pp" 'tolower($1)=="port"&&$2==p{ok=1} END{exit !ok}' || { rollback_now; exit 46; }
    done
  fi
fi
if [ "$NEW_PORT" -gt 0 ] && [ "$NEW_PORT" != "$OLD_PORT" ]; then
  if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active'; then
    if ! LC_ALL=C ufw status 2>/dev/null | grep -qE "^${NEW_PORT}(/tcp)?[[:space:]]+ALLOW"; then
      ufw allow "${NEW_PORT}/tcp" >/dev/null 2>&1 && ADDED_UFW=1 || true
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    if ! firewall-cmd --query-port="${NEW_PORT}/tcp" >/dev/null 2>&1; then
      firewall-cmd --add-port="${NEW_PORT}/tcp" >/dev/null 2>&1 || true
      firewall-cmd --permanent --add-port="${NEW_PORT}/tcp" >/dev/null 2>&1 || true
      ADDED_FWD=1
    fi
  fi
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ] && command -v semanage >/dev/null 2>&1; then
    semanage port -a -t ssh_port_t -p tcp "$NEW_PORT" >/dev/null 2>&1 || semanage port -m -t ssh_port_t -p tcp "$NEW_PORT" >/dev/null 2>&1 || true
  fi
fi
write_meta
if [ -n "$SOCK_UNIT" ]; then
  SVC_UNIT="${SOCK_UNIT%.socket}.service"
  if [ "$NEW_PORT" -gt 0 ]; then
    mkdir -p -- "/etc/systemd/system/${SOCK_UNIT}.d"
    printf '[Socket]\nListenStream=\nListenStream=%s\n' "$NEW_PORT" > "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" && chmod 0644 "/etc/systemd/system/${SOCK_UNIT}.d/zz-gravityssh-port.conf" || { rollback_now; exit 47; }
    systemctl daemon-reload && { systemctl stop "$SVC_UNIT" 2>/dev/null || true; systemctl restart "$SOCK_UNIT"; } || { rollback_now; exit 47; }
  else
    systemctl daemon-reload && { systemctl reload "$SVC_UNIT" 2>/dev/null || { systemctl stop "$SVC_UNIT" 2>/dev/null || true; systemctl restart "$SOCK_UNIT"; }; } || { rollback_now; exit 47; }
  fi
elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  SVC_UNIT=""
  for u in sshd.service ssh.service; do
    if systemctl is-active --quiet "$u" 2>/dev/null || systemctl is-enabled --quiet "$u" 2>/dev/null; then SVC_UNIT="$u"; break; fi
  done
  [ -n "$SVC_UNIT" ] || SVC_UNIT="sshd.service"
  km="$(systemctl show -p KillMode --value "$SVC_UNIT" 2>/dev/null || true)"
  if [ "$NEW_PORT" -eq 0 ] || [ "$km" = "control-group" ] || [ "$km" = "mixed" ]; then
    systemctl reload "$SVC_UNIT" || systemctl restart "$SVC_UNIT" || { rollback_now; exit 47; }
  else
    systemctl restart "$SVC_UNIT" || systemctl reload "$SVC_UNIT" || { rollback_now; exit 47; }
  fi
else
  rc-service sshd restart >/dev/null 2>&1 || service sshd restart >/dev/null 2>&1 || service ssh restart >/dev/null 2>&1 || /etc/init.d/sshd restart >/dev/null 2>&1 || /etc/init.d/ssh restart >/dev/null 2>&1 || rc-service sshd reload >/dev/null 2>&1 || service sshd reload >/dev/null 2>&1 || { rollback_now; exit 47; }
fi`
