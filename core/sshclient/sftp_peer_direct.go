package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	directXferKeySplitMarker = "---GSSH-SPLIT---"
	directXferProgressPoll   = 500 * time.Millisecond
	directXferMaxPollFiles   = 16
	directXferKeyTimeout     = 12 * time.Second
	directXferCleanupTimeout = 10 * time.Second
)

type ephemeralTransferKey struct {
	privPEM       []byte
	pubAuthorized string
	tag           string
}

func generateEphemeralTransferKey() (*ephemeralTransferKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, err
	}
	privPEM := pem.EncodeToMemory(block)
	if len(privPEM) == 0 {
		return nil, errors.New("生成临时私钥失败")
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	return &ephemeralTransferKey{
		privPEM:       privPEM,
		pubAuthorized: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		tag:           "1001ssh-xfer-" + hex.EncodeToString(rnd[:]),
	}, nil
}

func shellQuotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func hasControlLineChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func buildTarPackArgs(cleanSrcPaths []string) (string, error) {
	if len(cleanSrcPaths) == 0 {
		return "", errors.New("源路径为空")
	}
	var parts []string
	lastDir := ""
	hasDir := false
	for _, raw := range cleanSrcPaths {
		if hasControlLineChars(raw) {
			return "", errors.New("源路径包含非法字符")
		}
		cp := path.Clean(strings.TrimSpace(raw))
		if cp == "" || cp == "." || cp == "/" || !strings.HasPrefix(cp, "/") {
			return "", fmt.Errorf("不支持直连传输路径: %s", raw)
		}
		dir := path.Dir(cp)
		base := path.Base(cp)
		if !hasDir || dir != lastDir {
			parts = append(parts, "-C", shellQuotePOSIX(dir))
			lastDir = dir
			hasDir = true
		}
		parts = append(parts, shellQuotePOSIX("./"+base))
	}
	return strings.Join(parts, " "), nil
}

func formatAuthorizedKeysLine(forcedCmd string, key *ephemeralTransferKey) (string, error) {
	if key == nil || key.pubAuthorized == "" || key.tag == "" {
		return "", errors.New("临时公钥为空")
	}
	if hasControlLineChars(forcedCmd) || hasControlLineChars(key.pubAuthorized) || hasControlLineChars(key.tag) {
		return "", errors.New("authorized_keys 字段包含非法字符")
	}
	escaped := strings.ReplaceAll(forcedCmd, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return fmt.Sprintf(
		"no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty,command=\"%s\" %s %s\n",
		escaped,
		key.pubAuthorized,
		key.tag,
	), nil
}

func formatKnownHostsLine(host string, port int, hostKey ssh.PublicKey) string {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if hostKey == nil || h == "" || hasControlLineChars(h) {
		return ""
	}
	p := defaultPort(port)
	token := h
	if p != 22 {
		token = fmt.Sprintf("[%s]:%d", h, p)
	}
	keyText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostKey)))
	if keyText == "" || hasControlLineChars(keyText) {
		return ""
	}
	return token + " " + keyText + "\n"
}

func sshHostKeyOpts(hasKnownHosts bool) string {
	if hasKnownHosts {
		return `-o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KH"`
	}
	return `-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null`
}

func buildDirectStdinPayload(key *ephemeralTransferKey, knownHostsLine string) []byte {
	var b strings.Builder
	b.Write(key.privPEM)
	if len(key.privPEM) > 0 && key.privPEM[len(key.privPEM)-1] != '\n' {
		b.WriteByte('\n')
	}
	b.WriteString(directXferKeySplitMarker)
	b.WriteByte('\n')
	if knownHostsLine != "" {
		b.WriteString(knownHostsLine)
		if knownHostsLine[len(knownHostsLine)-1] != '\n' {
			b.WriteByte('\n')
		}
	}
	return []byte(b.String())
}

func buildDirectPushScript(tarArgs string, dst peerTargetMeta, hasKnownHosts bool) string {
	host := strings.Trim(strings.TrimSpace(dst.host), "[]")
	target := shellQuotePOSIX(dst.username + "@" + host)
	return fmt.Sprintf(`command -v ssh >/dev/null 2>&1 && command -v tar >/dev/null 2>&1 || exit 127
umask 077
TD="$(mktemp -d /tmp/.gssh-xfer-XXXXXX)" || exit 1
trap 'rm -rf "$TD"' EXIT HUP INT TERM
K="$TD/id"
KH="$TD/kh"
TF="$TD/tar.rc"
: > "$K"
: > "$KH"
OUT="$K"
while IFS= read -r line || [ -n "$line" ]; do
  if [ "$line" = "%s" ]; then
    OUT="$KH"
    continue
  fi
  printf '%%s\n' "$line" >> "$OUT"
done
chmod 600 "$K" "$KH" || exit 1
(tar -cpf - %s; echo $? > "$TF") | ssh -i "$K" -p %d -o BatchMode=yes -o ConnectTimeout=6 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o IdentitiesOnly=yes %s -- %s xfer
rc=$?
trc="$(cat "$TF" 2>/dev/null || echo 1)"
if [ "$rc" -ne 0 ]; then exit "$rc"; fi
if [ "$trc" -ne 0 ]; then exit "$trc"; fi
`, directXferKeySplitMarker, tarArgs, defaultPort(dst.port), sshHostKeyOpts(hasKnownHosts), target)
}

func buildDirectPullScript(dstDir string, src peerTargetMeta, hasKnownHosts bool) string {
	host := strings.Trim(strings.TrimSpace(src.host), "[]")
	target := shellQuotePOSIX(src.username + "@" + host)
	return fmt.Sprintf(`command -v ssh >/dev/null 2>&1 && command -v tar >/dev/null 2>&1 || exit 127
umask 077
TD="$(mktemp -d /tmp/.gssh-xfer-XXXXXX)" || exit 1
trap 'rm -rf "$TD"' EXIT HUP INT TERM
K="$TD/id"
KH="$TD/kh"
SF="$TD/ssh.rc"
: > "$K"
: > "$KH"
OUT="$K"
while IFS= read -r line || [ -n "$line" ]; do
  if [ "$line" = "%s" ]; then
    OUT="$KH"
    continue
  fi
  printf '%%s\n' "$line" >> "$OUT"
done
chmod 600 "$K" "$KH" || exit 1
(ssh -n -i "$K" -p %d -o BatchMode=yes -o ConnectTimeout=6 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o IdentitiesOnly=yes %s -- %s xfer; echo $? > "$SF") | tar -xpof - -C %s
trc=$?
src="$(cat "$SF" 2>/dev/null || echo 1)"
if [ "$trc" -ne 0 ]; then exit "$trc"; fi
if [ "$src" -ne 0 ]; then exit "$src"; fi
`, directXferKeySplitMarker, defaultPort(src.port), sshHostKeyOpts(hasKnownHosts), target, shellQuotePOSIX(dstDir))
}

func installEphemeralAuthorizedKey(ctx context.Context, cli *ssh.Client, line string) error {
	script := `umask 077
mkdir -p "$HOME/.ssh" || exit 1
chmod 700 "$HOME/.ssh" || exit 1
AK="$HOME/.ssh/authorized_keys"
touch "$AK" || exit 1
chmod 600 "$AK" || exit 1
if [ -s "$AK" ] && [ -n "$(tail -c 1 "$AK")" ]; then printf '\n' >> "$AK"; fi
cat >> "$AK" || exit 1`
	out, err := runSSHExecWithStdin(ctx, cli, script, []byte(line), directXferKeyTimeout, true)
	if err != nil {
		return formatExecError("写入临时密钥失败", out, err, 200)
	}
	return nil
}

func removeEphemeralAuthorizedKey(cli *ssh.Client, tag string) {
	if cli == nil || tag == "" || hasControlLineChars(tag) {
		return
	}
	script := fmt.Sprintf(`umask 077
AK="$HOME/.ssh/authorized_keys"
[ -f "$AK" ] || exit 0
TMP="$(mktemp "$HOME/.ssh/.ak-tmp-XXXXXX")" || exit 1
trap 'rm -f "$TMP"' EXIT HUP INT TERM
if grep -vF -- %s "$AK" > "$TMP"; then
  :
else
  rc=$?
  if [ "$rc" -ne 1 ]; then exit "$rc"; fi
fi
chmod 600 "$TMP" || exit 1
mv -f "$TMP" "$AK" || exit 1`, shellQuotePOSIX(tag))
	_, _ = runSSHExec(context.Background(), cli, script, directXferCleanupTimeout, true)
}

func canAttemptDirectPeerTransfer(srcMeta, dstMeta peerTargetMeta, plan []peerWorkItem) bool {
	if srcMeta.sshClient == nil || dstMeta.sshClient == nil {
		return false
	}
	if strings.TrimSpace(srcMeta.host) == "" || strings.TrimSpace(dstMeta.host) == "" {
		return false
	}
	if strings.TrimSpace(srcMeta.username) == "" || strings.TrimSpace(dstMeta.username) == "" {
		return false
	}
	if hasControlLineChars(srcMeta.host) || hasControlLineChars(dstMeta.host) ||
		hasControlLineChars(srcMeta.username) || hasControlLineChars(dstMeta.username) {
		return false
	}
	return len(plan) > 0
}

func startDirectProgressPoller(
	ctx context.Context,
	dstSC *sftp.Client,
	plan []peerWorkItem,
	totalBytes int64,
	doneBytes *atomic.Int64,
	tracker *progressTracker,
) func() {
	if dstSC == nil || totalBytes <= 0 {
		return func() {}
	}
	var pollPaths []string
	for _, item := range plan {
		if item.isDir {
			continue
		}
		pollPaths = append(pollPaths, item.dstPath)
		if len(pollPaths) >= directXferMaxPollFiles {
			break
		}
	}
	if len(pollPaths) == 0 {
		return func() {}
	}
	stopCh := make(chan struct{})
	go func() {
		ticker := time.NewTicker(directXferProgressPoll)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				var sum int64
				for _, p := range pollPaths {
					if st, err := dstSC.Lstat(p); err == nil && st.Mode().IsRegular() {
						sum += st.Size()
					}
				}
				if sum > totalBytes {
					sum = totalBytes
				}
				for {
					cur := doneBytes.Load()
					if sum <= cur || doneBytes.CompareAndSwap(cur, sum) {
						break
					}
				}
				tracker.emitPeriodicPeer(doneBytes)
			}
		}
	}()
	return func() {
		close(stopCh)
	}
}

func resolvePeerCandidateIPs(ctx context.Context, meta peerTargetMeta) []netip.Addr {
	const maxIPs = 4
	seen := make(map[netip.Addr]bool, maxIPs)
	out := make([]netip.Addr, 0, maxIPs)
	add := func(addr netip.Addr) {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || seen[addr] || len(out) >= maxIPs {
			return
		}
		seen[addr] = true
		out = append(out, addr)
	}

	h := strings.Trim(strings.TrimSpace(meta.host), "[]")
	isLiteral := false
	if h != "" {
		if a, err := netip.ParseAddr(h); err == nil {
			isLiteral = true
			add(a)
		}
	}
	if meta.sshClient != nil {
		if raddr := meta.sshClient.RemoteAddr(); raddr != nil {
			if tcpAddr, ok := raddr.(*net.TCPAddr); ok && tcpAddr != nil {
				if a, ok := netip.AddrFromSlice(tcpAddr.IP); ok {
					add(a)
				}
			} else if hostPart, _, err := net.SplitHostPort(raddr.String()); err == nil {
				if a, err := netip.ParseAddr(strings.Trim(hostPart, "[]")); err == nil {
					add(a)
				}
			}
		}
	}
	if !isLiteral && h != "" && len(out) < maxIPs {
		lookupCtx := ctx
		if lookupCtx == nil {
			lookupCtx = context.Background()
		}
		lCtx, cancel := context.WithTimeout(lookupCtx, 3*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(lCtx, "ip", h)
		cancel()
		if err == nil {
			for _, a := range addrs {
				add(a)
			}
		}
	}
	return out
}

func buildTempSetipAllowScript(peerIPs []netip.Addr, targetPort int, tag string) (string, bool) {
	if len(peerIPs) == 0 || tag == "" || hasControlLineChars(tag) || strings.ContainsAny(tag, `"\\'`) {
		return "", false
	}
	port := defaultPort(targetPort)
	if port <= 0 || port > 65535 {
		return "", false
	}
	var rules strings.Builder
	for _, ip := range peerIPs {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if ip.Is4() {
			fmt.Fprintf(&rules, "insert rule inet setip_geoip geoip_filter ip saddr %s tcp dport %d accept comment \"%s\"\n", ip.String(), port, tag)
		} else if ip.Is6() {
			fmt.Fprintf(&rules, "insert rule inet setip_geoip geoip_filter ip6 saddr %s tcp dport %d accept comment \"%s\"\n", ip.String(), port, tag)
		}
	}
	if rules.Len() == 0 {
		return "", false
	}
	return fmt.Sprintf(`command -v nft >/dev/null 2>&1 || exit 0
NFT="nft"
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then NFT="sudo -n nft"; else exit 0; fi
fi
$NFT list chain inet setip_geoip geoip_filter >/dev/null 2>&1 || exit 0
$NFT -f - <<'EOF'
%sEOF`, rules.String()), true
}

func buildTempSetipRemoveScript(tag string) (string, bool) {
	if tag == "" || hasControlLineChars(tag) || strings.ContainsAny(tag, `"\\'`) {
		return "", false
	}
	return fmt.Sprintf(`command -v nft >/dev/null 2>&1 || exit 0
NFT="nft"
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then NFT="sudo -n nft"; else exit 0; fi
fi
$NFT -a list chain inet setip_geoip geoip_filter 2>/dev/null | awk -v tag='"%s"' 'index($0, tag) > 0 { for (i = 1; i <= NF; i++) if ($i == "handle") print $(i+1) }' | while read -r h; do
  [ -n "$h" ] && $NFT delete rule inet setip_geoip geoip_filter handle "$h" 2>/dev/null || true
done`, tag), true
}

func withTempSetipAllow(ctx context.Context, targetMeta, peerMeta peerTargetMeta, tag string) func() {
	if targetMeta.sshClient == nil {
		return func() {}
	}
	peerIPs := resolvePeerCandidateIPs(ctx, peerMeta)
	script, ok := buildTempSetipAllowScript(peerIPs, targetMeta.port, tag)
	if !ok {
		return func() {}
	}
	if _, err := runSSHExec(ctx, targetMeta.sshClient, script, directXferKeyTimeout, true); err != nil {
		return func() {}
	}
	rmScript, ok := buildTempSetipRemoveScript(tag)
	if !ok {
		return func() {}
	}
	return func() {
		_, _ = runSSHExec(context.Background(), targetMeta.sshClient, rmScript, directXferCleanupTimeout, true)
	}
}

func tryDirectPeerPush(
	ctx context.Context,
	srcMeta, dstMeta peerTargetMeta,
	tarArgs, dstDir string,
) error {
	key, err := generateEphemeralTransferKey()
	if err != nil {
		return err
	}
	forcedCmd := fmt.Sprintf("tar -xpof - -C %s", shellQuotePOSIX(dstDir))
	akLine, err := formatAuthorizedKeysLine(forcedCmd, key)
	if err != nil {
		return err
	}
	if err := installEphemeralAuthorizedKey(ctx, dstMeta.sshClient, akLine); err != nil {
		return err
	}
	defer removeEphemeralAuthorizedKey(dstMeta.sshClient, key.tag)

	cleanupSetip := withTempSetipAllow(ctx, dstMeta, srcMeta, key.tag)
	defer cleanupSetip()

	khLine := formatKnownHostsLine(dstMeta.host, dstMeta.port, dstMeta.hostKey)
	script := buildDirectPushScript(tarArgs, dstMeta, khLine != "")
	payload := buildDirectStdinPayload(key, khLine)
	out, err := runSSHExecWithStdin(ctx, srcMeta.sshClient, script, payload, 0, true)
	if err != nil {
		return formatExecError("push 失败", out, err, 200)
	}
	return nil
}

func tryDirectPeerPull(
	ctx context.Context,
	srcMeta, dstMeta peerTargetMeta,
	tarArgs, dstDir string,
) error {
	key, err := generateEphemeralTransferKey()
	if err != nil {
		return err
	}
	forcedCmd := fmt.Sprintf("tar -cpf - %s", tarArgs)
	akLine, err := formatAuthorizedKeysLine(forcedCmd, key)
	if err != nil {
		return err
	}
	if err := installEphemeralAuthorizedKey(ctx, srcMeta.sshClient, akLine); err != nil {
		return err
	}
	defer removeEphemeralAuthorizedKey(srcMeta.sshClient, key.tag)

	cleanupSetip := withTempSetipAllow(ctx, srcMeta, dstMeta, key.tag)
	defer cleanupSetip()

	khLine := formatKnownHostsLine(srcMeta.host, srcMeta.port, srcMeta.hostKey)
	script := buildDirectPullScript(dstDir, srcMeta, khLine != "")
	payload := buildDirectStdinPayload(key, khLine)
	out, err := runSSHExecWithStdin(ctx, dstMeta.sshClient, script, payload, 0, true)
	if err != nil {
		return formatExecError("pull 失败", out, err, 200)
	}
	return nil
}

func tryDirectPeerTransfer(
	ctx context.Context,
	srcMeta, dstMeta peerTargetMeta,
	dstSC *sftp.Client,
	cleanSrcPaths []string,
	dstDir string,
	plan []peerWorkItem,
	totalBytes int64,
	doneBytes *atomic.Int64,
	tracker *progressTracker,
) (string, error) {
	if hasControlLineChars(dstDir) {
		return "", errors.New("目标目录包含非法字符")
	}
	tarArgs, err := buildTarPackArgs(cleanSrcPaths)
	if err != nil {
		return "", err
	}
	stopPoll := startDirectProgressPoller(ctx, dstSC, plan, totalBytes, doneBytes, tracker)
	defer stopPoll()

	pushErr := tryDirectPeerPush(ctx, srcMeta, dstMeta, tarArgs, dstDir)
	if pushErr == nil {
		return "direct_push", nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}

	pullErr := tryDirectPeerPull(ctx, srcMeta, dstMeta, tarArgs, dstDir)
	if pullErr == nil {
		return "direct_pull", nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return "", fmt.Errorf("push=%v; pull=%v", pushErr, pullErr)
}
