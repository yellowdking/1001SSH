package sshclient

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// removeExactPatternFromFile drops one literal host pattern (e.g. a hashed |1|salt|hash token)
// from every known_hosts line, removing lines left without patterns. Caller holds knownHostsMu.
func removeExactPatternFromFile(filePath, token string) (int, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	eol := "\n"
	if bytes.Contains(raw, []byte("\r\n")) {
		eol = "\r\n"
	}
	txt := strings.ReplaceAll(string(raw), "\r\n", "\n")
	tailNL := strings.HasSuffix(txt, "\n")
	if txt = strings.TrimSuffix(txt, "\n"); txt == "" {
		return 0, nil
	}
	removed := 0
	var keptLines []string
	for _, line := range strings.Split(txt, "\n") {
		s, e, ok := findHostFieldSpan(line)
		if !ok {
			keptLines = append(keptLines, line)
			continue
		}
		var kept []string
		hit := false
		for _, pat := range strings.Split(line[s:e], ",") {
			if strings.TrimSpace(pat) == token {
				hit = true
			} else {
				kept = append(kept, pat)
			}
		}
		if !hit {
			keptLines = append(keptLines, line)
		} else if removed++; len(kept) > 0 {
			keptLines = append(keptLines, line[:s]+strings.Join(kept, ",")+line[e:])
		}
	}
	if removed == 0 {
		return 0, nil
	}
	out := strings.Join(keptLines, eol)
	if len(keptLines) > 0 && tailNL {
		out += eol
	}
	return removed, atomicWriteFile(filePath, []byte(out), 0o600)
}

// DeleteKnownHostByKey removes a single known_hosts entry identified by SSHCacheEntry.HostPort
// ("host:port", "[host]:port", bare host or a hashed |1|...| token). Missing entries are not an error.
func (m *Manager) DeleteKnownHostByKey(hostPort string) error {
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return errors.New("请输入要清理的主机地址或 IP")
	}
	p := m.knownHostsPath()
	if p == "" {
		return nil
	}
	if strings.HasPrefix(hp, "|") {
		knownHostsMu.Lock()
		defer knownHostsMu.Unlock()
		if _, err := removeExactPatternFromFile(p, hp); err != nil {
			return fmt.Errorf("清理 known_hosts 失败: %w", err)
		}
		_, _ = removeExactPatternFromFile(p+".old", hp)
		return nil
	}
	host, port := hp, 0
	if strings.HasPrefix(hp, "[") || strings.Count(hp, ":") == 1 {
		if h, ps, err := net.SplitHostPort(hp); err == nil {
			host = h
			if n, nErr := strconv.Atoi(ps); nErr == nil {
				port = n
			}
		}
	}
	if _, err := ClearKnownHostsHost(p, host, port); err != nil {
		return err
	}
	m.clearSessionCaches(host)
	return nil
}
