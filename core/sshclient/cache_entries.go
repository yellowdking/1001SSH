package sshclient

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
)

func ParseKnownHostsEntries(khPath string) []SSHCacheEntry {
	out := []SSHCacheEntry{}
	if strings.TrimSpace(khPath) == "" {
		return out
	}
	knownHostsMu.Lock()
	raw, err := os.ReadFile(khPath)
	knownHostsMu.Unlock()
	if err != nil || len(raw) == 0 {
		return out
	}
	txt := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for idx, line := range strings.Split(txt, "\n") {
		s, e, ok := findHostFieldSpan(line)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "@") {
			if sp := strings.IndexFunc(trimmed, unicode.IsSpace); sp > 0 {
				marker := trimmed[:sp]
				if marker == "@revoked" || marker == "@cert-authority" {
					continue
				}
			}
		}
		keyPart := strings.TrimSpace(line[e:])
		if keyPart == "" {
			continue
		}
		var algo, fp string
		if parsedKey, _, _, _, pErr := ssh.ParseAuthorizedKey([]byte(keyPart)); pErr == nil {
			algo = parsedKey.Type()
			fp = ssh.FingerprintSHA256(parsedKey)
		} else {
			fields := strings.Fields(keyPart)
			if len(fields) > 0 {
				algo = fields[0]
			}
			if len(fields) > 1 {
				fp = fields[1]
				if len(fp) > 32 {
					fp = fp[:32]
				}
			}
		}
		for pIdx, rawPat := range strings.Split(line[s:e], ",") {
			pat := strings.TrimSpace(rawPat)
			if pat == "" || strings.HasPrefix(pat, "!") {
				continue
			}
			host := pat
			port := 22
			hostPort := pat
			if !strings.HasPrefix(pat, "|1|") {
				if (strings.HasPrefix(pat, "[") && strings.Contains(pat, "]:")) || strings.Count(pat, ":") == 1 {
					if ph, pp, spErr := net.SplitHostPort(pat); spErr == nil {
						host = strings.Trim(ph, "[]")
						if pNum, nErr := strconv.Atoi(pp); nErr == nil && pNum > 0 {
							port = pNum
						}
					}
				} else {
					host = strings.Trim(pat, "[]")
				}
				hostPort = fmt.Sprintf("%s:%d", host, port)
			}
			out = append(out, SSHCacheEntry{
				ID:          fmt.Sprintf("%d-%d-%s", idx, pIdx, hostPort),
				HostPort:    hostPort,
				Host:        host,
				Port:        port,
				KeyType:     algo,
				Algorithm:   algo,
				Fingerprint: fp,
			})
		}
	}
	return out
}
