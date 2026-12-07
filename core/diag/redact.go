package diag

import (
	"regexp"
	"strings"
)

var (
	rePEM    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?(-----END [A-Z0-9 ]+-----|$)`)
	reURI    = regexp.MustCompile(`gssh-sync://[^\s"'<>]*`)
	reKV     = regexp.MustCompile(`(?i)\b(ak|token|password|passphrase|pin|secret|key)(["']?\s*[=:]\s*["']?)[^\s&"',;]+`)
	reHex64  = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	reBearer = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	reGate   = regexp.MustCompile(`(?i)1001xxbox`)
)

// Redact strips secrets from free-form diagnostic text.
func Redact(s string) string {
	if s == "" {
		return s
	}
	s = rePEM.ReplaceAllString(s, "[REDACTED PEM]")
	s = reURI.ReplaceAllString(s, "gssh-sync://[REDACTED]")
	s = reBearer.ReplaceAllString(s, "$1 [REDACTED]")
	s = reKV.ReplaceAllString(s, "$1$2[REDACTED]")
	s = reHex64.ReplaceAllString(s, "[REDACTED HEX]")
	s = reGate.ReplaceAllString(s, "[REDACTED]")
	return strings.TrimSpace(s)
}
