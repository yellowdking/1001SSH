package testkit

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// emulateAuthorizedKeys implements the key deploy / clear-old-keys / restore /
// cleanup shell scripts over the mock home directory.
func (s *MockSSHServer) emulateAuthorizedKeys(_ ssh.Channel, cmd string) int {
	dir := filepath.Join(s.Root, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 1
	}
	ak := s.AuthorizedKeysPath()
	pub := pubKeyRe.FindString(cmd)
	switch {
	case strings.Contains(cmd, "gssh-restore-old-keys"), strings.Contains(cmd, ".authorized_keys.gssh.bak") && pub == "":
		return 0
	case strings.Contains(cmd, "authorized_keys.gssh.prune"):
		if pub == "" {
			return 1
		}
		_ = os.WriteFile(ak, []byte(pub+"\n"), 0o600)
		return 0
	case pub != "":
		cur, _ := os.ReadFile(ak)
		for _, l := range strings.Split(string(cur), "\n") {
			if strings.TrimSpace(l) == pub {
				return 0
			}
		}
		out := string(cur)
		if out != "" && !strings.HasSuffix(out, "\n") {
			out += "\n"
		}
		return boolCode(os.WriteFile(ak, []byte(out+pub+"\n"), 0o600) == nil)
	}
	return 0
}

func boolCode(ok bool) int {
	if ok {
		return 0
	}
	return 1
}
