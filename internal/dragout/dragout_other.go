//go:build !windows

package dragout

import (
	"os"
	"path/filepath"
)

// ResolveDropTargetDir falls back to ~/Downloads on non-Windows platforms.
func ResolveDropTargetDir() (string, bool, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".", false, nil
	}
	dl := filepath.Join(home, "Downloads")
	if st, sErr := os.Stat(dl); sErr == nil && st.IsDir() {
		return dl, false, nil
	}
	return home, false, nil
}
