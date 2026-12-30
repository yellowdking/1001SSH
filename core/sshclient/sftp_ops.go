package sshclient

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/pkg/sftp"
)

func (m *Manager) SFTPMkdir(sessionID, remotePath string) error {
	if strings.TrimSpace(remotePath) == "" || strings.ContainsRune(remotePath, 0) {
		return fmt.Errorf("无效的目录路径")
	}
	clean := path.Clean(strings.TrimSpace(remotePath))
	if clean == "." || clean == ".." {
		return fmt.Errorf("无效的目录路径")
	}
	if err := m.withSFTP(sessionID, func(sc *sftp.Client) error {
		_, preErr := sc.Lstat(clean)
		existed := preErr == nil
		if err := sc.MkdirAll(clean); err != nil {
			return err
		}
		if !existed && errors.Is(preErr, os.ErrNotExist) {
			_, _ = alignRemotePermissionsOnClient(sc, clean, true)
		}
		return nil
	}); err != nil {
		return err
	}
	m.invalidateDirTreeCache(sessionID, clean)
	return nil
}

func (m *Manager) SFTPRename(sessionID, oldPath, newPath string) error {
	if strings.TrimSpace(oldPath) == "" || strings.TrimSpace(newPath) == "" ||
		strings.ContainsRune(oldPath, 0) || strings.ContainsRune(newPath, 0) {
		return fmt.Errorf("无效的重命名路径")
	}
	cleanOld, cleanNew := path.Clean(oldPath), path.Clean(newPath)
	if cleanOld == "/" || cleanOld == "." || cleanOld == ".." ||
		cleanNew == "/" || cleanNew == "." || cleanNew == ".." {
		return fmt.Errorf("无效的重命名路径")
	}
	if cleanOld == cleanNew {
		return nil
	}

	hadOld := false
	err := m.withSFTP(sessionID, func(sc *sftp.Client) error {
		if !hadOld {
			_, preErr := sc.Lstat(cleanOld)
			if isSFTPConnError(preErr) {
				return preErr
			}
			if errors.Is(preErr, os.ErrNotExist) {
				return preErr
			}
			hadOld = preErr == nil
		} else {
			_, oErr := sc.Lstat(cleanOld)
			_, nErr := sc.Lstat(cleanNew)
			if isSFTPConnError(oErr) {
				return oErr
			}
			if isSFTPConnError(nErr) {
				return nErr
			}
			if errors.Is(oErr, os.ErrNotExist) && nErr == nil {
				return nil
			}
		}
		return renameRemote(sc, cleanOld, cleanNew, hadOld)
	})
	if err != nil {
		return err
	}
	m.invalidateDirTreeCache(sessionID, cleanOld)
	m.invalidateDirCache(sessionID, path.Dir(cleanNew))
	return nil
}

// SFTPAlignPermissions aligns remotePath's permissions (and best-effort uid/gid)
// to match sibling files/directories in its parent directory.
func (m *Manager) SFTPAlignPermissions(sessionID, remotePath string) (string, error) {
	clean, ok := cleanRemoteFilePath(remotePath)
	if !ok {
		return "", fmt.Errorf("无效的目标路径")
	}

	var formatted string
	err := m.withSFTP(sessionID, func(sc *sftp.Client) error {
		targetInfo, err := sc.Lstat(clean)
		if err != nil {
			if isSFTPConnError(err) {
				return err
			}
			return fmt.Errorf("读取目标属性失败: %w", err)
		}
		if targetInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("不支持对符号链接对齐权限")
		}
		isDir := targetInfo.IsDir()
		if !isDir && !targetInfo.Mode().IsRegular() {
			return fmt.Errorf("仅支持对普通文件或目录对齐权限")
		}
		targetMode, err := alignRemotePermissionsOnClient(sc, clean, isDir)
		if err != nil {
			return err
		}
		m.invalidateDirCache(sessionID, path.Dir(clean))
		formatted = fmt.Sprintf("%04o", targetMode)
		return nil
	})
	return formatted, err
}

// alignRemotePermissionsOnClient aligns clean's POSIX mode (and best-effort uid/gid)
// to match sibling entries in its parent directory.
func alignRemotePermissionsOnClient(sc *sftp.Client, clean string, isDir bool) (os.FileMode, error) {
	parentDir := path.Dir(clean)
	baseName := path.Base(clean)

	parentInfo, parentErr := sc.Stat(parentDir)
	siblings, _ := sc.ReadDir(parentDir)

	fallback := os.FileMode(0o644)
	if isDir {
		fallback = os.FileMode(0o755)
	}

	counts := make(map[os.FileMode]int)
	for _, s := range siblings {
		if s.Name() == baseName || s.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if isDir {
			if !s.IsDir() {
				continue
			}
		} else if !s.Mode().IsRegular() {
			continue
		}
		if perm := s.Mode().Perm(); perm != 0 {
			counts[perm]++
		}
	}

	targetMode := pickDominantMode(counts, fallback)
	if len(counts) == 0 && isDir && parentErr == nil && parentInfo.Mode().Perm() != 0 {
		targetMode = parentInfo.Mode().Perm()
	}

	if err := sc.Chmod(clean, targetMode); err != nil {
		if isSFTPConnError(err) {
			return 0, err
		}
		return 0, fmt.Errorf("修改权限失败: %w", err)
	}
	if parentErr == nil {
		if st, ok := parentInfo.Sys().(*sftp.FileStat); ok {
			_ = sc.Chown(clean, int(st.UID), int(st.GID))
		}
	}
	return targetMode, nil
}

func pickDominantMode(counts map[os.FileMode]int, fallback os.FileMode) os.FileMode {
	if len(counts) == 0 {
		return fallback
	}
	bestMode := fallback
	bestCount := -1
	for mode, cnt := range counts {
		if cnt > bestCount || (cnt == bestCount && (mode == fallback || (bestMode != fallback && mode < bestMode))) {
			bestMode = mode
			bestCount = cnt
		}
	}
	return bestMode
}
