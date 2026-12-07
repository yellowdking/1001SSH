package sshclient

import (
	"context"
	"errors"
	"fmt"
	"github.com/yellowdking/GravitySSH/core/diag"
	"io"
	"net"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/GravitySSH/core/models"
)

func isSFTPConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	if errors.Is(err, sftp.ErrSSHFxConnectionLost) || errors.Is(err, sftp.ErrSSHFxNoConnection) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, tok := range []string{
		"connection lost", "no connection", "broken pipe",
		"connection reset", "use of closed", "channel closed",
		"ssh: disconnect", "unexpected eof",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return low == "eof"
}

func (m *Manager) getSFTP(sessionID string) (*sftp.Client, error) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	dialHook := m.sftpDial
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("会话不存在或已关闭: %s", sessionID)
	}

	for {
		sess.mu.Lock()
		if sess.sftpClient != nil {
			sc := sess.sftpClient
			sess.mu.Unlock()
			return sc, nil
		}
		if sess.closed || sess.userClosed {
			sess.mu.Unlock()
			return nil, fmt.Errorf("会话已关闭: %s", sessionID)
		}
		stopCh := sess.stopCh
		if flight := sess.sftpInit; flight != nil {
			sess.mu.Unlock()
			select {
			case <-flight.done:
				if flight.err != nil {
					return nil, flight.err
				}
				if flight.client != nil {
					sess.mu.Lock()
					if sess.sftpClient != nil && !sess.closed && !sess.userClosed {
						sc := sess.sftpClient
						sess.mu.Unlock()
						return sc, nil
					}
					closed := sess.closed || sess.userClosed
					sess.mu.Unlock()
					if closed {
						return nil, fmt.Errorf("会话已关闭: %s", sessionID)
					}
					continue
				}
				continue
			case <-stopCh:
				return nil, fmt.Errorf("会话已关闭: %s", sessionID)
			}
		}

		sshCli := sess.dialRes
		if dialHook == nil && (sshCli == nil || sshCli.Client == nil) {
			sess.mu.Unlock()
			return nil, fmt.Errorf("SSH 连接未就绪")
		}
		flight := &sftpInitFlight{
			done:    make(chan struct{}),
			dialRes: sshCli,
		}
		sess.sftpInit = flight
		sess.mu.Unlock()

		initCtx, cancel := context.WithTimeout(context.Background(), getSFTPInitTimeout())
		if stopCh != nil {
			go func() {
				select {
				case <-stopCh:
					cancel()
				case <-initCtx.Done():
				}
			}()
		}

		var (
			sc  *sftp.Client
			err error
		)
		if dialHook != nil {
			sc, err = dialSFTPWithContext(initCtx, func() (*sftp.Client, error) {
				return dialHook(sessionID)
			})
		} else {
			sc, err = newSFTPClientWithContext(initCtx, sshCli.Client)
		}
		cancel()

		if err != nil {
			wrapped := diag.Wrap(diag.ErrSFTPIO, diagDomainSFTP, "init", "初始化 SFTP 失败", err)
			diag.DefaultRecorder().RecordError(diagDomainSFTP, "init", 0, wrapped)
			flight.err = wrapped
			sess.mu.Lock()
			if sess.sftpInit == flight {
				sess.sftpInit = nil
			}
			sess.mu.Unlock()
			close(flight.done)
			return nil, wrapped
		}

		sess.mu.Lock()
		if sess.sftpInit == flight {
			sess.sftpInit = nil
		}
		if sess.closed || sess.userClosed || (dialHook == nil && (sess.dialRes == nil || sess.dialRes != sshCli)) {
			sess.mu.Unlock()
			_ = sc.Close()
			closedErr := fmt.Errorf("会话已关闭: %s", sessionID)
			flight.err = closedErr
			close(flight.done)
			return nil, closedErr
		}
		if sess.sftpClient != nil {
			existing := sess.sftpClient
			sess.mu.Unlock()
			_ = sc.Close()
			flight.client = existing
			close(flight.done)
			return existing, nil
		}
		sess.sftpClient = sc
		sess.info.SFTPReady = true
		warmHome := sess.info.HomeDir
		warmCWD := sess.currentDir
		sess.mu.Unlock()
		flight.client = sc
		close(flight.done)
		if warmHome != "" {
			m.warmDirCacheAsync(sessionID, warmHome)
		}
		if warmCWD != "" && warmCWD != warmHome {
			m.warmDirCacheAsync(sessionID, warmCWD)
		}
		return sc, nil
	}
}

func (m *Manager) invalidateSFTP(sessionID string, bad *sftp.Client) {
	if bad == nil {
		return
	}
	sess := m.getSession(sessionID)
	if sess == nil {
		return
	}
	var toClose *sftp.Client
	sess.mu.Lock()
	if sess.sftpClient == bad {
		toClose = sess.sftpClient
		sess.sftpClient = nil
	}
	sess.mu.Unlock()
	if toClose != nil {
		go func(c *sftp.Client) { _ = c.Close() }(toClose)
	}
}

func (m *Manager) withSFTP(sessionID string, fn func(sc *sftp.Client) error) error {
	start := time.Now()
	sc, err := m.getSFTP(sessionID)
	if err != nil {
		return codedErr(diag.ErrSSHSession, diagDomainSFTP, "session", start, err)
	}
	err = fn(sc)
	if err == nil || !isSFTPConnError(err) {
		if err != nil {
			return codedErr(sftpErrCode(err), diagDomainSFTP, "op", start, err)
		}
		return nil
	}
	m.invalidateSFTP(sessionID, sc)
	sc2, err2 := m.getSFTP(sessionID)
	if err2 != nil {
		return codedErr(sftpErrCode(err), diagDomainSFTP, "op", start, err)
	}
	if err = fn(sc2); err != nil {
		return codedErr(sftpErrCode(err), diagDomainSFTP, "op.retry", start, err)
	}
	return nil
}

// SFTPList lists entries in the given remote directory (defaults to home/cwd when empty).
func (m *Manager) SFTPList(sessionID, remotePath string) (models.SFTPListResult, error) {
	gen, hasSess := m.getDirCacheGen(sessionID)
	var (
		dir     string
		entries []models.SFTPFileEntry
	)
	err := m.withSFTP(sessionID, func(sc *sftp.Client) error {
		d := strings.TrimSpace(remotePath)
		if d == "" || d == "~" || strings.HasPrefix(d, "~/") {
			wd, wdErr := sc.Getwd()
			if wdErr != nil {
				if isSFTPConnError(wdErr) {
					return wdErr
				}
				wd = "/"
			}
			if wd == "" {
				wd = "/"
			}
			if strings.HasPrefix(d, "~/") {
				d = path.Join(wd, d[2:])
			} else {
				d = wd
			}
		}
		d = path.Clean(d)
		if !strings.HasPrefix(d, "/") {
			d = "/" + d
		}
		infos, rErr := sc.ReadDir(d)
		if rErr != nil {
			if isSFTPConnError(rErr) {
				return rErr
			}
			return fmt.Errorf("读取目录 %s 失败: %w", d, rErr)
		}
		dir = d
		built, bErr := buildSFTPEntries(sc, d, infos)
		if bErr != nil {
			return bErr
		}
		entries = built
		return nil
	})
	if err != nil {
		return models.SFTPListResult{}, err
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	if hasSess {
		m.updateDirCacheIfGen(sessionID, dir, entries, gen)
	}
	return models.SFTPListResult{Path: dir, Parent: path.Dir(dir), Entries: entries}, nil
}

func buildSFTPEntries(sc *sftp.Client, dir string, infos []os.FileInfo) ([]models.SFTPFileEntry, error) {
	entries := make([]models.SFTPFileEntry, len(infos))
	var symlinks []int
	for i, info := range infos {
		full := path.Join(dir, info.Name())
		isSymlink := info.Mode()&os.ModeSymlink != 0
		entries[i] = models.SFTPFileEntry{
			Name: info.Name(), Path: full, IsDir: info.IsDir(), IsSymlink: isSymlink,
			Size: info.Size(), Mode: info.Mode().String(), ModTime: info.ModTime(),
		}
		if isSymlink {
			symlinks = append(symlinks, i)
		}
	}
	if len(symlinks) > 0 {
		var (
			connBroken atomic.Bool
			errMu      sync.Mutex
			connErr    error
		)
		runBounded(len(symlinks), 8, connBroken.Load, func(pos int) {
			i := symlinks[pos]
			st, err := sc.Stat(entries[i].Path)
			if err != nil {
				if isSFTPConnError(err) {
					errMu.Lock()
					if connErr == nil {
						connErr = err
					}
					errMu.Unlock()
					connBroken.Store(true)
				}
				return
			}
			if st.IsDir() {
				entries[i].IsDir = true
			}
		})
		if connBroken.Load() {
			return nil, connErr
		}
	}
	return entries, nil
}

func renameRemote(sc *sftp.Client, oldPath, newPath string, hadOld bool) error {
	if oldPath == newPath {
		return nil
	}

	var err error
	if _, hasPosix := sc.HasExtension("posix-rename@openssh.com"); hasPosix {
		err = sc.PosixRename(oldPath, newPath)
		if err != nil && !isSFTPConnError(err) && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
			if rErr := sc.Rename(oldPath, newPath); rErr == nil {
				return nil
			} else {
				err = rErr
			}
		}
	} else {
		err = sc.Rename(oldPath, newPath)
		if err != nil && !isSFTPConnError(err) && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) {
			if pErr := sc.PosixRename(oldPath, newPath); pErr == nil {
				return nil
			}
		}
	}

	if err != nil && hadOld && errors.Is(err, os.ErrNotExist) {
		_, oldErr := sc.Lstat(oldPath)
		_, newErr := sc.Lstat(newPath)
		if errors.Is(oldErr, os.ErrNotExist) && newErr == nil {
			return nil
		}
	}
	return err
}
