package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/pkg/sftp"
	"github.com/yellowdking/GravitySSH/core/models"
)

// Chmod updates POSIX permissions on remotePath via SFTP and invalidates its parent directory cache.
func (m *Manager) Chmod(sessionID, remotePath string, mode os.FileMode) error {
	clean := path.Clean(strings.TrimSpace(remotePath))
	if clean == "" || clean == "/" || clean == "." {
		return fmt.Errorf("无效的远程路径")
	}
	if err := m.withSFTP(sessionID, func(sc *sftp.Client) error {
		return sc.Chmod(clean, mode)
	}); err != nil {
		return fmt.Errorf("修改权限失败: %w", err)
	}
	m.invalidateDirCache(sessionID, path.Dir(clean))
	return nil
}

// DownloadFile streams remotePath directly to localDestPath while emitting sftp:progress events.
func (m *Manager) DownloadFile(sessionID, remotePath, localDestPath string) error {
	return m.SFTPDownload(sessionID, remotePath, localDestPath)
}

// DownloadFolderTarGz streams a remote directory (or file) as a gzip-compressed tar archive
// (`tar -czf -`) into localDestPath atomically while emitting sftp:progress events.
func (m *Manager) DownloadFolderTarGz(sessionID, remotePath, localDestPath string) error {
	client, err := m.getSSHClient(sessionID)
	if err != nil {
		return err
	}
	clean := path.Clean(strings.TrimSpace(remotePath))
	if clean == "" || clean == "/" || clean == "." {
		return fmt.Errorf("无效的远程目录路径")
	}
	if strings.TrimSpace(localDestPath) == "" {
		return fmt.Errorf("本地保存路径不能为空")
	}
	if err := m.ensureSSHMatchesSFTPRoot(sessionID); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(localDestPath), 0o755); err != nil {
		return err
	}

	parentDir := path.Dir(clean)
	baseName := path.Base(clean)

	dlCtx, cancel := m.sessionExecContext(sessionID, getPackedDownloadTimeout())
	transferID := uuid.NewString()
	m.registerTransfer(transferID, sessionID, cancel)
	defer func() {
		m.unregisterTransfer(transferID)
		cancel()
	}()
	stopCh := m.SessionStopCh(sessionID)

	sshSess, err := newSessionWithContext(dlCtx, client)
	if err != nil {
		return fmt.Errorf("创建打包传输会话失败: %w", err)
	}
	stdout, err := sshSess.StdoutPipe()
	if err != nil {
		_ = sshSess.Close()
		return err
	}
	stderr := newBoundedBuffer(maxPackedStderrBytes, true)
	sshSess.Stderr = stderr

	guard := newGuardedSSHSession(sshSess)
	abortedSession := false
	defer func() {
		if !abortedSession {
			_ = guard.Close()
		}
	}()

	cmd := buildPackedDownloadCommand(parentDir, baseName)
	startCh := make(chan error, 1)
	go func() {
		startCh <- guard.Start(cmd)
	}()
	select {
	case startErr := <-startCh:
		if startErr != nil {
			return fmt.Errorf("启动远程流式打包失败: %w", startErr)
		}
	case <-dlCtx.Done():
		abortedSession = true
		guard.Abort()
		if errors.Is(dlCtx.Err(), context.Canceled) {
			return errTransferCanceled
		}
		return fmt.Errorf("启动远程流式打包失败: %w", dlCtx.Err())
	}

	fileName := filepath.Base(localDestPath)
	if fileName == "" || fileName == "." {
		fileName = baseName + ".tar.gz"
	}
	prog := models.TransferProgress{
		TransferID: transferID,
		SessionID:  sessionID,
		Direction:  "download",
		FileName:   fileName,
		RemotePath: clean,
		LocalPath:  localDestPath,
		Status:     "running",
	}
	if info, stErr := os.Stat(localDestPath); stErr == nil && info.IsDir() {
		abortedSession = true
		guard.Abort()
		return m.emitTransferError(prog, fmt.Errorf("创建本地归档文件失败: 目标路径是目录"))
	}
	dst, err := os.CreateTemp(filepath.Dir(localDestPath), ".gssh-dl-*.tmp")
	if err != nil {
		abortedSession = true
		guard.Abort()
		return m.emitTransferError(prog, fmt.Errorf("创建本地归档文件失败: %w", err))
	}
	tmpPath := dst.Name()
	_ = dst.Chmod(0o600)

	tracker := newProgressTracker(m, &prog, stopCh, dlCtx)
	tracker.emitInitial()

	copyCh := make(chan error, 1)
	go func() {
		_, cpErr := io.Copy(&progressWriter{w: dst, tracker: tracker}, stdout)
		copyCh <- cpErr
	}()

	var copyErr, waitErr error
	select {
	case copyErr = <-copyCh:
	case <-dlCtx.Done():
		abortedSession = true
		guard.Abort()
		// Drain copyCh after closing session so io.Copy exits before dst.Close/Remove/emitTransfer.
		<-copyCh
		copyErr = dlCtx.Err()
	}

	if copyErr != nil {
		if !abortedSession {
			abortedSession = true
			guard.Abort()
		}
	} else {
		waitCh := make(chan error, 1)
		go func() {
			waitCh <- sshSess.Wait()
		}()
		select {
		case waitErr = <-waitCh:
		case <-dlCtx.Done():
			abortedSession = true
			guard.Abort()
			waitErr = dlCtx.Err()
		}
	}
	closeErr := dst.Close()

	if copyErr == nil && waitErr == nil && closeErr == nil {
		closeErr = renameWithRetry(tmpPath, localDestPath)
	}

	if copyErr != nil || waitErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		errText := ""
		cancelErr := tracker.checkCanceled()
		switch {
		case cancelErr != nil:
			errText = cancelErr.Error()
		case copyErr != nil:
			errText = copyErr.Error()
		case dlCtx.Err() != nil:
			errText = dlCtx.Err().Error()
		case strings.TrimSpace(stderr.String()) != "":
			errText = strings.TrimSpace(stderr.String())
		case waitErr != nil:
			errText = waitErr.Error()
		default:
			errText = closeErr.Error()
		}
		snap := tracker.snapshot()
		snap.Status = "error"
		snap.Error = errText
		m.emitTransfer(snap)
		if errors.Is(cancelErr, errTransferCanceled) {
			return errTransferCanceled
		}
		return fmt.Errorf("打包下载失败: %s", errText)
	}

	snap := tracker.snapshot()
	snap.Total = snap.Transferred
	snap.Percent = 100
	snap.Status = "done"
	m.emitTransfer(snap)
	return nil
}
