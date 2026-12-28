package sshclient

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/1001SSH/core/models"
)

const maxPackedStderrBytes = 64 * 1024

// SFTPDownloadPacked streams a remote directory/file via gzip-compressed `tar -czf -` over SSH
// and unpacks directly into localDir without leaving any temporary archive on the server.
func (m *Manager) SFTPDownloadPacked(sessionID, remotePath, localDir string) (int, error) {
	client, err := m.getSSHClient(sessionID)
	if err != nil {
		return 0, err
	}
	clean := path.Clean(strings.TrimSpace(remotePath))
	if clean == "" || clean == "/" || clean == "." {
		return 0, fmt.Errorf("无效的远程目录路径")
	}
	if err := m.ensureSSHMatchesSFTPRoot(sessionID); err != nil {
		return 0, err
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
		return 0, fmt.Errorf("创建打包传输会话失败: %w", err)
	}
	guard := newGuardedSSHSession(sshSess)
	abortedSession := false
	defer func() {
		if !abortedSession {
			_ = guard.Close()
		}
	}()

	stdout, err := sshSess.StdoutPipe()
	if err != nil {
		return 0, err
	}
	stderr := newBoundedBuffer(maxPackedStderrBytes, true)
	sshSess.Stderr = stderr

	cmd := buildPackedDownloadCommand(parentDir, baseName)
	startCh := make(chan error, 1)
	go func() {
		startCh <- guard.Start(cmd)
	}()
	select {
	case startErr := <-startCh:
		if startErr != nil {
			return 0, fmt.Errorf("启动远程流式打包失败: %w", startErr)
		}
	case <-dlCtx.Done():
		abortedSession = true
		guard.Abort()
		if errors.Is(dlCtx.Err(), context.Canceled) {
			return 0, errTransferCanceled
		}
		return 0, fmt.Errorf("启动远程流式打包失败: %w", dlCtx.Err())
	}

	prog := models.TransferProgress{
		TransferID: transferID,
		SessionID:  sessionID,
		Direction:  "download",
		FileName:   baseName + " (打包下载)",
		RemotePath: clean,
		LocalPath:  localDir,
		Status:     "running",
	}
	tracker := newProgressTracker(m, &prog, stopCh, dlCtx)
	tracker.emitInitial()

	type unpackResult struct {
		count int
		err   error
	}
	unpackCh := make(chan unpackResult, 1)
	go func() {
		n, uErr := unpackTarStreamWithProgress(stdout, localDir, tracker)
		unpackCh <- unpackResult{count: n, err: uErr}
	}()

	var (
		fileCount int
		unpackErr error
		waitErr   error
	)
	select {
	case res := <-unpackCh:
		fileCount, unpackErr = res.count, res.err
	case <-dlCtx.Done():
		abortedSession = true
		guard.Abort()
		unpackErr = dlCtx.Err()
	}

	if unpackErr != nil {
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

	if unpackErr != nil || waitErr != nil {
		errText := ""
		if cErr := tracker.checkCanceled(); cErr != nil {
			errText = cErr.Error()
		} else if unpackErr != nil {
			errText = unpackErr.Error()
		} else if dlCtx.Err() != nil {
			errText = dlCtx.Err().Error()
		} else if s := strings.TrimSpace(stderr.String()); s != "" {
			errText = s
		} else {
			errText = waitErr.Error()
		}
		snap := tracker.snapshot()
		snap.Status = "error"
		snap.Error = errText
		m.emitTransfer(snap)
		if errors.Is(tracker.checkCanceled(), errTransferCanceled) {
			return fileCount, errTransferCanceled
		}
		return fileCount, fmt.Errorf("打包下载失败: %s", errText)
	}

	snap := tracker.snapshot()
	snap.Total = snap.Transferred
	snap.Percent = 100
	snap.Status = "done"
	m.emitTransfer(snap)
	return fileCount, nil
}

func unpackTarStream(r io.Reader, destRoot string) (int, error) {
	return unpackTarStreamWithProgress(r, destRoot, nil)
}

func unpackTarStreamWithProgress(r io.Reader, destRoot string, tracker *progressTracker) (int, error) {
	if err := os.MkdirAll(destRoot, 0o755); err != nil {
		return 0, err
	}
	absRoot, err := filepath.Abs(destRoot)
	if err != nil {
		return 0, err
	}

	br := bufio.NewReaderSize(r, 32*1024)
	tarSrc := io.Reader(br)
	var gzr *gzip.Reader
	if magic, peekErr := br.Peek(2); (peekErr == nil || (peekErr == io.EOF && len(magic) == 2)) && magic[0] == 0x1f && magic[1] == 0x8b {
		gzr, err = gzip.NewReader(br)
		if err != nil {
			return 0, err
		}
		defer gzr.Close()
		tarSrc = gzr
	}

	tr := tar.NewReader(tarSrc)
	count := 0
	for {
		if tracker != nil {
			if err := tracker.checkCanceled(); err != nil {
				return count, err
			}
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, err
		}
		target, err := safeJoinLocal(absRoot, hdr.Name)
		if err != nil {
			return count, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureSafeDirNoSymlinks(absRoot, target); err != nil {
				return count, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := ensureSafeDirNoSymlinks(absRoot, filepath.Dir(target)); err != nil {
				return count, err
			}
			if info, lErr := os.Lstat(target); lErr == nil {
				if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
					return count, fmt.Errorf("目标路径已存在同名目录: %s", target)
				}
			}
			perm := os.FileMode(0o644)
			if hdr.Mode&0o111 != 0 {
				perm = 0o755
			}
			tmpFile, err := os.CreateTemp(filepath.Dir(target), ".gssh-unpack-*")
			if err != nil {
				return count, err
			}
			tmpPath := tmpFile.Name()
			dst := io.Writer(tmpFile)
			if tracker != nil {
				dst = &progressWriter{w: tmpFile, tracker: tracker}
			}
			_, cpErr := io.Copy(dst, tr)
			closeErr := tmpFile.Close()
			if cpErr == nil && closeErr == nil && tracker != nil {
				cpErr = tracker.checkCanceled()
			}
			if cpErr != nil {
				_ = os.Remove(tmpPath)
				return count, cpErr
			}
			if closeErr != nil {
				_ = os.Remove(tmpPath)
				return count, closeErr
			}
			_ = os.Chmod(tmpPath, perm)
			if info, lErr := os.Lstat(target); lErr == nil {
				if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
					_ = os.Remove(tmpPath)
					return count, fmt.Errorf("目标路径已存在同名目录: %s", target)
				}
				if info.Mode()&os.ModeSymlink != 0 {
					if rmErr := os.Remove(target); rmErr != nil {
						_ = os.Remove(tmpPath)
						return count, rmErr
					}
				}
			}
			if err := os.Rename(tmpPath, target); err != nil {
				_ = os.Remove(tmpPath)
				return count, err
			}
			count++
		}
	}
	if gzr != nil {
		const maxGzipTrailerBytes = 64 * 1024
		n, drainErr := io.Copy(io.Discard, io.LimitReader(gzr, maxGzipTrailerBytes+1))
		if drainErr != nil {
			return count, fmt.Errorf("压缩流不完整或已损坏: %w", drainErr)
		}
		if n > maxGzipTrailerBytes {
			return count, fmt.Errorf("压缩流尾部数据异常")
		}
		if err := gzr.Close(); err != nil {
			return count, err
		}
	}
	return count, nil
}

func ensureSafeDirNoSymlinks(absRoot, targetDir string) error {
	rel, err := filepath.Rel(absRoot, targetDir)
	if err != nil || rel == "." || rel == "" {
		return nil
	}
	cur := absRoot
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if info, lErr := os.Lstat(cur); lErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("目标路径存在符号链接冲突: %s", cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("目标路径已存在同名文件: %s", cur)
			}
			continue
		}
		if mkErr := os.Mkdir(cur, 0o755); mkErr != nil && !os.IsExist(mkErr) {
			return mkErr
		}
	}
	return nil
}

func isWindowsReservedDeviceName(seg string) bool {
	stem := seg
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	stem = strings.ToUpper(strings.TrimRight(stem, " ."))
	switch stem {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9' {
		return true
	}
	return false
}

func safeJoinLocal(absRoot, tarEntryName string) (string, error) {
	return safeJoinLocalForGOOS(runtime.GOOS, absRoot, tarEntryName)
}

func safeJoinLocalForGOOS(goos, absRoot, tarEntryName string) (string, error) {
	if strings.ContainsRune(tarEntryName, 0) {
		return "", fmt.Errorf("检测到不安全的归档路径: %s", tarEntryName)
	}
	norm := strings.ReplaceAll(tarEntryName, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("检测到不安全的归档路径: %s", tarEntryName)
		}
		for _, r := range seg {
			if r < 0x20 || r == 0x7f {
				return "", fmt.Errorf("检测到不安全的归档路径（含控制字符）: %s", tarEntryName)
			}
		}
		if goos == "windows" {
			if strings.ContainsAny(seg, `:*?"<>|`) {
				return "", fmt.Errorf("检测到不安全的归档路径（含非法字符）: %s", tarEntryName)
			}
			if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
				return "", fmt.Errorf("检测到不安全的归档路径（含结尾点号或空格）: %s", tarEntryName)
			}
			if isWindowsReservedDeviceName(seg) {
				return "", fmt.Errorf("检测到不安全的归档路径（系统保留设备名）: %s", tarEntryName)
			}
		}
	}
	cleaned := filepath.Clean(filepath.FromSlash(strings.TrimLeft(norm, "/")))
	if cleaned == "." || cleaned == "" {
		return absRoot, nil
	}
	if filepath.IsAbs(cleaned) || (goos == "windows" && filepath.VolumeName(cleaned) != "") {
		return "", fmt.Errorf("检测到不安全的归档路径: %s", tarEntryName)
	}
	joined := filepath.Join(absRoot, cleaned)
	absTarget, err := filepath.Abs(joined)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("检测到不安全的归档路径: %s", tarEntryName)
	}
	return absTarget, nil
}

// SFTPCompress compresses one or more entries inside remoteDir into .tar.gz or .zip.
func (m *Manager) SFTPCompress(sessionID, remoteDir string, names []string, format string) (string, error) {
	client, err := m.getSSHClient(sessionID)
	if err != nil {
		return "", err
	}
	if err := m.ensureSSHMatchesSFTPRoot(sessionID); err != nil {
		return "", err
	}
	rawDir := strings.TrimSpace(remoteDir)
	dir := "/"
	if rawDir != "" {
		cleaned := path.Clean(rawDir)
		if cleaned != "" && cleaned != "." {
			dir = cleaned
		}
	}
	cleanNames := make([]string, 0, len(names))
	for _, n := range names {
		b := path.Base(strings.TrimSpace(n))
		if b != "" && b != "." && b != ".." && b != "/" {
			cleanNames = append(cleanNames, b)
		}
	}
	if len(cleanNames) == 0 {
		return "", fmt.Errorf("未选择要压缩的文件或目录")
	}

	archiveName, cmd, err := buildCompressCommand(dir, cleanNames, format)
	if err != nil {
		return "", err
	}

	execCtx, cancel := m.sessionExecContext(sessionID, 180*time.Second)
	defer cancel()
	out, runErr := runSSHExec(execCtx, client, cmd, 180*time.Second, true)
	m.invalidateDirCache(sessionID, dir)

	if runErr != nil {
		return "", formatExecError("压缩失败", out, runErr, 220)
	}
	return archiveName, nil
}

func buildPackedDownloadCommand(parentDir, baseName string) string {
	safeBase := safeRelativeName(baseName)
	return fmt.Sprintf(
		`sh -c 'cd -- "$1" && if [ -d "$2" ]; then exec tar -czf - -- "$2/."; else exec tar -czf - -- "$2"; fi' _ %s %s`,
		shellQuote(parentDir),
		shellQuote(safeBase),
	)
}

func buildCompressCommand(dir string, names []string, format string) (string, string, error) {
	base := names[0]
	if len(names) > 1 {
		base = fmt.Sprintf("archive-%d", time.Now().Unix())
	}
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = shellQuote(safeRelativeName(n))
	}
	args := strings.Join(quoted, " ")
	qDir := shellQuote(dir)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "zip":
		archive := base + ".zip"
		install := autoInstallSnippet("zip", "zip", "zip", "zip", "zip", "zip")
		cmd := fmt.Sprintf("cd -- %s && { if ! command -v zip >/dev/null 2>&1; then %s; fi && zip -rq -- %s %s; }", qDir, install, shellQuote(safeRelativeName(archive)), args)
		return archive, cmd, nil
	case "", "tar.gz", "tgz":
		archive := base + ".tar.gz"
		cmd := fmt.Sprintf("cd -- %s && tar -czf %s -- %s", qDir, shellQuote(safeRelativeName(archive)), args)
		return archive, cmd, nil
	default:
		return "", "", fmt.Errorf("不支持的压缩格式: %s", format)
	}
}
