package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/sftp"
	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
)

const (
	peerSFTPBufferBytes = 64 * 1024
	maxPeerSFTPDepth    = 32
)

type peerWorkItem struct {
	srcPath string
	dstPath string
	isDir   bool
	size    int64
	mode    os.FileMode
}

func cleanRemotePosixPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", errors.New("远程路径无效")
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned, nil
}

// SFTPTransferBetweenServers streams files and directories directly between two remote SFTP
// endpoints in 64 KiB RAM buffers without touching local disk.
func (m *Manager) SFTPTransferBetweenServers(ctx context.Context, req models.SFTPPeerTransferRequest) (models.SFTPPeerTransferResult, error) {
	start := time.Now()
	if m == nil || m.store == nil {
		return models.SFTPPeerTransferResult{}, diag.New(diag.ErrNotReady, diagDomainSFTP, "peer.ready", "核心尚未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	srcSessionID := strings.TrimSpace(req.SrcSessionID)
	if srcSessionID == "" {
		return models.SFTPPeerTransferResult{}, diag.New(diag.ErrRPCArgs, diagDomainSFTP, "peer.args", "源会话不能为空")
	}
	dstDir, err := cleanRemotePosixPath(req.DstDir)
	if err != nil {
		return models.SFTPPeerTransferResult{}, diag.Wrap(diag.ErrRPCArgs, diagDomainSFTP, "peer.args", "目标目录无效", err)
	}

	cleanSrcPaths := make([]string, 0, len(req.SrcPaths))
	seenSrc := make(map[string]bool, len(req.SrcPaths))
	for _, rawP := range req.SrcPaths {
		if strings.TrimSpace(rawP) == "" {
			continue
		}
		cp, pErr := cleanRemotePosixPath(rawP)
		if pErr != nil || cp == "/" {
			return models.SFTPPeerTransferResult{}, diag.New(diag.ErrRPCArgs, diagDomainSFTP, "peer.args", fmt.Sprintf("无效的源路径: %s", rawP))
		}
		if !seenSrc[cp] {
			seenSrc[cp] = true
			cleanSrcPaths = append(cleanSrcPaths, cp)
		}
	}
	if len(cleanSrcPaths) == 0 {
		return models.SFTPPeerTransferResult{}, diag.New(diag.ErrRPCArgs, diagDomainSFTP, "peer.args", "请选择要传输的文件或目录")
	}

	srcSess := m.getSession(srcSessionID)
	if srcSess == nil {
		return models.SFTPPeerTransferResult{}, codedErr(diag.ErrSSHSession, diagDomainSFTP, "peer.src_session", start, errors.New("源会话不存在或已关闭"))
	}
	srcSess.mu.Lock()
	srcInfo := srcSess.info
	srcSess.mu.Unlock()

	srcSC, err := m.getSFTP(srcSessionID)
	if err != nil {
		return models.SFTPPeerTransferResult{}, codedErr(diag.ErrSFTPIO, diagDomainSFTP, "peer.src_sftp", start, err)
	}

	dstSC, dstHostKey, cleanupDst, err := m.resolvePeerDestSFTP(ctx, req)
	if err != nil {
		return models.SFTPPeerTransferResult{}, codedErr(sftpErrCode(err), diagDomainSFTP, "peer.dst_sftp", start, err)
	}
	defer cleanupDst()

	srcHostKey := peerEndpointIdentity(srcInfo.ServerID, srcInfo.Host, defaultPort(srcInfo.Port), srcInfo.Username)
	sameEndpoint := (req.DstSessionID != "" && strings.TrimSpace(req.DstSessionID) == srcSessionID) ||
		(srcInfo.ServerID != "" && srcInfo.ServerID == dstHostKey.serverID) ||
		(srcHostKey == dstHostKey.endpoint)

	for _, sp := range cleanSrcPaths {
		dp := path.Join(dstDir, path.Base(sp))
		if sameEndpoint && (sp == dp || strings.HasPrefix(dp+"/", sp+"/")) {
			return models.SFTPPeerTransferResult{}, diag.New(diag.ErrRPCArgs, diagDomainSFTP, "peer.self_overwrite", "源路径与目标路径相同，禁止覆盖自身")
		}
	}

	var plan []peerWorkItem
	var totalBytes int64
	for _, sp := range cleanSrcPaths {
		dp := path.Join(dstDir, path.Base(sp))
		if err := collectPeerTransferPlan(ctx, srcSC, sp, dp, 0, map[string]bool{}, &plan, &totalBytes); err != nil {
			return models.SFTPPeerTransferResult{}, codedErr(sftpErrCode(err), diagDomainSFTP, "peer.scan", start, err)
		}
	}

	if err := dstSC.MkdirAll(dstDir); err != nil {
		return models.SFTPPeerTransferResult{}, codedErr(sftpErrCode(err), diagDomainSFTP, "peer.mkdir", start, fmt.Errorf("创建目标目录 %s 失败: %w", dstDir, err))
	}

	xferCtx, cancelXfer := context.WithCancel(ctx)
	prog := models.TransferProgress{
		TransferID: uuid.NewString(),
		SessionID:  srcSessionID,
		Direction:  "peer",
		FileName:   path.Base(cleanSrcPaths[0]),
		RemotePath: dstDir,
		LocalPath:  cleanSrcPaths[0],
		Total:      totalBytes,
		Status:     "running",
	}
	m.registerTransfer(prog.TransferID, srcSessionID, cancelXfer)
	defer func() {
		m.unregisterTransfer(prog.TransferID)
		cancelXfer()
	}()

	tracker := newProgressTracker(m, &prog, m.SessionStopCh(srcSessionID), xferCtx)
	tracker.emitInitial()

	copyBuf := make([]byte, peerSFTPBufferBytes)
	var res models.SFTPPeerTransferResult
	res.DstDir = dstDir

	for _, item := range plan {
		if err := tracker.checkCanceled(); err != nil {
			return res, m.emitTransferError(tracker.snapshot(), err)
		}
		if item.isDir {
			if err := dstSC.MkdirAll(item.dstPath); err != nil {
				return res, m.emitTransferError(tracker.snapshot(), fmt.Errorf("创建远程目录 %s 失败: %w", item.dstPath, err))
			}
			if perm := item.mode.Perm(); perm != 0 {
				_ = dstSC.Chmod(item.dstPath, perm)
			}
			continue
		}

		tracker.mu.Lock()
		tracker.prog.FileName = path.Base(item.srcPath)
		tracker.prog.LocalPath = item.srcPath
		tracker.prog.RemotePath = item.dstPath
		tracker.mu.Unlock()

		nBytes, fErr := streamPeerRegularFile(srcSC, dstSC, item, copyBuf, tracker)
		if fErr != nil {
			return res, m.emitTransferError(tracker.snapshot(), fErr)
		}
		res.FilesTransferred++
		res.BytesTransferred += nBytes
	}

	if dstSessID := strings.TrimSpace(req.DstSessionID); dstSessID != "" {
		m.invalidateDirCache(dstSessID, dstDir)
	}

	snap := tracker.snapshot()
	snap.Transferred = res.BytesTransferred
	snap.Percent = 100
	snap.Status = "done"
	m.emitTransfer(snap)
	diagInfo(diagDomainSFTP, "peer.transfer", start, diagDetailf("files=%d bytes=%d", res.FilesTransferred, res.BytesTransferred))
	return res, nil
}

type peerTargetMeta struct {
	serverID string
	endpoint string
}

func peerEndpointIdentity(serverID, host string, port int, username string) string {
	_ = serverID
	return fmt.Sprintf("%s:%d:%s", strings.ToLower(strings.TrimSpace(host)), defaultPort(port), strings.TrimSpace(username))
}

func (m *Manager) resolvePeerDestSFTP(ctx context.Context, req models.SFTPPeerTransferRequest) (*sftp.Client, peerTargetMeta, func(), error) {
	dstSessID := strings.TrimSpace(req.DstSessionID)
	if dstSessID != "" {
		if dstSess := m.getSession(dstSessID); dstSess != nil {
			dstSess.mu.Lock()
			info := dstSess.info
			closed := dstSess.closed || dstSess.userClosed
			dstSess.mu.Unlock()
			if !closed {
				sc, err := m.getSFTP(dstSessID)
				if err == nil && sc != nil {
					meta := peerTargetMeta{
						serverID: info.ServerID,
						endpoint: peerEndpointIdentity(info.ServerID, info.Host, info.Port, info.Username),
					}
					return sc, meta, func() {}, nil
				}
				if strings.TrimSpace(req.DstServerID) == "" {
					if err != nil {
						return nil, peerTargetMeta{}, nil, err
					}
					return nil, peerTargetMeta{}, nil, errors.New("目标会话 SFTP 未就绪")
				}
			}
		}
		if strings.TrimSpace(req.DstServerID) == "" {
			return nil, peerTargetMeta{}, nil, fmt.Errorf("目标会话不存在或已关闭: %s", dstSessID)
		}
	}

	dstServerID := strings.TrimSpace(req.DstServerID)
	if dstServerID == "" {
		return nil, peerTargetMeta{}, nil, errors.New("请指定目标会话或目标服务器")
	}
	dstCfg, err := m.store.GetServerInternal(dstServerID)
	if err != nil {
		return nil, peerTargetMeta{}, nil, err
	}
	meta := peerTargetMeta{
		serverID: dstCfg.ID,
		endpoint: peerEndpointIdentity(dstCfg.ID, dstCfg.Host, dstCfg.Port, dstCfg.Username),
	}

	dialRes, err := DialServer(ctx, dstCfg, m.store)
	dstCfg.Password = ""
	dstCfg.Proxy.Password = ""
	dstCfg.JumpHost.Password = ""
	if err != nil {
		return nil, peerTargetMeta{}, nil, err
	}

	sftpCtx, cancel := context.WithTimeout(ctx, getSFTPInitTimeout())
	sc, err := newSFTPClientWithContext(sftpCtx, dialRes.Client)
	cancel()
	if err != nil {
		dialRes.Close()
		return nil, peerTargetMeta{}, nil, err
	}
	cleanup := func() {
		_ = sc.Close()
		dialRes.Close()
	}
	return sc, meta, cleanup, nil
}

func collectPeerTransferPlan(
	ctx context.Context,
	srcSC *sftp.Client,
	srcPath, dstPath string,
	depth int,
	ancestors map[string]bool,
	plan *[]peerWorkItem,
	totalBytes *int64,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxPeerSFTPDepth {
		return fmt.Errorf("目录层级超过最大限制 (%d): %s", maxPeerSFTPDepth, srcPath)
	}
	info, err := srcSC.Lstat(srcPath)
	if err != nil {
		return fmt.Errorf("读取源路径 %s 失败: %w", srcPath, err)
	}

	realKey := srcPath
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, rpErr := srcSC.RealPath(srcPath)
		if rpErr != nil {
			return nil
		}
		targetInfo, stErr := srcSC.Stat(srcPath)
		if stErr != nil {
			return nil
		}
		if ancestors[resolved] {
			return fmt.Errorf("检测到符号链接循环引用: %s -> %s", srcPath, resolved)
		}
		realKey = resolved
		info = targetInfo
	}

	if info.IsDir() {
		if ancestors[realKey] {
			return fmt.Errorf("检测到目录循环引用: %s", srcPath)
		}
		nextAncestors := make(map[string]bool, len(ancestors)+1)
		for k, v := range ancestors {
			nextAncestors[k] = v
		}
		nextAncestors[realKey] = true

		*plan = append(*plan, peerWorkItem{
			srcPath: srcPath,
			dstPath: dstPath,
			isDir:   true,
			mode:    info.Mode(),
		})
		children, err := srcSC.ReadDir(srcPath)
		if err != nil {
			return fmt.Errorf("读取远程目录 %s 失败: %w", srcPath, err)
		}
		for _, child := range children {
			cName := child.Name()
			if cName == "." || cName == ".." || cName == "" {
				continue
			}
			if err := collectPeerTransferPlan(ctx, srcSC, path.Join(srcPath, cName), path.Join(dstPath, cName), depth+1, nextAncestors, plan, totalBytes); err != nil {
				return err
			}
		}
		return nil
	}

	if info.Mode().IsRegular() {
		*plan = append(*plan, peerWorkItem{
			srcPath: srcPath,
			dstPath: dstPath,
			isDir:   false,
			size:    info.Size(),
			mode:    info.Mode(),
		})
		*totalBytes += info.Size()
	}
	return nil
}

type readerOnly struct{ io.Reader }
type writerOnly struct{ io.Writer }

func streamPeerRegularFile(
	srcSC, dstSC *sftp.Client,
	item peerWorkItem,
	buf []byte,
	tracker *progressTracker,
) (int64, error) {
	if parent := path.Dir(item.dstPath); parent != "" && parent != "/" && parent != "." {
		_ = dstSC.MkdirAll(parent)
	}
	srcFile, err := srcSC.Open(item.srcPath)
	if err != nil {
		return 0, fmt.Errorf("打开源文件 %s 失败: %w", item.srcPath, err)
	}
	defer srcFile.Close()

	dstFile, err := dstSC.OpenFile(item.dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return 0, fmt.Errorf("创建目标文件 %s 失败: %w", item.dstPath, err)
	}

	pw := &progressWriter{w: writerOnly{Writer: dstFile}, tracker: tracker}
	n, cpErr := io.CopyBuffer(writerOnly{Writer: pw}, readerOnly{Reader: srcFile}, buf)
	closeErr := dstFile.Close()
	if cpErr != nil {
		return n, cpErr
	}
	if closeErr != nil {
		return n, closeErr
	}
	if err := tracker.checkCanceled(); err != nil {
		return n, err
	}
	if perm := item.mode.Perm(); perm != 0 {
		_ = dstSC.Chmod(item.dstPath, perm)
	}
	return n, nil
}
