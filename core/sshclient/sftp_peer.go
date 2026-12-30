package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/sftp"
	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
)

const (
	peerSFTPMaxProgressInterval = 250 * time.Millisecond
	maxPeerSFTPDepth            = 32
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

func mergePeerSessionStops(xferCtx context.Context, cancel context.CancelFunc, srcStop, dstStop <-chan struct{}) (<-chan struct{}, func()) {
	merged := make(chan struct{})
	done := make(chan struct{})
	var closeOnce sync.Once
	trigger := func() {
		closeOnce.Do(func() {
			close(merged)
			cancel()
		})
	}
	if srcStop != nil {
		select {
		case <-srcStop:
			trigger()
			return merged, func() {}
		default:
		}
	}
	if dstStop != nil {
		select {
		case <-dstStop:
			trigger()
			return merged, func() {}
		default:
		}
	}
	if srcStop != nil || dstStop != nil {
		go func() {
			select {
			case <-srcStop:
				if srcStop != nil {
					trigger()
				}
			case <-dstStop:
				if dstStop != nil {
					trigger()
				}
			case <-xferCtx.Done():
			case <-done:
			}
		}()
	}
	var stopOnce sync.Once
	return merged, func() {
		stopOnce.Do(func() {
			close(done)
		})
	}
}

// SFTPTransferBetweenServers streams files and directories directly between two remote SFTP
// endpoints via concurrent io.Pipe() SFTP packet pipelining and atomic sibling temp-file renames
// without touching local disk.
func (m *Manager) SFTPTransferBetweenServers(ctx context.Context, req models.SFTPPeerTransferRequest) (models.SFTPPeerTransferResult, error) {
	start := time.Now()
	if m == nil || m.store == nil {
		return models.SFTPPeerTransferResult{}, diag.New(diag.ErrNotReady, diagDomainSFTP, "peer.ready", "核心尚未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	srcSessionID := strings.TrimSpace(req.SrcSessionID)
	srcServerID := strings.TrimSpace(req.SrcServerID)
	dstSessionID := strings.TrimSpace(req.DstSessionID)
	if srcSessionID == "" && srcServerID == "" {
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

	xferID := uuid.NewString()
	xferCtx, cancelXfer := context.WithCancel(ctx)
	m.registerPeerTransfer(xferID, srcSessionID, dstSessionID, cancelXfer)
	var srcStop, dstStop <-chan struct{}
	if srcSessionID != "" {
		srcStop = m.SessionStopCh(srcSessionID)
	}
	if dstSessionID != "" {
		dstStop = m.SessionStopCh(dstSessionID)
	}
	peerStopCh, stopPeerWatch := mergePeerSessionStops(xferCtx, cancelXfer, srcStop, dstStop)
	defer func() {
		stopPeerWatch()
		m.unregisterTransfer(xferID)
		cancelXfer()
	}()

	primarySessionID := srcSessionID
	if primarySessionID == "" {
		primarySessionID = dstSessionID
	}
	mirrorSessionID := ""
	if dstSessionID != "" && dstSessionID != primarySessionID {
		mirrorSessionID = dstSessionID
	}

	prog := models.TransferProgress{
		TransferID: xferID,
		SessionID:  primarySessionID,
		Direction:  "peer",
		FileName:   path.Base(cleanSrcPaths[0]),
		RemotePath: dstDir,
		LocalPath:  cleanSrcPaths[0],
		Status:     "running",
	}

	normalizeCancelErr := func(inErr error) error {
		select {
		case <-peerStopCh:
			return errors.New("会话已断开，传输已取消")
		default:
		}
		if xferCtx.Err() != nil || errors.Is(inErr, context.Canceled) {
			return errTransferCanceled
		}
		return inErr
	}

	srcSC, srcMeta, effectiveSrcSessionID, cleanupSrc, err := m.resolvePeerSourceSFTP(xferCtx, req)
	if err != nil {
		cErr := normalizeCancelErr(err)
		if errors.Is(cErr, errTransferCanceled) {
			return models.SFTPPeerTransferResult{}, m.emitPeerTransferError(prog, mirrorSessionID, cErr)
		}
		return models.SFTPPeerTransferResult{}, codedErr(sftpErrCode(cErr), diagDomainSFTP, "peer.src_sftp", start, cErr)
	}
	defer cleanupSrc()

	if effectiveSrcSessionID != srcSessionID {
		srcSessionID = effectiveSrcSessionID
		m.registerPeerTransfer(xferID, srcSessionID, dstSessionID, cancelXfer)
		if srcSessionID != "" && prog.SessionID != srcSessionID {
			prog.SessionID = srcSessionID
		}
		if dstSessionID != "" && dstSessionID != prog.SessionID {
			mirrorSessionID = dstSessionID
		} else {
			mirrorSessionID = ""
		}
		if srcSessionID != "" {
			stopPeerWatch()
			peerStopCh, stopPeerWatch = mergePeerSessionStops(xferCtx, cancelXfer, m.SessionStopCh(srcSessionID), dstStop)
		}
	}

	dstSC, dstHostKey, cleanupDst, err := m.resolvePeerDestSFTP(xferCtx, req)
	if err != nil {
		cErr := normalizeCancelErr(err)
		if errors.Is(cErr, errTransferCanceled) {
			return models.SFTPPeerTransferResult{}, m.emitPeerTransferError(prog, mirrorSessionID, cErr)
		}
		return models.SFTPPeerTransferResult{}, codedErr(sftpErrCode(cErr), diagDomainSFTP, "peer.dst_sftp", start, cErr)
	}
	defer cleanupDst()

	sameEndpoint := (dstSessionID != "" && srcSessionID != "" && dstSessionID == srcSessionID) ||
		(srcMeta.serverID != "" && srcMeta.serverID == dstHostKey.serverID) ||
		(srcMeta.endpoint == dstHostKey.endpoint)

	for _, sp := range cleanSrcPaths {
		dp := path.Join(dstDir, path.Base(sp))
		if sameEndpoint && (sp == dp || strings.HasPrefix(dp+"/", sp+"/")) {
			return models.SFTPPeerTransferResult{}, diag.New(diag.ErrRPCArgs, diagDomainSFTP, "peer.self_overwrite", "源路径与目标路径相同，禁止覆盖自身")
		}
	}

	origSrcPaths := cleanSrcPaths
	srcDirs := uniqueParentDirs(origSrcPaths)
	var movedCount int
	if sameEndpoint && req.DeleteSource {
		remaining, movedPaths, mvErr := trySameEndpointMove(srcSC, cleanSrcPaths, dstDir)
		for _, mp := range movedPaths {
			if srcSessionID != "" {
				m.invalidateDirTreeCache(srcSessionID, mp)
			}
		}
		if len(movedPaths) > 0 && dstSessionID != "" {
			m.invalidateDirTreeCache(dstSessionID, dstDir)
		}
		if mvErr != nil {
			return models.SFTPPeerTransferResult{}, m.emitPeerTransferError(prog, mirrorSessionID, normalizeCancelErr(mvErr))
		}
		movedCount = len(movedPaths)
		if len(remaining) == 0 {
			m.emit("sftp:peer-done", map[string]any{
				"transferId":       xferID,
				"srcSessionId":     srcSessionID,
				"srcServerId":      srcMeta.serverID,
				"srcDirs":          srcDirs,
				"dstSessionId":     dstSessionID,
				"dstServerId":      dstHostKey.serverID,
				"dstDir":           dstDir,
				"filesTransferred": movedCount,
				"bytesTransferred": int64(0),
				"moved":            true,
			})
			return models.SFTPPeerTransferResult{FilesTransferred: movedCount, DstDir: dstDir, Moved: true}, nil
		}
		cleanSrcPaths = remaining
	}

	var plan []peerWorkItem
	var totalBytes int64
	for _, sp := range cleanSrcPaths {
		dp := path.Join(dstDir, path.Base(sp))
		if err := collectPeerTransferPlan(xferCtx, srcSC, sp, dp, 0, map[string]bool{}, &plan, &totalBytes, req.DeleteSource); err != nil {
			cErr := normalizeCancelErr(err)
			if errors.Is(cErr, errTransferCanceled) {
				return models.SFTPPeerTransferResult{}, m.emitPeerTransferError(prog, mirrorSessionID, cErr)
			}
			return models.SFTPPeerTransferResult{}, codedErr(sftpErrCode(cErr), diagDomainSFTP, "peer.scan", start, cErr)
		}
	}

	if err := xferCtx.Err(); err != nil {
		return models.SFTPPeerTransferResult{}, m.emitPeerTransferError(prog, mirrorSessionID, normalizeCancelErr(err))
	}

	if err := dstSC.MkdirAll(dstDir); err != nil {
		return models.SFTPPeerTransferResult{}, codedErr(sftpErrCode(err), diagDomainSFTP, "peer.mkdir", start, fmt.Errorf("创建目标目录 %s 失败: %w", dstDir, err))
	}

	prog.Total = totalBytes
	tracker := newProgressTracker(m, &prog, peerStopCh, xferCtx)
	tracker.mirrorSessionID = mirrorSessionID
	tracker.emitInitial()

	var doneBytes atomic.Int64
	heartbeatStop := make(chan struct{})
	var heartbeatWg sync.WaitGroup
	var stopHeartbeatOnce sync.Once
	stopHeartbeat := func() {
		stopHeartbeatOnce.Do(func() {
			close(heartbeatStop)
		})
		heartbeatWg.Wait()
	}
	heartbeatWg.Add(1)
	go func() {
		defer heartbeatWg.Done()
		ticker := time.NewTicker(peerSFTPMaxProgressInterval)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatStop:
				return
			case <-xferCtx.Done():
				return
			case <-ticker.C:
				tracker.emitPeriodicPeer(&doneBytes)
			}
		}
	}()
	defer stopHeartbeat()

	var res models.SFTPPeerTransferResult
	res.DstDir = dstDir
	res.FilesTransferred = movedCount

	for _, item := range plan {
		if err := tracker.checkCanceled(); err != nil {
			stopHeartbeat()
			if dstSessionID != "" {
				m.invalidateDirTreeCache(dstSessionID, dstDir)
			}
			return res, m.emitPeerTransferError(tracker.snapshot(), mirrorSessionID, err)
		}
		if item.isDir {
			if err := dstSC.MkdirAll(item.dstPath); err != nil {
				stopHeartbeat()
				return res, m.emitPeerTransferError(tracker.snapshot(), mirrorSessionID, fmt.Errorf("创建远程目录 %s 失败: %w", item.dstPath, err))
			}
			if perm := item.mode.Perm(); perm != 0 {
				_ = dstSC.Chmod(item.dstPath, perm)
			}
			continue
		}

		tracker.setPeerFile(path.Base(item.srcPath), item.srcPath, item.dstPath, &doneBytes)

		nBytes, fErr := streamPeerRegularFile(xferCtx, srcSC, dstSC, item, &doneBytes, tracker)
		if fErr != nil {
			stopHeartbeat()
			if dstSessionID != "" {
				m.invalidateDirTreeCache(dstSessionID, dstDir)
			}
			return res, m.emitPeerTransferError(tracker.snapshot(), mirrorSessionID, normalizeCancelErr(fErr))
		}
		res.FilesTransferred++
		res.BytesTransferred += nBytes
	}

	stopHeartbeat()
	if req.DeleteSource {
		allDeleted, warn := m.deletePeerSources(srcSessionID, srcSC, cleanSrcPaths)
		res.Moved = allDeleted
		res.SourceDeleteWarn = warn
		if srcSessionID != "" {
			for _, sp := range cleanSrcPaths {
				m.invalidateDirTreeCache(srcSessionID, sp)
			}
		}
	}
	if dstSessionID != "" {
		m.invalidateDirTreeCache(dstSessionID, dstDir)
	}

	snap := tracker.snapshot()
	snap.Transferred = res.BytesTransferred
	if snap.Total < res.BytesTransferred {
		snap.Total = res.BytesTransferred
	}
	snap.Percent = 100
	snap.Status = "done"
	m.emitTransferForSessions(snap, mirrorSessionID)
	m.emit("sftp:peer-done", map[string]any{
		"transferId":       xferID,
		"srcSessionId":     srcSessionID,
		"srcServerId":      srcMeta.serverID,
		"srcDirs":          srcDirs,
		"dstSessionId":     dstSessionID,
		"dstServerId":      dstHostKey.serverID,
		"dstDir":           dstDir,
		"filesTransferred": res.FilesTransferred,
		"bytesTransferred": res.BytesTransferred,
		"moved":            res.Moved,
	})
	diagInfo(diagDomainSFTP, "peer.transfer", start, diagDetailf("files=%d bytes=%d", res.FilesTransferred, res.BytesTransferred))
	return res, nil
}

func (m *Manager) getSFTPWithContext(ctx context.Context, sessionID string) (*sftp.Client, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	type res struct {
		sc  *sftp.Client
		err error
	}
	ch := make(chan res, 1)
	go func() {
		sc, err := m.getSFTP(sessionID)
		ch <- res{sc: sc, err: err}
	}()
	select {
	case r := <-ch:
		return r.sc, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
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
	if err := ctx.Err(); err != nil {
		return nil, peerTargetMeta{}, nil, err
	}
	dstSessID := strings.TrimSpace(req.DstSessionID)
	if dstSessID != "" {
		if dstSess := m.getSession(dstSessID); dstSess != nil {
			dstSess.mu.Lock()
			info := dstSess.info
			closed := dstSess.closed || dstSess.userClosed
			dstSess.mu.Unlock()
			if !closed {
				sc, err := m.getSFTPWithContext(ctx, dstSessID)
				if err == nil && sc != nil {
					meta := peerTargetMeta{
						serverID: info.ServerID,
						endpoint: peerEndpointIdentity(info.ServerID, info.Host, info.Port, info.Username),
					}
					return sc, meta, func() {}, nil
				}
				if ctx.Err() != nil {
					return nil, peerTargetMeta{}, nil, ctx.Err()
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
	strictCut bool,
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
			if strictCut {
				return fmt.Errorf("剪切不支持损坏的符号链接或特殊文件: %s", srcPath)
			}
			return nil
		}
		targetInfo, stErr := srcSC.Stat(srcPath)
		if stErr != nil {
			if strictCut {
				return fmt.Errorf("剪切不支持损坏的符号链接或特殊文件: %s", srcPath)
			}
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
			if err := collectPeerTransferPlan(ctx, srcSC, path.Join(srcPath, cName), path.Join(dstPath, cName), depth+1, nextAncestors, plan, totalBytes, strictCut); err != nil {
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
		return nil
	}
	if strictCut {
		return fmt.Errorf("剪切不支持损坏的符号链接或特殊文件: %s", srcPath)
	}
	return nil
}

type peerPipeProgressReader struct {
	r         io.Reader
	size      int64
	doneBytes *atomic.Int64
	tracker   *progressTracker
}

func (pr *peerPipeProgressReader) Size() int64 {
	return pr.size
}

func (pr *peerPipeProgressReader) Read(p []byte) (int, error) {
	if err := pr.tracker.checkCanceled(); err != nil {
		return 0, err
	}
	n, err := pr.r.Read(p)
	if n > 0 {
		pr.tracker.addPeer(int64(n), pr.doneBytes)
	}
	if err == nil {
		if cErr := pr.tracker.checkCanceled(); cErr != nil {
			return n, cErr
		}
	}
	return n, err
}

func streamPeerRegularFile(
	xferCtx context.Context,
	srcSC, dstSC *sftp.Client,
	item peerWorkItem,
	doneBytes *atomic.Int64,
	tracker *progressTracker,
) (int64, error) {
	if err := tracker.checkCanceled(); err != nil {
		return 0, err
	}
	parent := path.Dir(item.dstPath)
	if parent != "" && parent != "/" && parent != "." {
		_ = dstSC.MkdirAll(parent)
	}
	srcFile, err := srcSC.Open(item.srcPath)
	if err != nil {
		return 0, fmt.Errorf("打开源文件 %s 失败: %w", item.srcPath, err)
	}
	defer srcFile.Close()

	var existingPerm os.FileMode
	if existingSt, stErr := dstSC.Lstat(item.dstPath); stErr == nil && existingSt.Mode().IsRegular() {
		existingPerm = existingSt.Mode().Perm()
	}

	baseName := path.Base(item.dstPath)
	tmpPath := path.Join(parent, fmt.Sprintf(".gssh-tmp-%s-%s", baseName, uuid.NewString()[:8]))
	dstFile, oErr := dstSC.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	usingTemp := true
	if oErr != nil {
		if cErr := tracker.checkCanceled(); cErr != nil {
			return 0, cErr
		}
		if isSFTPConnError(oErr) {
			return 0, oErr
		}
		dstFile, oErr = dstSC.OpenFile(item.dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if oErr != nil {
			return 0, fmt.Errorf("创建目标文件 %s 失败: %w", item.dstPath, oErr)
		}
		usingTemp = false
	}

	pr, pw := io.Pipe()
	watchStop := make(chan struct{})
	go func() {
		select {
		case <-xferCtx.Done():
			_ = pr.CloseWithError(errTransferCanceled)
			_ = pw.CloseWithError(errTransferCanceled)
		case <-watchStop:
		}
	}()

	readErrCh := make(chan error, 1)
	go func() {
		_, rErr := srcFile.WriteTo(pw)
		if rErr != nil {
			_ = pw.CloseWithError(rErr)
		} else {
			_ = pw.Close()
		}
		readErrCh <- rErr
	}()

	conc := uploadConcurrency(item.size)
	nWritten, wErr := dstFile.ReadFromWithConcurrency(&peerPipeProgressReader{
		r:         pr,
		size:      item.size,
		doneBytes: doneBytes,
		tracker:   tracker,
	}, conc)
	if wErr != nil {
		_ = pr.CloseWithError(wErr)
	} else {
		_ = pr.Close()
	}
	rErr := <-readErrCh
	close(watchStop)
	closeErr := dstFile.Close()

	var streamErr error
	switch {
	case tracker.checkCanceled() != nil:
		streamErr = tracker.checkCanceled()
	case wErr != nil:
		streamErr = wErr
	case rErr != nil:
		streamErr = rErr
	case closeErr != nil:
		streamErr = closeErr
	}
	if streamErr != nil {
		if usingTemp {
			_ = dstSC.Remove(tmpPath)
		}
		return nWritten, streamErr
	}

	perm := item.mode.Perm()
	if perm == 0 {
		perm = existingPerm
	}
	if usingTemp {
		if perm != 0 {
			_ = dstSC.Chmod(tmpPath, perm)
		}
		if renErr := renameRemote(dstSC, tmpPath, item.dstPath, true); renErr != nil {
			_ = dstSC.Remove(tmpPath)
			if cErr := tracker.checkCanceled(); cErr != nil {
				return nWritten, cErr
			}
			return nWritten, fmt.Errorf("提交目标文件 %s 失败: %w", item.dstPath, renErr)
		}
	} else if perm != 0 {
		_ = dstSC.Chmod(item.dstPath, perm)
	}
	return nWritten, nil
}
