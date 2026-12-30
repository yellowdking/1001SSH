package sshclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/1001SSH/core/models"
	"golang.org/x/crypto/ssh"
)

type peerTargetMeta struct {
	serverID  string
	endpoint  string
	host      string
	port      int
	username  string
	sshClient *ssh.Client
	hostKey   ssh.PublicKey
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
			var cli *ssh.Client
			var hk ssh.PublicKey
			if dstSess.dialRes != nil {
				cli = dstSess.dialRes.Client
				hk = dstSess.dialRes.PeerHostKey
			}
			dstSess.mu.Unlock()
			if !closed {
				sc, err := m.getSFTPWithContext(ctx, dstSessID)
				if err == nil && sc != nil {
					meta := peerTargetMeta{
						serverID:  info.ServerID,
						endpoint:  peerEndpointIdentity(info.ServerID, info.Host, info.Port, info.Username),
						host:      info.Host,
						port:      defaultPort(info.Port),
						username:  info.Username,
						sshClient: cli,
						hostKey:   hk,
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
		host:     dstCfg.Host,
		port:     defaultPort(dstCfg.Port),
		username: dstCfg.Username,
	}

	dialRes, err := DialServer(ctx, dstCfg, m.store)
	dstCfg.Password = ""
	dstCfg.Proxy.Password = ""
	dstCfg.JumpHost.Password = ""
	if err != nil {
		return nil, peerTargetMeta{}, nil, err
	}
	meta.sshClient = dialRes.Client
	meta.hostKey = dialRes.PeerHostKey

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

func (m *Manager) emitPeerTransferError(prog models.TransferProgress, mirrorSessionID string, err error) error {
	if err != nil && !errors.Is(err, errTransferCanceled) {
		err = codedErr(sftpErrCode(err), diagDomainSFTP, "transfer", time.Time{}, err)
	}
	prog.Status = "error"
	prog.Error = err.Error()
	m.emitTransferForSessions(prog, mirrorSessionID)
	return err
}

func (m *Manager) findLiveSessionByServer(serverID string) (string, *sessionState) {
	id := strings.TrimSpace(serverID)
	if id == "" || m == nil {
		return "", nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for sid, sess := range m.sessions {
		sess.mu.Lock()
		match := sess.info.ServerID == id && !sess.closed && !sess.userClosed
		sess.mu.Unlock()
		if match {
			return sid, sess
		}
	}
	return "", nil
}

func (m *Manager) resolvePeerSourceSFTP(ctx context.Context, req models.SFTPPeerTransferRequest) (*sftp.Client, peerTargetMeta, string, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, peerTargetMeta{}, "", nil, err
	}
	srcSessID := strings.TrimSpace(req.SrcSessionID)
	if srcSessID != "" {
		if srcSess := m.getSession(srcSessID); srcSess != nil {
			srcSess.mu.Lock()
			info := srcSess.info
			closed := srcSess.closed || srcSess.userClosed
			var cli *ssh.Client
			var hk ssh.PublicKey
			if srcSess.dialRes != nil {
				cli = srcSess.dialRes.Client
				hk = srcSess.dialRes.PeerHostKey
			}
			srcSess.mu.Unlock()
			if !closed {
				sc, err := m.getSFTPWithContext(ctx, srcSessID)
				if err == nil && sc != nil {
					meta := peerTargetMeta{
						serverID:  info.ServerID,
						endpoint:  peerEndpointIdentity(info.ServerID, info.Host, info.Port, info.Username),
						host:      info.Host,
						port:      defaultPort(info.Port),
						username:  info.Username,
						sshClient: cli,
						hostKey:   hk,
					}
					return sc, meta, srcSessID, func() {}, nil
				}
				if ctx.Err() != nil {
					return nil, peerTargetMeta{}, "", nil, ctx.Err()
				}
				if strings.TrimSpace(req.SrcServerID) == "" {
					if err != nil {
						return nil, peerTargetMeta{}, "", nil, err
					}
					return nil, peerTargetMeta{}, "", nil, errors.New("源会话 SFTP 未就绪")
				}
			}
		}
		if strings.TrimSpace(req.SrcServerID) == "" {
			return nil, peerTargetMeta{}, "", nil, errors.New("源会话不存在或已关闭")
		}
	}

	srcServerID := strings.TrimSpace(req.SrcServerID)
	if srcServerID == "" {
		return nil, peerTargetMeta{}, "", nil, errors.New("源会话不能为空")
	}

	if altSessID, altSess := m.findLiveSessionByServer(srcServerID); altSess != nil {
		altSess.mu.Lock()
		info := altSess.info
		var cli *ssh.Client
		var hk ssh.PublicKey
		if altSess.dialRes != nil {
			cli = altSess.dialRes.Client
			hk = altSess.dialRes.PeerHostKey
		}
		altSess.mu.Unlock()
		sc, err := m.getSFTPWithContext(ctx, altSessID)
		if err == nil && sc != nil {
			meta := peerTargetMeta{
				serverID:  info.ServerID,
				endpoint:  peerEndpointIdentity(info.ServerID, info.Host, info.Port, info.Username),
				host:      info.Host,
				port:      defaultPort(info.Port),
				username:  info.Username,
				sshClient: cli,
				hostKey:   hk,
			}
			return sc, meta, altSessID, func() {}, nil
		}
		if ctx.Err() != nil {
			return nil, peerTargetMeta{}, "", nil, ctx.Err()
		}
	}

	srcCfg, err := m.store.GetServerInternal(srcServerID)
	if err != nil {
		return nil, peerTargetMeta{}, "", nil, err
	}
	meta := peerTargetMeta{
		serverID: srcCfg.ID,
		endpoint: peerEndpointIdentity(srcCfg.ID, srcCfg.Host, srcCfg.Port, srcCfg.Username),
		host:     srcCfg.Host,
		port:     defaultPort(srcCfg.Port),
		username: srcCfg.Username,
	}

	dialRes, err := DialServer(ctx, srcCfg, m.store)
	srcCfg.Password = ""
	srcCfg.Proxy.Password = ""
	srcCfg.JumpHost.Password = ""
	if err != nil {
		return nil, peerTargetMeta{}, "", nil, err
	}
	meta.sshClient = dialRes.Client
	meta.hostKey = dialRes.PeerHostKey

	sftpCtx, cancel := context.WithTimeout(ctx, getSFTPInitTimeout())
	sc, err := newSFTPClientWithContext(sftpCtx, dialRes.Client)
	cancel()
	if err != nil {
		dialRes.Close()
		return nil, peerTargetMeta{}, "", nil, err
	}
	cleanup := func() {
		_ = sc.Close()
		dialRes.Close()
	}
	return sc, meta, "", cleanup, nil
}

func trySameEndpointMove(srcSC *sftp.Client, cleanSrcPaths []string, dstDir string) (remaining []string, movedPaths []string, err error) {
	if mkErr := srcSC.MkdirAll(dstDir); mkErr != nil {
		return nil, nil, fmt.Errorf("创建目标目录 %s 失败: %w", dstDir, mkErr)
	}
	for _, sp := range cleanSrcPaths {
		dp := path.Join(dstDir, path.Base(sp))
		rErr := renameRemote(srcSC, sp, dp, true)
		if rErr == nil {
			movedPaths = append(movedPaths, sp)
			continue
		}
		if isSFTPConnError(rErr) || errors.Is(rErr, os.ErrPermission) || errors.Is(rErr, os.ErrNotExist) {
			return nil, movedPaths, rErr
		}
		remaining = append(remaining, sp)
	}
	return remaining, movedPaths, nil
}

func (m *Manager) deletePeerSources(srcSessionID string, srcSC *sftp.Client, cleanSrcPaths []string) (bool, string) {
	var errs []string
	for _, sp := range cleanSrcPaths {
		var dErr error
		if srcSessionID != "" {
			dErr = m.SFTPDelete(srcSessionID, sp)
		} else {
			info, lErr := srcSC.Lstat(sp)
			if lErr != nil {
				if errors.Is(lErr, os.ErrNotExist) {
					continue
				}
				dErr = lErr
			} else {
				dErr = removeRemoteNodeWithInfo(srcSC, sp, info, false)
			}
		}
		if dErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", path.Base(sp), dErr))
		}
	}
	if len(errs) > 0 {
		return false, "部分源文件删除失败: " + strings.Join(errs, "; ")
	}
	return true, ""
}

func uniqueParentDirs(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		dir := path.Dir(p)
		if !seen[dir] {
			seen[dir] = true
			out = append(out, dir)
		}
	}
	return out
}

func (p *progressTracker) setPeerFile(fileName, srcPath, dstPath string, doneBytes *atomic.Int64) {
	var (
		shouldEmit bool
		snap       models.TransferProgress
	)
	now := time.Now()
	cur := doneBytes.Load()
	p.mu.Lock()
	p.prog.FileName = fileName
	p.prog.LocalPath = srcPath
	p.prog.RemotePath = dstPath
	if cur > p.prog.Transferred {
		p.prog.Transferred = cur
	}
	if p.prog.Total > 0 {
		pct := int(p.prog.Transferred * 100 / p.prog.Total)
		if pct > 100 {
			pct = 100
		}
		p.prog.Percent = pct
	}
	if now.Sub(p.lastEmit) >= peerSFTPMaxProgressInterval {
		p.lastPercent = p.prog.Percent
		p.lastEmit = now
		snap = *p.prog
		shouldEmit = true
	}
	p.mu.Unlock()
	if shouldEmit {
		p.emitSnap(snap)
	}
}

func (p *progressTracker) addPeer(n int64, doneBytes *atomic.Int64) {
	if n <= 0 {
		return
	}
	cur := doneBytes.Add(n)
	var (
		shouldEmit bool
		snap       models.TransferProgress
	)
	now := time.Now()
	p.mu.Lock()
	p.prog.Transferred = cur
	if p.prog.Total > 0 {
		pct := int(cur * 100 / p.prog.Total)
		if pct > 100 {
			pct = 100
		}
		p.prog.Percent = pct
		if (pct != p.lastPercent && (pct == 100 || now.Sub(p.lastEmit) >= transferProgressMinInterval)) ||
			now.Sub(p.lastEmit) >= peerSFTPMaxProgressInterval {
			p.lastPercent = pct
			p.lastEmit = now
			snap = *p.prog
			shouldEmit = true
		}
	} else if now.Sub(p.lastEmit) >= 100*time.Millisecond {
		p.lastEmit = now
		snap = *p.prog
		shouldEmit = true
	}
	p.mu.Unlock()
	if shouldEmit {
		p.emitSnap(snap)
	}
}

func (p *progressTracker) emitPeriodicPeer(doneBytes *atomic.Int64) {
	now := time.Now()
	cur := doneBytes.Load()
	var (
		shouldEmit bool
		snap       models.TransferProgress
	)
	p.mu.Lock()
	if cur > p.prog.Transferred {
		p.prog.Transferred = cur
	}
	if p.prog.Total > 0 {
		pct := int(p.prog.Transferred * 100 / p.prog.Total)
		if pct > 100 {
			pct = 100
		}
		p.prog.Percent = pct
	}
	if p.prog.Status == "running" && now.Sub(p.lastEmit) >= peerSFTPMaxProgressInterval {
		p.lastPercent = p.prog.Percent
		p.lastEmit = now
		snap = *p.prog
		shouldEmit = true
	}
	p.mu.Unlock()
	if shouldEmit {
		p.emitSnap(snap)
	}
}
