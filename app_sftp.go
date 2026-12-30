package main

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/sshclient"
	"github.com/yellowdking/1001SSH/internal/dragout"
)

func (a *App) SFTPList(sessionID, remotePath string) (models.SFTPListResult, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SFTPListResult{}, err
	}
	return sshMgr.SFTPList(sessionID, remotePath)
}

func (a *App) SFTPMkdir(sessionID, remotePath string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return sshMgr.SFTPMkdir(sessionID, remotePath)
}

func (a *App) SFTPRename(sessionID, oldPath, newPath string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return sshMgr.SFTPRename(sessionID, oldPath, newPath)
}

func (a *App) SFTPDelete(sessionID, remotePath string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return sshMgr.SFTPDelete(sessionID, remotePath)
}

func (a *App) SFTPAlignPermissions(sessionID, remotePath string) (string, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return "", err
	}
	return sshMgr.SFTPAlignPermissions(sessionID, remotePath)
}

func parseOctalFileMode(raw string) (os.FileMode, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0o"), "0O")
	if s == "" {
		return 0, errors.New("请输入有效的八进制权限（如 0644 或 0755）")
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o7777 {
		return 0, errors.New("无效的八进制权限")
	}
	return os.FileMode(v), nil
}

func (a *App) SFTPChmod(sessionID, remotePath, modeOctal string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	mode, err := parseOctalFileMode(modeOctal)
	if err != nil {
		return err
	}
	return sshMgr.Chmod(sessionID, remotePath, mode)
}

type SFTPDragOutItem struct {
	Path  string `json:"path"`
	Name  string `json:"name"`
	IsDir bool   `json:"isDir"`
}

type SFTPDragOutResult struct {
	Cancelled  bool     `json:"cancelled"`
	TargetDir  string   `json:"targetDir,omitempty"`
	Count      int      `json:"count"`
	SavedPaths []string `json:"savedPaths,omitempty"`
}

func (a *App) SFTPDragOutDownload(sessionID string, items []SFTPDragOutItem) (SFTPDragOutResult, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return SFTPDragOutResult{}, err
	}
	if len(items) == 0 {
		return SFTPDragOutResult{Cancelled: true}, nil
	}
	targetDir, insideApp, err := dragout.ResolveDropTargetDir()
	if err != nil {
		return SFTPDragOutResult{}, err
	}
	if insideApp || targetDir == "" {
		return SFTPDragOutResult{Cancelled: true}, nil
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return SFTPDragOutResult{}, err
	}

	res := SFTPDragOutResult{TargetDir: targetDir}
	for _, item := range items {
		if strings.TrimSpace(item.Path) == "" {
			continue
		}
		if err := a.ensureUnlocked(); err != nil {
			return res, err
		}
		if item.IsDir {
			n, dlErr := sshMgr.SFTPDownloadPacked(sessionID, item.Path, targetDir)
			if dlErr != nil {
				return res, dlErr
			}
			res.Count += max(n, 1)
			res.SavedPaths = append(res.SavedPaths, filepath.Join(targetDir, dragout.SanitizeLocalFileName(path.Base(item.Path))))
			continue
		}
		fileName := item.Name
		if strings.TrimSpace(fileName) == "" {
			fileName = path.Base(item.Path)
		}
		dest := filepath.Join(targetDir, dragout.SanitizeLocalFileName(fileName))
		if dlErr := sshMgr.SFTPDownload(sessionID, item.Path, dest); dlErr != nil {
			return res, dlErr
		}
		res.Count++
		res.SavedPaths = append(res.SavedPaths, dest)
	}
	return res, nil
}

func (a *App) SFTPExtractArchive(sessionID, remotePath string) (string, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return "", err
	}
	return sshMgr.SFTPExtractArchive(sessionID, remotePath)
}

func (a *App) SFTPReadTextFile(sessionID, remotePath string) (models.RemoteFileContent, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.RemoteFileContent{}, err
	}
	return sshMgr.SFTPReadTextFile(sessionID, remotePath)
}

func (a *App) SFTPWriteTextFile(sessionID, remotePath, content string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return sshMgr.SFTPWriteTextFile(sessionID, remotePath, content)
}

func (a *App) SFTPCompress(sessionID, remoteDir string, names []string, format string) (string, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return "", err
	}
	return sshMgr.SFTPCompress(sessionID, remoteDir, names, format)
}

func (a *App) SFTPDownloadFolderDialog(sessionID, remotePath string) (map[string]any, error) {
	_, sshMgr, ctx, err := a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, errors.New("应用上下文尚未就绪")
	}
	dir, err := runtime.OpenDirectoryDialog(ctx, runtime.OpenDialogOptions{
		Title: "选择保存文件夹的目标本地目录",
	})
	if err != nil || dir == "" {
		return map[string]any{"cancelled": true}, err
	}
	_, sshMgr, _, err = a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	count, err := sshMgr.SFTPDownloadPacked(sessionID, remotePath, dir)
	if err != nil {
		return nil, err
	}
	return map[string]any{"cancelled": false, "localDir": dir, "fileCount": count}, nil
}

func (a *App) SFTPUploadDialog(sessionID, remoteDir string) (int, error) {
	_, _, ctx, err := a.unlockedDeps()
	if err != nil {
		return 0, err
	}
	if ctx == nil {
		return 0, errors.New("应用上下文尚未就绪")
	}
	files, err := runtime.OpenMultipleFilesDialog(ctx, runtime.OpenDialogOptions{
		Title: "选择要上传到服务器的文件",
	})
	if err != nil || len(files) == 0 {
		return 0, err
	}
	return a.SFTPUploadFiles(sessionID, files, remoteDir)
}

func (a *App) SFTPUploadFiles(sessionID string, localPaths []string, remoteDir string) (int, error) {
	return a.SFTPUploadPaths(sessionID, localPaths, remoteDir)
}

func (a *App) SFTPUploadPaths(sessionID string, localPaths []string, remoteDir string) (int, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return 0, err
	}
	cleanDir := path.Clean(strings.TrimSpace(remoteDir))
	if cleanDir == "" || cleanDir == "." || strings.ContainsRune(remoteDir, 0) {
		return 0, errors.New("无效的远程目录路径")
	}
	uploaded := 0
	var firstNonRegularErr error
	for _, rawPath := range localPaths {
		localPath := strings.TrimSpace(rawPath)
		if localPath == "" {
			continue
		}
		if err := a.ensureUnlocked(); err != nil {
			return uploaded, err
		}
		info, statErr := os.Lstat(localPath)
		if statErr != nil {
			return uploaded, statErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if firstNonRegularErr == nil {
				firstNonRegularErr = errors.New("已跳过符号链接")
			}
			continue
		}
		if info.IsDir() {
			n, dirErr := a.uploadLocalDirectoryRecursive(sshMgr, sessionID, localPath, cleanDir)
			uploaded += n
			if dirErr != nil {
				return uploaded, dirErr
			}
			continue
		}
		if !info.Mode().IsRegular() {
			if firstNonRegularErr == nil {
				firstNonRegularErr = errors.New("仅支持上传普通文件或文件夹")
			}
			continue
		}
		if err := sshMgr.SFTPUpload(sessionID, localPath, cleanDir); err != nil {
			return uploaded, err
		}
		uploaded++
	}
	if uploaded == 0 && firstNonRegularErr != nil {
		return 0, firstNonRegularErr
	}
	return uploaded, nil
}

func (a *App) uploadLocalDirectoryRecursive(sshMgr *sshclient.Manager, sessionID, localDir, remoteParentDir string) (int, error) {
	if err := a.ensureUnlocked(); err != nil {
		return 0, err
	}
	baseName := filepath.Base(filepath.Clean(localDir))
	if baseName == "" || baseName == "." || baseName == ".." || baseName == string(filepath.Separator) {
		return 0, errors.New("无效的本地文件夹路径")
	}
	targetRemoteDir := path.Join(remoteParentDir, baseName)
	if err := sshMgr.SFTPMkdir(sessionID, targetRemoteDir); err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(localDir)
	if err != nil {
		return 0, err
	}
	uploaded := 0
	for _, entry := range entries {
		if err := a.ensureUnlocked(); err != nil {
			return uploaded, err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		childLocal := filepath.Join(localDir, entry.Name())
		if entry.IsDir() {
			n, subErr := a.uploadLocalDirectoryRecursive(sshMgr, sessionID, childLocal, targetRemoteDir)
			uploaded += n
			if subErr != nil {
				return uploaded, subErr
			}
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return uploaded, infoErr
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := sshMgr.SFTPUpload(sessionID, childLocal, targetRemoteDir); err != nil {
			return uploaded, err
		}
		uploaded++
	}
	return uploaded, nil
}

func (a *App) SFTPDownloadDialog(sessionID, remotePath string) (string, error) {
	_, sshMgr, ctx, err := a.unlockedDeps()
	if err != nil {
		return "", err
	}
	if ctx == nil {
		return "", errors.New("应用上下文尚未就绪")
	}
	savePath, err := runtime.SaveFileDialog(ctx, runtime.SaveDialogOptions{
		Title:           "保存下载文件",
		DefaultFilename: path.Base(remotePath),
	})
	if err != nil || savePath == "" {
		return "", err
	}
	_, sshMgr, _, err = a.unlockedDeps()
	if err != nil {
		return "", err
	}
	if err := sshMgr.SFTPDownload(sessionID, remotePath, savePath); err != nil {
		return "", err
	}
	return savePath, nil
}

func (a *App) CancelSFTPTransfer(transferID string) error {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	sshMgr.CancelSFTPTransfer(transferID)
	return nil
}

func (a *App) SFTPTransferToServer(req models.SFTPPeerTransferRequest) (models.SFTPPeerTransferResult, error) {
	_, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SFTPPeerTransferResult{}, err
	}
	return sshMgr.SFTPTransferBetweenServers(a.bgContext(), req)
}
