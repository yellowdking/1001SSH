package main

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/sshclient"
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
