package engine

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/yellowdking/GravitySSH/core/models"
)

func (e *Engine) dispatchSFTPRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "sftpList":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.SFTPList(req.SessionID, req.RemotePath)
		return res, true, err

	case "sftpMkdir":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return true, true, sshMgr.SFTPMkdir(req.SessionID, req.RemotePath)

	case "sftpRename":
		var req struct {
			SessionID string `json:"sessionId"`
			OldPath   string `json:"oldPath"`
			NewPath   string `json:"newPath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return true, true, sshMgr.SFTPRename(req.SessionID, req.OldPath, req.NewPath)

	case "sftpDelete":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return true, true, sshMgr.SFTPDelete(req.SessionID, req.RemotePath)

	case "sftpChmod":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
			ModeOctal  string `json:"modeOctal"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		mode, err := parseOctalMode(req.ModeOctal)
		if err != nil {
			return nil, true, err
		}
		return true, true, sshMgr.Chmod(req.SessionID, req.RemotePath, mode)

	case "sftpAlignPermissions":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.SFTPAlignPermissions(req.SessionID, req.RemotePath)
		return res, true, err

	case "sftpReadTextFile":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.SFTPReadTextFile(req.SessionID, req.RemotePath)
		return res, true, err

	case "sftpWriteTextFile":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
			Content    string `json:"content"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		return true, true, sshMgr.SFTPWriteTextFile(req.SessionID, req.RemotePath, req.Content)

	case "sftpUploadFiles":
		var req struct {
			SessionID  string   `json:"sessionId"`
			LocalPaths []string `json:"localPaths"`
			RemoteDir  string   `json:"remoteDir"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		uploaded := 0
		for _, lp := range req.LocalPaths {
			if strings.TrimSpace(lp) == "" {
				continue
			}
			if err := sshMgr.SFTPUpload(req.SessionID, lp, req.RemoteDir); err != nil {
				return uploaded, true, err
			}
			uploaded++
		}
		return uploaded, true, nil

	case "sftpDownloadFile":
		var req struct {
			SessionID     string `json:"sessionId"`
			RemotePath    string `json:"remotePath"`
			LocalDestPath string `json:"localDestPath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := sshMgr.DownloadFile(req.SessionID, req.RemotePath, req.LocalDestPath); err != nil {
			return nil, true, err
		}
		return req.LocalDestPath, true, nil

	case "sftpDownloadFolderArchive":
		var req struct {
			SessionID     string `json:"sessionId"`
			RemotePath    string `json:"remotePath"`
			LocalDestPath string `json:"localDestPath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := sshMgr.DownloadFolderTarGz(req.SessionID, req.RemotePath, req.LocalDestPath); err != nil {
			return nil, true, err
		}
		return req.LocalDestPath, true, nil

	case "sftpCompress":
		var req struct {
			SessionID string   `json:"sessionId"`
			RemoteDir string   `json:"remoteDir"`
			Names     []string `json:"names"`
			Format    string   `json:"format"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		name, err := sshMgr.SFTPCompress(req.SessionID, req.RemoteDir, req.Names, req.Format)
		return name, true, err

	case "sftpExtractArchive":
		var req struct {
			SessionID  string `json:"sessionId"`
			RemotePath string `json:"remotePath"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		msg, err := sshMgr.SFTPExtractArchive(req.SessionID, req.RemotePath)
		return msg, true, err

	case "sftpTransferToServer":
		var req models.SFTPPeerTransferRequest
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.SFTPTransferBetweenServers(e.bgContext(), req)
		return res, true, err

	case "sftpCancelTransfer":
		var req struct {
			TransferID string `json:"transferId"`
			SessionID  string `json:"sessionId"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		id := strings.TrimSpace(req.TransferID)
		if id == "" {
			id = strings.TrimSpace(req.SessionID)
		}
		return sshMgr.CancelSFTPTransfer(id), true, nil

	default:
		return nil, false, nil
	}
}

func parseOctalMode(raw string) (os.FileMode, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0o"), "0O")
	if s == "" {
		return 0, errors.New("请输入有效的八进制权限（如 0755 或 644）")
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o7777 {
		return 0, fmt.Errorf("无效的八进制权限: %s", raw)
	}
	return os.FileMode(v), nil
}
