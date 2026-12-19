package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/vault"
)

const maxSSHKeyFileSize = 256 * 1024

func (a *App) ListSSHKeys() ([]models.SSHKeyMeta, error) {
	store, _, _, err := a.readyDeps()
	if err != nil {
		return nil, err
	}
	if a.isAppLocked(store) {
		return []models.SSHKeyMeta{}, nil
	}
	return store.ListSSHKeys(), nil
}

func (a *App) ImportSSHKeyFromText(name, pemContent, passphrase, comment string) (models.SSHKeyMeta, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.SSHKeyMeta{}, err
	}
	return store.ImportSSHKey(name, pemContent, passphrase, comment)
}

func readSSHKeyFileBytesBounded(selected string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(selected)
	if err != nil {
		return nil, fmt.Errorf("读取密钥文件失败: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("读取密钥文件失败: %w", err)
	}
	if info.IsDir() {
		return nil, errors.New("所选路径是目录，不是有效的 SSH 私钥文件")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("所选路径不是普通文件，无法作为 SSH 私钥读取")
	}
	if info.Size() > maxBytes {
		return nil, errors.New("文件体积过大，不是有效的 SSH 私钥文件")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取密钥文件失败: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		clear(raw)
		return nil, errors.New("文件体积过大，不是有效的 SSH 私钥文件")
	}
	return raw, nil
}

func readSSHKeyFileBounded(selected string, maxBytes int64) (string, error) {
	raw, err := readSSHKeyFileBytesBounded(selected, maxBytes)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return string(raw), nil
}

func (a *App) importSSHKeyFromPath(store *vault.Store, selected, name, passphrase, comment string) (*models.SSHKeyMeta, error) {
	raw, err := readSSHKeyFileBytesBounded(selected, maxSSHKeyFileSize)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	keyName := strings.TrimSpace(name)
	if keyName == "" {
		base := filepath.Base(selected)
		keyName = strings.TrimSpace(strings.TrimSuffix(base, filepath.Ext(base)))
		if keyName == "" {
			keyName = strings.TrimSpace(base)
		}
	}
	meta, err := store.ImportSSHKey(keyName, string(raw), passphrase, comment)
	if err != nil {
		return nil, err
	}
	return &meta, nil
}

func sshKeyOpenDialogOptionsForGOOS(goos, homeDir string) runtime.OpenDialogOptions {
	if goos == "darwin" {
		var defaultDir string
		if homeDir != "" {
			sshDir := filepath.Join(homeDir, ".ssh")
			if info, sErr := os.Stat(sshDir); sErr == nil && info.IsDir() {
				defaultDir = sshDir
			}
		}
		return runtime.OpenDialogOptions{
			Title:            "选择 SSH 私钥文件",
			DefaultDirectory: defaultDir,
			Filters:          nil,
			ShowHiddenFiles:  true,
		}
	}
	return runtime.OpenDialogOptions{
		Title: "选择 SSH 私钥文件",
		Filters: []runtime.FileFilter{
			{DisplayName: "SSH 密钥文件 (*.pem, *.key, id_*)", Pattern: "*.pem;*.key;*.ppk;*"},
			{DisplayName: "所有文件 (*.*)", Pattern: "*.*"},
		},
	}
}

func sshKeyOpenDialogOptions() runtime.OpenDialogOptions {
	home, _ := os.UserHomeDir()
	return sshKeyOpenDialogOptionsForGOOS(goruntime.GOOS, home)
}

func (a *App) ImportSSHKeyFromFile(name, passphrase, comment string) (*models.SSHKeyMeta, error) {
	store, _, ctx, err := a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, errors.New("应用上下文尚未就绪")
	}
	selected, err := runtime.OpenFileDialog(ctx, sshKeyOpenDialogOptions())
	if err != nil {
		return nil, err
	}
	if selected == "" {
		return nil, nil
	}
	store, _, _, err = a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	return a.importSSHKeyFromPath(store, selected, name, passphrase, comment)
}

func (a *App) PickAndReadSSHKeyFile() (map[string]string, error) {
	_, _, ctx, err := a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, errors.New("应用上下文尚未就绪")
	}
	selected, err := runtime.OpenFileDialog(ctx, sshKeyOpenDialogOptions())
	if err != nil {
		return nil, err
	}
	if selected == "" {
		return map[string]string{"cancelled": "true"}, nil
	}
	if err := a.ensureUnlocked(); err != nil {
		return nil, err
	}
	content, err := readSSHKeyFileBounded(selected, maxSSHKeyFileSize)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"cancelled": "false",
		"fileName":  filepath.Base(selected),
		"content":   content,
	}, nil
}

func (a *App) GenerateSSHKey(name, algorithm, passphrase, comment string) (models.SSHKeyMeta, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.SSHKeyMeta{}, err
	}
	return store.GenerateSSHKey(name, algorithm, passphrase, comment)
}

func (a *App) RenameSSHKey(id, name string) (models.SSHKeyMeta, error) {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return models.SSHKeyMeta{}, err
	}
	return store.RenameSSHKey(id, name)
}

func (a *App) DeleteSSHKey(id string) error {
	store, _, _, err := a.unlockedDeps()
	if err != nil {
		return err
	}
	return store.DeleteSSHKey(id)
}

func (a *App) DeploySSHKeyToServers(keyID string, serverIDs []string, newPort int, clearOldKeys bool) ([]models.KeyDeployResult, error) {
	_, sshMgr, ctx, err := a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return sshMgr.DeploySSHKeyToServers(ctx, keyID, serverIDs, newPort, clearOldKeys)
}

func (a *App) UnlockSSHKeyToPassword(keyID string, serverIDs []string, password string) ([]models.KeyDeployResult, error) {
	_, sshMgr, ctx, err := a.unlockedDeps()
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return sshMgr.RestorePasswordLoginForKey(ctx, keyID, serverIDs, password)
}
