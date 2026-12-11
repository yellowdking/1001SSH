package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/vault"
)

func readBackupFileBounded(selected string) ([]byte, error) {
	f, err := os.Open(selected)
	if err != nil {
		return nil, fmt.Errorf("读取备份文件失败: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("读取备份文件失败: %w", err)
	}
	if info.IsDir() {
		return nil, errors.New("所选路径是目录")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("所选路径不是普通文件")
	}
	if info.Size() > vault.MaxBackupFileBytes {
		return nil, errors.New("备份文件超过 16 MiB 限制")
	}
	raw, err := io.ReadAll(io.LimitReader(f, vault.MaxBackupFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取备份文件失败: %w", err)
	}
	if int64(len(raw)) > vault.MaxBackupFileBytes {
		clear(raw)
		return nil, errors.New("备份文件超过 16 MiB 限制")
	}
	return raw, nil
}

func writeBackupFileAtomic(savePath string, data []byte) error {
	dir := filepath.Dir(savePath)
	tmpFile, err := os.CreateTemp(dir, ".1001ssh-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("写入备份文件失败: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("写入备份文件失败: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("写入备份文件失败: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("写入备份文件失败: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("写入备份文件失败: %w", err)
	}
	if err := os.Rename(tmpPath, savePath); err != nil {
		return fmt.Errorf("保存备份文件失败: %w", err)
	}
	cleanupTmp = false
	return nil
}

func localBackupDeviceLabel() string {
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}
	return "Desktop"
}

func (a *App) ExportConfigBackupDialog(password string) (models.BackupExportResult, error) {
	store, _, ctx, err := a.unlockedDeps()
	if err != nil {
		return models.BackupExportResult{}, err
	}
	if ctx == nil {
		return models.BackupExportResult{}, errors.New("应用上下文尚未就绪")
	}
	savePath, err := runtime.SaveFileDialog(ctx, runtime.SaveDialogOptions{
		Title:           "导出配置",
		DefaultFilename: fmt.Sprintf("1001ssh-backup-%s.json", time.Now().Format("20060102-150405")),
		Filters: []runtime.FileFilter{
			{DisplayName: "JSON 配置文件 (*.json)", Pattern: "*.json"},
			{DisplayName: "所有文件 (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil {
		return models.BackupExportResult{}, err
	}
	if strings.TrimSpace(savePath) == "" {
		return models.BackupExportResult{Cancelled: true}, nil
	}

	store, _, _, err = a.unlockedDeps()
	if err != nil {
		return models.BackupExportResult{}, err
	}
	raw, res, err := store.ExportBackupBytes(localBackupDeviceLabel(), password)
	if err != nil {
		return models.BackupExportResult{}, err
	}
	defer clear(raw)

	if err := writeBackupFileAtomic(savePath, raw); err != nil {
		return models.BackupExportResult{}, err
	}
	res.FilePath = savePath
	return res, nil
}

func (a *App) PickConfigBackupDialog() (models.BackupFilePickResult, error) {
	_, _, ctx, err := a.unlockedDeps()
	if err != nil {
		return models.BackupFilePickResult{}, err
	}
	if ctx == nil {
		return models.BackupFilePickResult{}, errors.New("应用上下文尚未就绪")
	}
	selected, err := runtime.OpenFileDialog(ctx, runtime.OpenDialogOptions{
		Title: "选择备份文件",
		Filters: []runtime.FileFilter{
			{DisplayName: "JSON 配置文件 (*.json)", Pattern: "*.json"},
			{DisplayName: "所有文件 (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil {
		return models.BackupFilePickResult{}, err
	}
	if strings.TrimSpace(selected) == "" {
		return models.BackupFilePickResult{Cancelled: true}, nil
	}

	if err := a.ensureUnlocked(); err != nil {
		return models.BackupFilePickResult{}, err
	}
	raw, err := readBackupFileBounded(selected)
	if err != nil {
		return models.BackupFilePickResult{}, err
	}
	defer clear(raw)

	info, err := vault.InspectBackupBytes(raw)
	if err != nil {
		return models.BackupFilePickResult{}, err
	}
	return models.BackupFilePickResult{
		FilePath: selected,
		FileName: filepath.Base(selected),
		Inspect:  &info,
	}, nil
}

func (a *App) ImportConfigBackupFromPath(filePath, password, mode string) (models.SyncImportSummary, error) {
	store, sshMgr, _, err := a.unlockedDeps()
	if err != nil {
		return models.SyncImportSummary{}, err
	}
	cleanPath := strings.TrimSpace(filePath)
	if cleanPath == "" {
		return models.SyncImportSummary{}, errors.New("未选择备份文件")
	}
	raw, err := readBackupFileBounded(cleanPath)
	if err != nil {
		return models.SyncImportSummary{}, err
	}
	defer clear(raw)

	if strings.EqualFold(strings.TrimSpace(mode), "overwrite") {
		sshMgr.StopAllTunnels()
	}
	sum, err := store.ImportBackupBytes(raw, password, mode)
	if err != nil {
		return models.SyncImportSummary{}, err
	}
	reconcileAppTunnels(store, sshMgr)
	return sum, nil
}
