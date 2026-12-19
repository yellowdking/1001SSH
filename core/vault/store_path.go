package vault

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const configDirName = "gsshconfig"

// DefaultVaultPath resolves the vault path inside the user's standard OS config directory:
//
//	Windows: %APPDATA%/1001SSH/gsshconfig/vault.gsv
//	macOS:   ~/Library/Application Support/1001SSH/gsshconfig/vault.gsv
//	Linux:   ~/.config/1001SSH/gsshconfig/vault.gsv
//
// If that file does not exist yet, it automatically migrates from legacy locations
// (<exeDir>/gsshconfig/vault.gsv, <exeDir>/config/vault.gsv, %APPDATA%/1001SSH/config/vault.gsv,
// or %APPDATA%/1001SSH/vault.gsv). If the user config directory is unavailable or unwritable,
// it falls back to <exeDir>/gsshconfig/vault.gsv (except inside macOS .app bundles).
func DefaultVaultPath() (string, error) {
	exePath, exeErr := os.Executable()
	exeDir := ""
	if exeErr == nil && exePath != "" {
		if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
			exeDir = filepath.Dir(resolved)
		} else {
			exeDir = filepath.Dir(exePath)
		}
	}
	cfgDir, cfgErr := os.UserConfigDir()
	if cfgErr != nil && exeDir == "" {
		return "", fmt.Errorf("resolve config directory: %w", cfgErr)
	}
	return resolveDefaultVaultPath(exeDir, cfgDir)
}

func resolveDefaultVaultPath(exeDir, userConfigDir string) (string, error) {
	return resolveDefaultVaultPathForOS(runtime.GOOS, exeDir, userConfigDir)
}

func isMacAppBundleExeDir(goos, exeDir string) bool {
	if goos != "darwin" || exeDir == "" {
		return false
	}
	norm := filepath.ToSlash(exeDir)
	return strings.Contains(norm, ".app/Contents/") || strings.HasSuffix(norm, ".app/Contents")
}

func resolveDefaultVaultPathForOS(goos, exeDir, userConfigDir string) (string, error) {
	var legacyCandidates []string
	if exeDir != "" && !isMacAppBundleExeDir(goos, exeDir) {
		legacyCandidates = append(legacyCandidates,
			filepath.Join(exeDir, configDirName, "vault.gsv"),
			filepath.Join(exeDir, "config", "vault.gsv"),
		)
	}
	if userConfigDir != "" {
		legacyCandidates = append(legacyCandidates,
			filepath.Join(userConfigDir, "1001SSH", "config", "vault.gsv"),
			filepath.Join(userConfigDir, "1001SSH", "vault.gsv"),
		)
	}

	if userConfigDir != "" {
		stdDir := filepath.Join(userConfigDir, "1001SSH", configDirName)
		stdPath := filepath.Join(stdDir, "vault.gsv")
		if err := ensureDirWritable(stdDir); err == nil {
			migratedFrom, err := migrateFirstExisting(legacyCandidates, stdPath)
			if err != nil {
				return "", err
			}
			if migratedFrom != "" && filepath.Base(filepath.Dir(migratedFrom)) == configDirName {
				copyLegacySnapshotsBestEffort(filepath.Join(filepath.Dir(migratedFrom), "snapshots"), filepath.Join(stdDir, "snapshots"))
			}
			return stdPath, nil
		}
	}

	if exeDir != "" && !isMacAppBundleExeDir(goos, exeDir) {
		fallbackDir := filepath.Join(exeDir, configDirName)
		fallbackPath := filepath.Join(fallbackDir, "vault.gsv")
		if err := ensureDirWritable(fallbackDir); err == nil {
			if _, err := migrateFirstExisting(legacyCandidates, fallbackPath); err != nil {
				return "", err
			}
			return fallbackPath, nil
		}
	}

	return "", fmt.Errorf("user config dir and fallback config dir are unavailable or not writable")
}

func ensureDirWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	probe, err := os.CreateTemp(dir, ".gsv-write-probe-*")
	if err != nil {
		return err
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

func hasVaultMagic(raw []byte) bool {
	return len(raw) >= 4 && (bytes.Equal(raw[:4], []byte("GSV1")) || bytes.Equal(raw[:4], []byte("GSV2")))
}

func migrateFirstExisting(candidates []string, targetPath string) (string, error) {
	if _, err := os.Stat(targetPath); err == nil {
		return "", nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("stat vault target %s: %w", targetPath, err)
	}
	for _, src := range candidates {
		if src == "" || src == targetPath {
			continue
		}
		raw, err := os.ReadFile(src)
		if err != nil || !hasVaultMagic(raw) {
			continue
		}
		if err := writeFileAtomic(targetPath, raw); err != nil {
			return "", fmt.Errorf("migrate legacy vault from %s to %s: %w", src, targetPath, err)
		}
		return src, nil
	}
	return "", nil
}

func copyLegacySnapshotsBestEffort(srcDir, dstDir string) {
	if srcDir == "" || dstDir == "" || srcDir == dstDir {
		return
	}
	if _, err := os.Stat(dstDir); err == nil {
		return
	}
	ents, err := os.ReadDir(srcDir)
	if err != nil || len(ents) == 0 {
		return
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return
	}
	for _, ent := range ents {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".gsv") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(srcDir, ent.Name()))
		if rErr != nil || !hasVaultMagic(raw) {
			continue
		}
		_ = writeFileAtomic(filepath.Join(dstDir, ent.Name()), raw)
	}
}
