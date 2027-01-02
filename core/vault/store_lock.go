package vault

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/yellowdking/1001SSH/core/crypto"
	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

func clearVaultDataSecrets(d *models.VaultData) {
	if d == nil {
		return
	}
	clear(d.Servers)
	clear(d.SSHKeys)
	clear(d.Shortcuts)
	clear(d.Templates)
	clear(d.Tunnels)
	clear(d.Tombstones)
	clear(d.History)
	clear(d.SetipProfiles)
	clear(d.SetipCombos)
	d.Servers = []models.ServerConfig{}
	d.SSHKeys = []models.SSHKeyRecord{}
	d.Shortcuts = []models.CommandShortcut{}
	d.Templates = []models.BuiltinTemplate{}
	d.Tunnels = []models.TunnelRule{}
	d.Tombstones = nil
	d.History = []models.CommandRecord{}
	d.SetipProfiles = map[string]models.SetipServerConfig{}
	d.SetipCombos = []models.SetipComboPreset{}
	d.Settings.SyncRelayURL = ""
	d.Settings.AppProxyPassword = ""
	d.WebDAV = models.WebDAVSyncConfig{}

	d.Sync.MasterSeedB64U = ""
	d.Sync.DeviceID = ""
	d.Sync.DeviceName = ""
	d.Sync.LocalLabel = ""
	d.Sync.ReplayWatermarkTS = 0
	d.Sync.OfficialRelayUnlocked = false
	if d.Sync.CustomRelay != nil {
		d.Sync.CustomRelay.AccessKey = ""
		clear(d.Sync.CustomRelay.SPKIPins)
		*d.Sync.CustomRelay = envelope.RelayProfile{}
		d.Sync.CustomRelay = nil
	}
	for k, dev := range d.Sync.Devices {
		dev.OutboundDepositToken = ""
		dev.InboundTokenHash = ""
		dev.InboundTokenID = ""
		dev.RelayOrigin = ""
		dev.PendingTokenDelete = false
		d.Sync.Devices[k] = envelope.DeviceCard{}
	}
	clear(d.Sync.Devices)
	d.Sync.Devices = map[string]envelope.DeviceCard{}
	clear(d.Sync.PendingTokenDeletes)
	d.Sync.PendingTokenDeletes = nil
	clear(d.Sync.SeenMsgs)
	d.Sync.SeenMsgs = map[string]envelope.SeenMsgEntry{}
}

func (s *Store) LockState() models.VaultLockState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ver := s.data.Version
	if ver <= 0 {
		ver = vaultSchemaVersion
	}
	return models.VaultLockState{
		Locked:        s.locked,
		HasPassword:   s.hasPassword,
		VaultPath:     s.filePath,
		SchemaVersion: ver,
	}
}

func (s *Store) IsLocked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.locked
}

// Lock flushes any pending debounced changes, zeroes cached master key material
// and in-memory secrets, and returns a password-protected store to the locked state.
func (s *Store) Lock() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if !s.hasPassword {
		return diag.New(diag.ErrVaultLocked, diagDomain, "lock", "未设置解锁密码，无法手动锁定配置文件")
	}
	return s.lockInternalLocked()
}

// LockBiometric locks the store regardless of whether a user password is set
// (mobile app lock via Face ID / Touch ID without a master password).
func (s *Store) LockBiometric() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	return s.lockInternalLocked()
}

func (s *Store) lockInternalLocked() error {
	start := time.Now()
	if s.locked {
		return nil
	}
	if s.flushTimer != nil {
		s.flushTimer.Stop()
		s.flushTimer = nil
	}
	if s.dirty {
		if err := s.saveLocked(); err != nil {
			return recErr("lock", start, err)
		}
	}
	clear(s.pwKey)
	clear(s.pwSalt)
	s.pwKey = nil
	s.pwSalt = nil
	clearVaultDataSecrets(&s.data)
	s.locked = true
	if s.syncKS != nil {
		s.syncKS.ClearRAMCaches()
	}
	recInfo("lock", start, "locked")
	return nil
}

func (s *Store) decryptAndDecodeWithKey(raw []byte, password string) (models.VaultData, []byte, []byte, error) {
	plain, pwSalt, pwKey, err := s.enc.OpenWithPasswordAndKey(raw, password)
	if err != nil {
		return models.VaultData{}, nil, nil, err
	}
	defer clear(plain)

	loaded := models.VaultData{
		Settings: models.AppSettings{
			AutoHealthCheck: true,
		},
	}
	if err := json.Unmarshal(plain, &loaded); err != nil {
		clear(pwKey)
		clear(pwSalt)
		return models.VaultData{}, nil, nil, fmt.Errorf("解析配置文件失败: %w", err)
	}
	return loaded, pwSalt, pwKey, nil
}

// Unlock decrypts a locked vault into memory using the user's password (or the
// device key alone when no password is set, e.g. after LockBiometric), falling back to
// vault.gsv.bak if vault.gsv is missing or corrupted after an interrupted swap.
func (s *Store) Unlock(password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if !s.locked {
		return nil
	}
	start := time.Now()
	if s.hasPassword && password == "" {
		return recErr("unlock", start, diag.New(diag.ErrVaultBadPassword, diagDomain, "unlock", "请输入配置解锁密码"))
	}
	if !s.hasPassword {
		password = ""
	}
	err := s.unlockLocked(password)
	if err != nil {
		return recErr("unlock", start, err)
	}
	recInfo("unlock", start, "unlocked")
	return nil
}

func (s *Store) unlockLocked(password string) error {

	bakPath := vaultBackupPath(s.filePath)
	var (
		loaded models.VaultData
		pwSalt []byte
		pwKey  []byte
	)

	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("读取配置文件失败: %w", err)
		}
		bakRaw, bakErr := os.ReadFile(bakPath)
		if bakErr != nil || len(bakRaw) == 0 {
			return fmt.Errorf("读取配置文件失败: %w", err)
		}
		var decErr error
		loaded, pwSalt, pwKey, decErr = s.decryptAndDecodeWithKey(bakRaw, password)
		if decErr != nil {
			return unlockDecErr(decErr)
		}
		if renameErr := os.Rename(bakPath, s.filePath); renameErr != nil {
			if writeErr := writeFileAtomic(s.filePath, bakRaw); writeErr != nil {
				clear(pwKey)
				clear(pwSalt)
				return fmt.Errorf("恢复备份配置文件失败: %w", writeErr)
			}
		}
	} else {
		var decErr error
		loaded, pwSalt, pwKey, decErr = s.decryptAndDecodeWithKey(raw, password)
		if decErr != nil {
			recovered := false
			if bakRaw, bakErr := os.ReadFile(bakPath); bakErr == nil && len(bakRaw) > 0 {
				if bakLoaded, bakSalt, bakKey, bakDecErr := s.decryptAndDecodeWithKey(bakRaw, password); bakDecErr == nil {
					if writeErr := writeFileAtomic(s.filePath, bakRaw); writeErr != nil {
						clear(bakKey)
						clear(bakSalt)
						return fmt.Errorf("恢复备份配置文件失败: %w", writeErr)
					}
					loaded, pwSalt, pwKey = bakLoaded, bakSalt, bakKey
					recovered = true
				}
			}
			if !recovered {
				return unlockDecErr(decErr)
			}
			recInfo("corrupt-recover", time.Time{}, "restored from backup")
		}
	}

	fromVer := loaded.Version
	normalizeVault(&loaded)
	if fromVer < vaultSchemaVersion {
		recInfo("migrate", time.Time{}, fmt.Sprintf("schema v%d -> v%d", fromVer, vaultSchemaVersion))
	}
	clear(s.pwKey)
	clear(s.pwSalt)
	s.data = loaded
	s.pwSalt = pwSalt
	s.pwKey = pwKey
	s.hasPassword = len(pwSalt) > 0 && len(pwKey) > 0
	s.locked = false
	if s.syncKS != nil {
		s.syncKS.ResetMinSeenAtCache()
	}
	return nil
}

func unlockDecErr(decErr error) error {
	if errors.Is(decErr, crypto.ErrWrongPassword) {
		return diag.New(diag.ErrVaultBadPassword, diagDomain, "unlock", "解锁密码不正确，请重试")
	}
	return diag.Wrap(diag.ErrVaultCorrupt, diagDomain, "unlock", "解密配置文件失败", decErr)
}

// VerifyPassword checks password against the currently loaded vault key material
// without modifying lock state (used by desktop session-preserving screen lock).
func (s *Store) VerifyPassword(password string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return errVaultClosed
	}
	if !s.hasPassword {
		return nil
	}
	if password == "" {
		return diag.New(diag.ErrVaultBadPassword, diagDomain, "unlock", "请输入配置解锁密码")
	}
	if s.locked || len(s.pwSalt) == 0 || len(s.pwKey) == 0 {
		return errVaultLocked
	}
	checkKey, _, err := crypto.DerivePasswordKey(password, s.pwSalt)
	if err != nil {
		return diag.New(diag.ErrVaultBadPassword, diagDomain, "unlock", "解锁密码不正确，请重试")
	}
	match := subtle.ConstantTimeCompare(checkKey, s.pwKey) == 1
	clear(checkKey)
	if !match {
		return diag.New(diag.ErrVaultBadPassword, diagDomain, "unlock", "解锁密码不正确，请重试")
	}
	return nil
}

// SetPassword sets, changes, or removes (when newPassword == "") the custom vault encryption password.
func (s *Store) SetPassword(currentPassword, newPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return diag.New(diag.ErrVaultLocked, diagDomain, "set-password", "请先解锁配置文件后再修改密码")
	}

	if s.hasPassword {
		if currentPassword == "" || len(s.pwSalt) == 0 || len(s.pwKey) == 0 {
			return errors.New("当前密码不正确")
		}
		checkKey, _, err := crypto.DerivePasswordKey(currentPassword, s.pwSalt)
		if err != nil {
			return errors.New("当前密码不正确")
		}
		match := subtle.ConstantTimeCompare(checkKey, s.pwKey) == 1
		clear(checkKey)
		if !match {
			return errors.New("当前密码不正确")
		}
	}

	var newKey, newSalt []byte
	if newPassword != "" {
		var err error
		newKey, newSalt, err = crypto.DerivePasswordKey(newPassword, nil)
		if err != nil {
			return err
		}
	}

	prevSalt := s.pwSalt
	prevKey := s.pwKey
	prevHasPassword := s.hasPassword

	s.pwSalt = newSalt
	s.pwKey = newKey
	s.hasPassword = newPassword != ""

	if err := s.saveLocked(); err != nil {
		s.pwSalt = prevSalt
		s.pwKey = prevKey
		s.hasPassword = prevHasPassword
		clear(newKey)
		clear(newSalt)
		return err
	}
	s.reencryptSnapshotsLocked(prevHasPassword, prevSalt, prevKey)
	clear(prevKey)
	clear(prevSalt)
	if newPassword == "" {
		recInfo("set-password", time.Time{}, "password removed")
	} else {
		recInfo("set-password", time.Time{}, "password set")
	}
	return nil
}
