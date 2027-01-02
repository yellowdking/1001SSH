package engine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yellowdking/1001SSH/core/crypto"
	"github.com/yellowdking/1001SSH/core/diag"
	"github.com/yellowdking/1001SSH/core/dockerproxy"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/setip"
	"github.com/yellowdking/1001SSH/core/sshclient"
	"github.com/yellowdking/1001SSH/core/syncsvc"
	"github.com/yellowdking/1001SSH/core/vault"
	"github.com/yellowdking/1001SSH/core/webdavsync"
)

const (
	iosMemoryLimitBytes = 256 << 20 // 256 MiB
	defaultAppVersion   = "2.11.5"
	composeCheckTTL     = 3 * time.Minute
)

var (
	closedBgCtx = func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}()

	tmpEnvMu         sync.Mutex
	origTmpDir       string
	hadOrigTmpDir    bool
	origTmpCaptured  bool
	tmpOverrideStack []tmpOverrideEntry
)

type tmpOverrideEntry struct {
	owner *Engine
	dir   string
}

type rpcResponse struct {
	OK        bool   `json:"ok"`
	Data      any    `json:"data,omitempty"`
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"errorCode,omitempty"`
}

func okJSON(data any) string {
	raw, err := json.Marshal(rpcResponse{OK: true, Data: data})
	if err != nil {
		return errJSON(err)
	}
	return string(raw)
}

func errJSON(err error) string {
	msg := "未知错误"
	if err != nil && strings.TrimSpace(err.Error()) != "" {
		msg = err.Error()
	}
	raw, _ := json.Marshal(rpcResponse{OK: false, Error: msg, ErrorCode: string(diag.CodeOf(err))})
	return string(raw)
}

func decodePayload(payloadJSON string, dst any) error {
	trimmed := strings.TrimSpace(payloadJSON)
	if trimmed == "" || trimmed == "{}" || trimmed == "null" {
		return nil
	}
	if err := json.Unmarshal([]byte(trimmed), dst); err != nil {
		return diag.Wrap(diag.ErrRPCArgs, "rpc", "decode", "参数无效", err)
	}
	return nil
}

type Engine struct {
	lifecycleMu       sync.Mutex
	mu                sync.RWMutex
	initialized       bool
	dataDir           string
	tempDir           string
	overrodeTmpDir    bool
	deviceName        string
	vaultPath         string
	platformRepo      string
	appVersion        string
	knownHostsPath    string
	protector         crypto.KeyProtector
	store             *vault.Store
	sshMgr            *sshclient.Manager
	syncMgr           *syncsvc.Manager
	webdavMgr         *webdavsync.Manager
	syncCache         *syncsvc.PreviewCache
	events            *eventQueue
	inboxMu           sync.Mutex
	inboxFetchRunning bool
	inboxFetchDirty   bool
	inboxWg           sync.WaitGroup
	inboxEpoch        atomic.Uint64
	bgCtx             context.Context
	bgCancel          context.CancelFunc
	shortcutMu        sync.Mutex
	shortcutRunners   map[string]*sessionShortcutRunner
	composeCheckMu    sync.Mutex
	composeChecked    map[string]time.Time
}

func NewEngine() *Engine {
	e := &Engine{
		events:          newEventQueue(),
		syncCache:       syncsvc.NewPreviewCache(),
		shortcutRunners: make(map[string]*sessionShortcutRunner),
		composeChecked:  make(map[string]time.Time),
	}
	e.syncMgr = syncsvc.NewManager(e.handleSyncEvent, e.buildSyncPreview)
	e.syncMgr.SetPreviewClearer(e.clearStagedSyncPreview)
	e.webdavMgr = webdavsync.NewManager(
		e.currentStore,
		defaultAppVersion,
		func(view models.WebDAVSyncView) {
			e.events.push("webdav:status", view)
		},
	)
	return e
}

func (e *Engine) currentStore() *vault.Store {
	e.mu.RLock()
	s := e.store
	e.mu.RUnlock()
	return s
}

func (e *Engine) bindStoreHooks(store *vault.Store) {
	if store == nil {
		return
	}
	store.SetConfigMutationHook(func() {
		if e.webdavMgr != nil {
			e.webdavMgr.ScheduleAutoSync()
		}
	})
}

func parseKeyHex32(rawHex string) ([]byte, error) {
	clean := strings.TrimSpace(rawHex)
	if len(clean) != 64 {
		return nil, diag.New(diag.ErrRPCArgs, "engine", "init", "deviceKeyHex 必须为 64 位十六进制密钥")
	}
	key, err := hex.DecodeString(clean)
	if err != nil || len(key) != 32 {
		return nil, diag.New(diag.ErrRPCArgs, "engine", "init", "deviceKeyHex 十六进制格式无效")
	}
	return key, nil
}

// InitConfig configures Engine.Init. Mobile hosts pass DataDir and DeviceKeyHex
// (hardware-keystore backed); desktop hosts may leave DeviceKeyHex empty to use
// the OS protector and may set VaultPath to keep a legacy vault location.
type InitConfig struct {
	DataDir          string `json:"dataDir"`
	TempDir          string `json:"tempDir"`
	DeviceName       string `json:"deviceName"`
	AppVersion       string `json:"appVersion"`
	DeviceKeyHex     string `json:"deviceKeyHex"`
	PlatformRepo     string `json:"platformRepo"`
	MemoryLimitBytes int64  `json:"memoryLimitBytes"`
	VaultPath        string `json:"vaultPath,omitempty"`
}

// InitSimple is the positional-argument form of Init.
func (e *Engine) InitSimple(dataDir, tempDir, deviceName, appVersion, deviceKeyHex, platformRepo string) string {
	return e.Init(InitConfig{DataDir: dataDir, TempDir: tempDir, DeviceName: deviceName, AppVersion: appVersion, DeviceKeyHex: deviceKeyHex, PlatformRepo: platformRepo})
}

func (e *Engine) Init(cfg InitConfig) string {
	started := time.Now()
	out := e.initInternal(cfg)
	if strings.Contains(out, `"ok":false`) {
		diag.DefaultRecorder().RecordInfo("engine", "init", time.Since(started).Milliseconds(), "init failed")
	} else {
		diag.DefaultRecorder().RecordInfo("engine", "init", time.Since(started).Milliseconds(), "engine ready")
	}
	return out
}

func (e *Engine) initInternal(cfg InitConfig) string {
	dataDir, tempDir, deviceName, appVersion, deviceKeyHex := cfg.DataDir, cfg.TempDir, cfg.DeviceName, cfg.AppVersion, cfg.DeviceKeyHex
	limit := cfg.MemoryLimitBytes
	if limit == 0 && runtime.GOOS == "ios" {
		limit = iosMemoryLimitBytes
	}
	if limit > 0 {
		debug.SetMemoryLimit(limit)
	}

	cleanDataDir := strings.TrimSpace(dataDir)
	vaultPath := strings.TrimSpace(cfg.VaultPath)
	if cleanDataDir == "" && vaultPath == "" {
		dp, dpErr := vault.DefaultVaultPath()
		if dpErr != nil {
			return errJSON(diag.Wrap(diag.ErrRPCArgs, "engine", "init", "dataDir 不能为空", dpErr))
		}
		vaultPath = dp
	}
	if cleanDataDir == "" {
		cleanDataDir = filepath.Dir(vaultPath)
	}
	var protector crypto.KeyProtector
	if strings.TrimSpace(deviceKeyHex) != "" {
		rawKey, err := parseKeyHex32(deviceKeyHex)
		if err != nil {
			return errJSON(err)
		}
		protector, err = crypto.NewRawKeyProtector(rawKey)
		clear(rawKey)
		if err != nil {
			return errJSON(err)
		}
	}

	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	// Cleanly tear down any previous engine instance (and restore previous TMPDIR) before re-initializing.
	e.teardownExistingLocked()

	cleanTemp := strings.TrimSpace(tempDir)
	var setTmp bool
	if cleanTemp != "" {
		if mkErr := os.MkdirAll(cleanTemp, 0o700); mkErr == nil {
			pushTmpDirOverride(e, cleanTemp)
			setTmp = true
		}
	}

	khPath := filepath.Join(cleanDataDir, "ssh", "known_hosts")
	if err := os.MkdirAll(filepath.Dir(khPath), 0o700); err != nil {
		if setTmp {
			popTmpDirOverride(e)
		}
		return errJSON(fmt.Errorf("初始化主机指纹目录失败: %w", err))
	}
	sshclient.SetKnownHostsPath(khPath)

	if vaultPath == "" {
		vaultPath = filepath.Join(cleanDataDir, "gsshconfig", "vault.gsv")
	}

	store, err := vault.Open(vaultPath, protector)
	if err != nil {
		if setTmp {
			popTmpDirOverride(e)
		}
		return errJSON(fmt.Errorf("初始化保险库失败: %w", err))
	}
	e.bindStoreHooks(store)

	sshMgr := sshclient.NewManager(store, e)
	sshMgr.SetKnownHostsPath(khPath)
	sshMgr.SetLifecycleHooks(e.onSessionConnectedHook, e.onCWDDiscoveredHook)

	devName := strings.TrimSpace(deviceName)
	if devName == "" {
		devName = defaultDeviceName()
	}
	ver := strings.TrimSpace(appVersion)
	if ver == "" {
		ver = defaultAppVersion
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())

	e.mu.Lock()
	e.initialized = true
	e.dataDir = cleanDataDir
	e.tempDir = cleanTemp
	e.overrodeTmpDir = setTmp
	e.deviceName = devName
	e.appVersion = ver
	e.vaultPath = vaultPath
	e.platformRepo = strings.TrimSpace(cfg.PlatformRepo)
	e.knownHostsPath = khPath
	e.protector = protector
	e.store = store
	e.sshMgr = sshMgr
	e.bgCtx = bgCtx
	e.bgCancel = bgCancel
	if e.syncCache == nil {
		e.syncCache = syncsvc.NewPreviewCache()
	}
	e.mu.Unlock()

	e.syncMgr.SetDefaultDeviceLabel(devName)
	if e.webdavMgr != nil {
		e.webdavMgr.SetAppVersion(ver)
		if !store.IsLocked() {
			e.webdavMgr.TriggerCatchUpIfNeeded()
		}
	}
	return okJSON(store.LockState())
}

func pushTmpDirOverride(owner *Engine, dir string) {
	tmpEnvMu.Lock()
	defer tmpEnvMu.Unlock()
	if !origTmpCaptured {
		origTmpDir, hadOrigTmpDir = os.LookupEnv("TMPDIR")
		origTmpCaptured = true
	}
	dst := tmpOverrideStack[:0]
	for _, entry := range tmpOverrideStack {
		if entry.owner != owner {
			dst = append(dst, entry)
		}
	}
	tmpOverrideStack = append(dst, tmpOverrideEntry{owner: owner, dir: dir})
	_ = os.Setenv("TMPDIR", dir)
}

func popTmpDirOverride(owner *Engine) {
	tmpEnvMu.Lock()
	defer tmpEnvMu.Unlock()
	dst := tmpOverrideStack[:0]
	for _, entry := range tmpOverrideStack {
		if entry.owner != owner {
			dst = append(dst, entry)
		}
	}
	tmpOverrideStack = dst
	for i := len(tmpOverrideStack) - 1; i >= 0; i-- {
		e := tmpOverrideStack[i]
		if fi, err := os.Stat(e.dir); err == nil && fi.IsDir() {
			_ = os.Setenv("TMPDIR", e.dir)
			return
		}
	}
	if hadOrigTmpDir && origTmpDir != "" {
		if fi, err := os.Stat(origTmpDir); err == nil && fi.IsDir() {
			_ = os.Setenv("TMPDIR", origTmpDir)
			return
		}
	}
	_ = os.Unsetenv("TMPDIR")
}

// Shutdown stops all sessions, background work and closes the vault. The Engine
// can be Init-ed again afterwards.
func (e *Engine) Shutdown() {
	e.teardownExisting()
	diag.DefaultRecorder().RecordInfo("engine", "shutdown", 0, "engine stopped")
}

func (e *Engine) teardownExisting() {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	e.teardownExistingLocked()
}

func (e *Engine) teardownExistingLocked() {
	e.cancelAllShortcutRuns()
	e.resetComposeThrottle()
	e.bumpInboxEpochAndStopRefresh()
	if e.syncMgr != nil {
		e.syncMgr.CloseAllOnLock()
	}
	if e.webdavMgr != nil {
		if cur := e.currentStore(); cur != nil && !cur.IsLocked() {
			e.webdavMgr.ShutdownFlush(3 * time.Second)
		}
		e.webdavMgr.CancelOnLock()
	}

	e.mu.Lock()
	oldCancel := e.bgCancel
	oldSSH := e.sshMgr
	oldStore := e.store
	oldCache := e.syncCache
	oldOverrodeTmp := e.overrodeTmpDir
	e.bgCancel = nil
	e.bgCtx = nil
	e.sshMgr = nil
	e.store = nil
	e.overrodeTmpDir = false
	e.syncCache = syncsvc.NewPreviewCache()
	e.initialized = false
	e.mu.Unlock()

	if oldOverrodeTmp {
		popTmpDirOverride(e)
	}

	if oldCancel != nil {
		oldCancel()
	}
	e.inboxWg.Wait()
	if oldSSH != nil {
		oldSSH.CloseAll()
	}
	if oldCache != nil {
		oldCache.Close()
	}
	if oldStore != nil {
		_ = oldStore.Close()
	}
	e.events.clear()
}

func (e *Engine) bgContext() context.Context {
	e.mu.RLock()
	init := e.initialized
	ctx := e.bgCtx
	e.mu.RUnlock()
	if init && ctx != nil {
		return ctx
	}
	return closedBgCtx
}

func (e *Engine) getAppVersion() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.appVersion != "" {
		return e.appVersion
	}
	return defaultAppVersion
}

func (e *Engine) setipCacheDir() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if strings.TrimSpace(e.dataDir) == "" {
		return ""
	}
	return filepath.Join(e.dataDir, "setip-cache")
}

func cleanComposeWatchDir(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return ""
	}
	return path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
}

func (e *Engine) resetComposeThrottle() {
	e.composeCheckMu.Lock()
	e.composeChecked = make(map[string]time.Time)
	e.composeCheckMu.Unlock()
}

func (e *Engine) clearComposeThrottle(sessionID, dir string) {
	sid := strings.TrimSpace(sessionID)
	rawDir := strings.TrimSpace(dir)
	cleanDir := cleanComposeWatchDir(dir)
	e.composeCheckMu.Lock()
	if e.composeChecked != nil {
		delete(e.composeChecked, sid+"|"+rawDir)
		delete(e.composeChecked, sid+"|"+cleanDir)
	}
	e.composeCheckMu.Unlock()
}

func (e *Engine) tryAcquireComposeThrottle(sessionID, dir string) bool {
	sid := strings.TrimSpace(sessionID)
	cleanDir := cleanComposeWatchDir(dir)
	if sid == "" || cleanDir == "" {
		return false
	}
	key := sid + "|" + cleanDir
	now := time.Now()

	e.composeCheckMu.Lock()
	defer e.composeCheckMu.Unlock()
	if e.composeChecked == nil {
		e.composeChecked = make(map[string]time.Time)
	}
	if last, ok := e.composeChecked[key]; ok && now.Sub(last) < composeCheckTTL {
		return false
	}
	if len(e.composeChecked) > 256 {
		for k, ts := range e.composeChecked {
			if now.Sub(ts) >= composeCheckTTL {
				delete(e.composeChecked, k)
			}
		}
	}
	e.composeChecked[key] = now
	return true
}

func hasComposeFileInEntries(entries []models.SFTPFileEntry) bool {
	for _, ent := range entries {
		if ent.IsDir {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(ent.Name)) {
		case "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml":
			return true
		}
	}
	return false
}

func (e *Engine) onSessionConnectedHook(sessionID, serverID string) {
	bgCtx := e.bgContext()
	if bgCtx.Err() != nil {
		return
	}
	store, sshMgr, err := e.unlockedDeps()
	if err != nil {
		return
	}
	go func() {
		if !store.GetSettings().AutoHealthCheck {
			return
		}
		select {
		case <-bgCtx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
		if store.IsLocked() {
			return
		}
		hCtx, cancel := context.WithTimeout(bgCtx, 10*time.Second)
		defer cancel()
		rep, hErr := sshMgr.OpsHealthCheckCached(hCtx, sessionID, serverID, 10*time.Minute)
		if hErr == nil && hCtx.Err() == nil && !store.IsLocked() && rep.Supported {
			e.events.push("ops:health-report", rep)
		}
	}()

	go func() {
		checkCtx, cancel := context.WithTimeout(bgCtx, 45*time.Second)
		defer cancel()
		summary, sErr := dockerproxy.CheckServerDockerUpdates(
			checkCtx,
			sshMgr,
			sessionID,
			serverID,
			store.GetSettings().EffectiveAppProxy(),
		)
		if sErr == nil && checkCtx.Err() == nil && !store.IsLocked() && summary.DockerAvailable && summary.TotalChecked > 0 {
			e.events.push("docker:update-summary", summary)
		}
	}()

	cfg, ok := store.GetSetipConfig(serverID)
	if !ok || cfg.Mode != models.SetipModeLocal {
		return
	}
	cacheDir := e.setipCacheDir()
	combos := store.ListSetipCombos()
	localStatus := setip.GetCacheStatus(cacheDir, combos)

	// If local cache is older than 10 minutes (and exists on disk), check upstream setip.sh.sha256 & ip-data/manifest.json
	// within 5s so newly published setip versions and fused GeoIP list updates on GitHub are detected on connect.
	var upstreamManifestAt string
	if localStatus.Ready && setip.IsUpstreamCheckDue(cacheDir, 10*time.Minute) {
		proxyCfg := store.GetSettings().EffectiveAppProxy()
		upCtx, cancelUp := context.WithTimeout(bgCtx, 5*time.Second)
		_, updated, _ := setip.CheckUpstreamSetipVersion(upCtx, proxyCfg, cacheDir)
		upstreamManifestAt, _ = setip.FetchUpstreamIPDataManifestAt(upCtx, proxyCfg)
		cancelUp()
		setip.TouchUpstreamCheckedAt(cacheDir)
		if updated {
			localStatus = setip.GetCacheStatus(cacheDir, combos)
		}
	}

	targetVer := setip.NormalizeSetipVersion(localStatus.ScriptVersion)
	if setip.IsSetipVersionOutdated(targetVer, setip.LatestKnownSetipVersion) {
		targetVer = setip.LatestKnownSetipVersion
	}

	// Best-effort quick 5s remote setip version probe, falling back to cfg.LastPushedScriptVersion
	serverVer := setip.NormalizeSetipVersion(cfg.LastPushedScriptVersion)
	if sshMgr != nil && strings.TrimSpace(sessionID) != "" {
		inspectCtx, cancelInspect := context.WithTimeout(bgCtx, 5*time.Second)
		installed, probedVer, pErr := setip.ProbeRemoteSetipVersion(inspectCtx, sshMgr, sessionID, 5*time.Second)
		cancelInspect()
		if pErr == nil {
			if installed && probedVer != "" {
				serverVer = probedVer
			} else if !installed {
				serverVer = ""
			}
		}
	}

	var srvName string
	for _, srv := range store.ListServers() {
		if srv.ID == serverID {
			srvName = srv.Name
			if strings.TrimSpace(srvName) == "" {
				srvName = srv.Host
			}
			break
		}
	}
	if bgCtx.Err() != nil || store.IsLocked() {
		return
	}
	effectiveLocalListAt := localStatus.UpdatedAt
	if upstreamManifestAt != "" && setip.IsTimestampNewer(upstreamManifestAt, effectiveLocalListAt) {
		effectiveLocalListAt = upstreamManifestAt
	}
	listsOutdated := setip.CacheListsNeedUpgrade(cacheDir) ||
		(upstreamManifestAt != "" && setip.IsTimestampNewer(upstreamManifestAt, cfg.LastPushedListAt))
	needsScriptUpgrade := setip.IsSetipVersionOutdated(serverVer, targetVer)
	needsListRefresh := !localStatus.Ready || cfg.LastPushedListAt == "" ||
		setip.IsTimestampNewer(effectiveLocalListAt, cfg.LastPushedListAt) ||
		listsOutdated || needsScriptUpgrade
	e.events.push("setip:sync-prompt", models.SetipSyncPromptEvent{
		SessionID:           sessionID,
		ServerID:            serverID,
		ServerName:          srvName,
		ServerListAt:        cfg.LastPushedListAt,
		LocalListAt:         effectiveLocalListAt,
		ServerScriptVersion: serverVer,
		LocalScriptVersion:  targetVer,
		NeedsScriptUpgrade:  needsScriptUpgrade,
		NeedsListRefresh:    needsListRefresh,
	})
}

func (e *Engine) onCWDDiscoveredHook(sessionID, serverID, dir string, entries []models.SFTPFileEntry) {
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(dir) == "" {
		return
	}
	if !hasComposeFileInEntries(entries) {
		e.events.push("compose:update-cleared", map[string]string{
			"sessionId": sessionID,
			"dir":       dir,
		})
		return
	}
	bgCtx := e.bgContext()
	if bgCtx.Err() != nil {
		return
	}
	store, sshMgr, err := e.unlockedDeps()
	if err != nil {
		return
	}
	if !e.tryAcquireComposeThrottle(sessionID, dir) {
		return
	}
	checkCtx, cancel := context.WithTimeout(bgCtx, 20*time.Second)
	defer cancel()

	prompt, err := dockerproxy.CheckComposeDirUpdates(
		checkCtx,
		sshMgr,
		sessionID,
		serverID,
		dir,
		entries,
		store.GetSettings().EffectiveAppProxy(),
	)
	if err != nil || checkCtx.Err() != nil || store.IsLocked() {
		return
	}
	if prompt != nil && len(prompt.Images) > 0 && cleanComposeWatchDir(sshMgr.GetSessionCWD(sessionID)) == cleanComposeWatchDir(dir) {
		e.events.push("compose:update-available", *prompt)
	}
}

func (e *Engine) readyDeps() (*vault.Store, *sshclient.Manager, error) {
	e.mu.RLock()
	init := e.initialized
	store := e.store
	sshMgr := e.sshMgr
	e.mu.RUnlock()
	if !init || store == nil || sshMgr == nil {
		return nil, nil, diag.New(diag.ErrNotReady, "engine", "ready", "核心尚未初始化")
	}
	return store, sshMgr, nil
}

func (e *Engine) unlockedDeps() (*vault.Store, *sshclient.Manager, error) {
	store, sshMgr, err := e.readyDeps()
	if err != nil {
		return nil, nil, err
	}
	if store.IsLocked() {
		return nil, nil, diag.New(diag.ErrVaultLocked, "engine", "ready", "保险库已锁定，请先解锁")
	}
	return store, sshMgr, nil
}

func (e *Engine) unlockedStore() (*vault.Store, error) {
	store, _, err := e.unlockedDeps()
	return store, err
}

func (e *Engine) WriteInput(sessionID string, data []byte) int {
	_, sshMgr, err := e.unlockedDeps()
	if err != nil {
		return -1
	}
	if len(data) == 0 {
		return 0
	}
	if err := sshMgr.WriteInputBytes(sessionID, data); err != nil {
		return -1
	}
	return 0
}

func (e *Engine) WaitEvents(timeoutMs, maxBatch int) string {
	return e.events.waitJSON(timeoutMs, maxBatch)
}

func (e *Engine) SetSuspended(suspended bool) {
	e.mu.RLock()
	store := e.store
	sshMgr := e.sshMgr
	syncMgr := e.syncMgr
	e.mu.RUnlock()
	if sshMgr != nil {
		sshMgr.SetSuspended(suspended)
	}
	if syncMgr != nil {
		if suspended {
			syncMgr.PauseWatchInbox()
		} else {
			syncMgr.ResumeWatchInbox()
		}
	}
	if suspended && store != nil && !store.IsLocked() {
		if e.webdavMgr != nil {
			e.webdavMgr.ShutdownFlush(3 * time.Second)
		}
		_ = store.Flush()
	} else if !suspended && store != nil && !store.IsLocked() && e.webdavMgr != nil {
		e.webdavMgr.TriggerCatchUpIfNeeded()
	}
}

func (e *Engine) CallJSON(method, payloadJSON string) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = errJSON(fmt.Errorf("内部异常: %v", r))
		}
	}()

	started := time.Now()
	dispatchers := []func(string, string) (any, bool, error){
		e.dispatchVaultRPC, e.dispatchSnapshotsRPC, e.dispatchHostsRPC, e.dispatchKeysRPC,
		e.dispatchTerminalRPC, e.dispatchTunnelsRPC, e.dispatchOpsRPC, e.dispatchBatchRPC,
		e.dispatchToolsRPC, e.dispatchSyncRPC, e.dispatchWebDAVRPC, e.dispatchProxyRPC, e.dispatchSetipRPC, e.dispatchDockerRPC, e.dispatchDiagRPC,
	}
	var data any
	var handled bool
	var err error
	for _, d := range dispatchers {
		if data, handled, err = d(method, payloadJSON); handled {
			break
		}
	}
	if !handled {
		err = diag.New(diag.ErrRPCUnknown, "rpc", method, fmt.Sprintf("未知方法: %s", method))
	}
	if err != nil {
		if !strings.HasPrefix(method, "getDiagnostics") && method != "exportDiagnostics" {
			diag.DefaultRecorder().RecordError("rpc", method, time.Since(started).Milliseconds(), err)
		}
		return errJSON(err)
	}
	return okJSON(data)
}

func defaultDeviceName() string {
	switch runtime.GOOS {
	case "ios":
		return "iPhone"
	case "android":
		return "Android"
	case "windows":
		return "Windows"
	case "darwin":
		return "Mac"
	case "linux":
		return "Linux"
	}
	return "1001SSH"
}
