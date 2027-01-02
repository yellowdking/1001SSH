package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/pkg/sftp"
	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/vault"
	"golang.org/x/crypto/ssh"
)

type EventSink interface {
	Emit(eventName string, data ...any)
}

type dirCacheEntry struct {
	entries   []models.SFTPFileEntry
	fetchedAt time.Time
	lastSeq   uint64
}

type sftpInitFlight struct {
	done    chan struct{}
	client  *sftp.Client
	err     error
	dialRes *DialResult
}

type transferEntry struct {
	sessionID    string
	dstSessionID string
	cancel       context.CancelFunc
}

type cpuSample struct {
	total uint64
	idle  uint64
}

type netSample struct {
	rx uint64
	tx uint64
}

type sessionState struct {
	mu                    sync.Mutex
	writeMu               sync.Mutex
	statusMu              sync.Mutex
	terminalStatusEmitted bool
	info                  models.SessionInfo
	cancelDial            context.CancelFunc
	pendingDial           *DialResult
	dialRes               *DialResult
	sshSession            *ssh.Session
	stdin                 io.WriteCloser
	sftpClient            *sftp.Client
	sftpInit              *sftpInitFlight
	recorder              *CommandRecorder
	stopCh                chan struct{}
	closed                bool
	userClosed            bool
	lastCols              int
	lastRows              int
	currentDir            string
	osc7Active            bool
	cwdSeq                uint64
	dirCache              map[string]dirCacheEntry
	dirCacheGen           uint64
	dirCacheSeq           uint64
	prevCPU               *cpuSample
	prevNet               *netSample
	prevSampleAt          time.Time
	cachedCores           int
	gpuChecked            bool
	hasGPU                bool
	metricsInFlight       atomic.Bool
	keepAliveInFlight     atomic.Bool
	keepAliveStartedAt    atomic.Int64
	rttProbeInFlight      atomic.Bool
	sshSameFSChecked      bool
	sshSameFS             bool
	cachedContainerNames  []string
	autoEnv               models.SessionAutocompleteEnv
	envProbedAt           time.Time
	envProbeInFlight      atomic.Bool
	cwdProbeDir           string
	bgWg                  sync.WaitGroup
}

type Manager struct {
	mu                 sync.RWMutex
	store              *vault.Store
	events             EventSink
	sessions           map[string]*sessionState
	onSessionConnected func(sessionID, serverID string)
	onCWDDiscovered    func(sessionID, serverID, dir string, entries []models.SFTPFileEntry)
	dirWarmupInFlight  sync.Map
	sftpDial           func(sessionID string) (*sftp.Client, error)
	knownHostsPathFn   func() string
	transferMu         sync.Mutex
	transferCancel     map[string]transferEntry
	tunnelMu           sync.Mutex
	tunnels            map[string]*activeTunnel
	tunnelStarts       map[string]*tunnelStartFlight
	tunnelEpoch        atomic.Uint64
	remoteProxyMu      sync.Mutex
	remoteProxies      map[string]*activeRemoteProxy
	osCacheMu          sync.Mutex
	osCacheLoaded      bool
	osCache            map[string]osCacheEntry
	healthCacheMu      sync.Mutex
	healthCache        map[string]healthCacheEntry
	allowLoopbackTest  bool
	suspended          atomic.Bool
	resumeSeq          atomic.Uint64
}

func NewManager(store *vault.Store, events EventSink) *Manager {
	return &Manager{
		store:          store,
		events:         events,
		sessions:       make(map[string]*sessionState),
		transferCancel: make(map[string]transferEntry),
		tunnels:        make(map[string]*activeTunnel),
		tunnelStarts:   make(map[string]*tunnelStartFlight),
		remoteProxies:  make(map[string]*activeRemoteProxy),
		healthCache:    make(map[string]healthCacheEntry),
	}
}

// SetLifecycleHooks registers optional callbacks invoked asynchronously when an SSH
// session connects or when the session's active CWD entries are discovered/switched.
func (m *Manager) SetLifecycleHooks(
	onConnect func(sessionID, serverID string),
	onCWD func(sessionID, serverID, dir string, entries []models.SFTPFileEntry),
) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onSessionConnected = onConnect
	m.onCWDDiscovered = onCWD
	m.mu.Unlock()
}

func (m *Manager) registerTransfer(transferID, sessionID string, cancel context.CancelFunc) {
	m.registerPeerTransfer(transferID, sessionID, "", cancel)
}

func (m *Manager) registerPeerTransfer(transferID, srcSessionID, dstSessionID string, cancel context.CancelFunc) {
	if m == nil || transferID == "" || cancel == nil {
		return
	}
	m.transferMu.Lock()
	if m.transferCancel == nil {
		m.transferCancel = make(map[string]transferEntry)
	}
	m.transferCancel[transferID] = transferEntry{
		sessionID:    strings.TrimSpace(srcSessionID),
		dstSessionID: strings.TrimSpace(dstSessionID),
		cancel:       cancel,
	}
	m.transferMu.Unlock()
}

func (m *Manager) unregisterTransfer(transferID string) {
	if m == nil || transferID == "" {
		return
	}
	m.transferMu.Lock()
	delete(m.transferCancel, transferID)
	m.transferMu.Unlock()
}

func (m *Manager) cancelSessionTransfers(sessionID string) {
	if m == nil {
		return
	}
	sid := strings.TrimSpace(sessionID)
	m.transferMu.Lock()
	var cancels []context.CancelFunc
	for id, entry := range m.transferCancel {
		if sid == "" || entry.sessionID == sid || (entry.dstSessionID != "" && entry.dstSessionID == sid) {
			if entry.cancel != nil {
				cancels = append(cancels, entry.cancel)
			}
			delete(m.transferCancel, id)
		}
	}
	m.transferMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

// CancelSFTPTransfer cancels an active SFTP transfer by exact transferID, or cancels
// all active transfers belonging to sessionID when id matches a session ID.
func (m *Manager) CancelSFTPTransfer(transferID string) bool {
	id := strings.TrimSpace(transferID)
	if m == nil || id == "" {
		return false
	}
	m.transferMu.Lock()
	var cancels []context.CancelFunc
	if entry, ok := m.transferCancel[id]; ok {
		if entry.cancel != nil {
			cancels = append(cancels, entry.cancel)
		}
	} else {
		for _, entry := range m.transferCancel {
			if entry.sessionID == id || (entry.dstSessionID != "" && entry.dstSessionID == id) {
				if entry.cancel != nil {
					cancels = append(cancels, entry.cancel)
				}
			}
		}
	}
	m.transferMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
	return len(cancels) > 0
}

func (m *Manager) emit(event string, payload any) {
	if m.events != nil {
		m.events.Emit(event, payload)
	}
}

func (m *Manager) emitTransfer(p models.TransferProgress) {
	m.emit("sftp:progress", p)
}

// HasActiveConnections reports whether any SSH session, port-forwarding tunnel,
// or SFTP transfer is currently active so screen lock can keep them alive.
func (m *Manager) HasActiveConnections() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	sessions := make([]*sessionState, 0, len(m.sessions))
	for _, sess := range m.sessions {
		sessions = append(sessions, sess)
	}
	m.mu.RUnlock()
	for _, sess := range sessions {
		sess.mu.Lock()
		open := !sess.closed
		sess.mu.Unlock()
		if open {
			return true
		}
	}
	m.tunnelMu.Lock()
	hasTunnels := len(m.tunnels) > 0
	m.tunnelMu.Unlock()
	if hasTunnels {
		return true
	}
	m.transferMu.Lock()
	hasTransfers := len(m.transferCancel) > 0
	m.transferMu.Unlock()
	return hasTransfers
}

func (m *Manager) TestConnection(ctx context.Context, req models.ServerSaveRequest) (string, error) {
	cfg := &models.ServerConfig{
		ID:             req.ID,
		Name:           req.Name,
		Host:           strings.TrimSpace(req.Host),
		Port:           defaultPort(req.Port),
		Username:       strings.TrimSpace(req.Username),
		AuthType:       req.AuthType,
		Password:       req.Password,
		SSHKeyID:       req.SSHKeyID,
		TimeoutSeconds: req.TimeoutSeconds,
		Proxy: models.ProxyConfig{
			Type:     req.Proxy.Type,
			Host:     strings.TrimSpace(req.Proxy.Host),
			Port:     req.Proxy.Port,
			Username: strings.TrimSpace(req.Proxy.Username),
			Password: req.Proxy.Password,
		},
		JumpHost: models.JumpHostConfig{
			Mode:         req.JumpHost.Mode,
			ServerID:     req.JumpHost.ServerID,
			Host:         strings.TrimSpace(req.JumpHost.Host),
			Port:         req.JumpHost.Port,
			Username:     strings.TrimSpace(req.JumpHost.Username),
			AuthType:     req.JumpHost.AuthType,
			Password:     req.JumpHost.Password,
			SSHKeyID:     req.JumpHost.SSHKeyID,
			UseMainProxy: req.JumpHost.UseMainProxy,
		},
	}

	if req.ID != "" && m.store != nil {
		if existing, err := m.store.GetServerInternal(req.ID); err == nil {
			if req.KeepExistingPassword && cfg.Password == "" {
				cfg.Password = existing.Password
			}
			if req.Proxy.KeepExistingPassword && cfg.Proxy.Password == "" {
				cfg.Proxy.Password = existing.Proxy.Password
			}
			if req.JumpHost.KeepExistingPassword && cfg.JumpHost.Password == "" {
				cfg.JumpHost.Password = existing.JumpHost.Password
			}
		}
	}

	if cfg.Host == "" {
		return "", errors.New("请输入服务器 IP 或域名")
	}
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = 12
	}

	start := time.Now()
	res, err := DialServer(ctx, cfg, m.store)
	cfg.Password = ""
	cfg.Proxy.Password = ""
	cfg.JumpHost.Password = ""
	if err != nil {
		return "", err
	}
	defer res.Close()
	diagInfo(diagDomainSSH, "test.ok", start, "")

	return fmt.Sprintf("已连通 %dms", time.Since(start).Milliseconds()), nil
}

func (m *Manager) Connect(ctx context.Context, serverID string, cols, rows int) (models.SessionInfo, error) {
	srv, err := m.store.GetServerInternal(serverID)
	if err != nil {
		return models.SessionInfo{}, err
	}
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 32
	}

	sessionID := uuid.NewString()
	dialCtx, cancelDial := context.WithCancel(ctx)
	sess := &sessionState{
		info: models.SessionInfo{
			SessionID:  sessionID,
			ServerID:   srv.ID,
			ServerName: srv.Name,
			Host:       srv.Host,
			Port:       defaultPort(srv.Port),
			Username:   srv.Username,
			Status:     "connecting",
			CreatedAt:  time.Now(),
		},
		cancelDial: cancelDial,
		stopCh:     make(chan struct{}),
		lastCols:   cols,
		lastRows:   rows,
		dirCache:   make(map[string]dirCacheEntry),
	}

	sess.recorder = NewCommandRecorder(func(cmd string) {
		m.updateCWDFromCommand(sess, cmd)
		rec, recErr := m.store.RecordCommand(srv.ID, srv.Name, sessionID, cmd)
		if recErr == nil && rec != nil {
			m.emit("command:recorded", rec)
		}
	})
	sess.recorder.SetOSC7Handler(func(cwd string) {
		m.handleOSC7CWD(sess, cwd)
	})
	sess.recorder.SetTmuxMode(srv.TmuxAutoAttach)

	infoSnap := sess.info
	m.mu.Lock()
	m.sessions[sessionID] = sess
	m.mu.Unlock()
	m.emitSessionStatus(sess, infoSnap, false, nil)

	go m.establishSession(dialCtx, sess, srv, cols, rows)
	return infoSnap, nil
}
