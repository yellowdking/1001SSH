package engine

import (
	"encoding/base64"
	"encoding/json"
	"sync"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

const (
	maxTerminalCoalesceBytes = 32 * 1024
	maxEventQueueItems       = 4096
	defaultWaitMaxBatch      = 64
	maxWaitMaxBatch          = 512
)

// CoreEventEnvelope represents a single event element inside the JSON array
// returned by Ssh1001CoreWaitEvents.
type CoreEventEnvelope struct {
	Type            string                             `json:"type"`
	SessionID       string                             `json:"sessionId,omitempty"`
	Path            string                             `json:"path,omitempty"`
	CWD             string                             `json:"cwd,omitempty"`
	Dir             string                             `json:"dir,omitempty"`
	DataB64         string                             `json:"dataB64,omitempty"`
	Session         *models.SessionInfo                `json:"session,omitempty"`
	Progress        *models.TransferProgress           `json:"progress,omitempty"`
	Items           *[]models.SyncInboxItem            `json:"items,omitempty"`
	Status          *models.SyncFlowStatus             `json:"status,omitempty"`
	ServerID        *string                            `json:"serverId,omitempty"`
	Tunnel          *models.TunnelView                 `json:"tunnel,omitempty"`
	SetipPrompt     *models.SetipSyncPromptEvent       `json:"setipPrompt,omitempty"`
	ComposePrompt   *models.ComposeUpdatePrompt        `json:"composePrompt,omitempty"`
	ComposeProgress *models.ComposeUpdateProgressEvent `json:"composeProgress,omitempty"`
	DockerUpdate    *models.DockerUpdateSummary        `json:"dockerUpdate,omitempty"`
	RemoteProxy     *models.RemoteProxyStatus          `json:"remoteProxy,omitempty"`
	ProxyDownload   *models.ProxyDownloadProgressEvent `json:"proxyDownload,omitempty"`
	WebDAV          *models.WebDAVSyncView             `json:"webdav,omitempty"`
	HostOS          *models.HostOSEvent                `json:"hostOs,omitempty"`
	Data            any                                `json:"data,omitempty"`
}

type queuedEvent struct {
	isTerminal bool
	sessionID  string
	rawTerm    []byte
	envelope   CoreEventEnvelope
}

type eventQueue struct {
	mu       sync.Mutex
	items    []queuedEvent
	notifyCh chan struct{}
}

func newEventQueue() *eventQueue {
	return &eventQueue{
		items:    make([]queuedEvent, 0, 64),
		notifyCh: make(chan struct{}, 1),
	}
}

func (q *eventQueue) signalLocked() {
	select {
	case q.notifyCh <- struct{}{}:
	default:
	}
}

func (q *eventQueue) trimOverflowLocked() {
	if len(q.items) < maxEventQueueItems {
		return
	}
	// Prefer dropping oldest terminal:data chunk if queue is saturated, preserving control/status events.
	for i, it := range q.items {
		if it.isTerminal {
			copy(q.items[i:], q.items[i+1:])
			q.items[len(q.items)-1] = queuedEvent{}
			q.items = q.items[:len(q.items)-1]
			return
		}
	}
	copy(q.items[0:], q.items[1:])
	q.items[len(q.items)-1] = queuedEvent{}
	q.items = q.items[:len(q.items)-1]
}

// pushTerminalData appends raw terminal output bytes for sessionID, coalescing
// adjacent terminal:data chunks per sessionId up to 32 KiB without reordering across non-terminal events.
func (q *eventQueue) pushTerminalData(sessionID string, raw []byte) {
	if sessionID == "" || len(raw) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	rem := raw
	// Coalesce into the latest trailing terminal:data item for the same sessionID
	// as long as no non-terminal event sits after it.
	for i := len(q.items) - 1; i >= 0; i-- {
		if !q.items[i].isTerminal {
			break
		}
		if q.items[i].sessionID == sessionID {
			space := maxTerminalCoalesceBytes - len(q.items[i].rawTerm)
			if space > 0 {
				take := min(space, len(rem))
				q.items[i].rawTerm = append(q.items[i].rawTerm, rem[:take]...)
				rem = rem[take:]
			}
			break
		}
	}

	for len(rem) > 0 {
		take := min(maxTerminalCoalesceBytes, len(rem))
		cp := make([]byte, take)
		copy(cp, rem[:take])
		rem = rem[take:]

		q.trimOverflowLocked()
		q.items = append(q.items, queuedEvent{
			isTerminal: true,
			sessionID:  sessionID,
			rawTerm:    cp,
		})
	}
	q.signalLocked()
}

func (q *eventQueue) pushEnvelope(env CoreEventEnvelope) {
	q.mu.Lock()
	q.trimOverflowLocked()
	q.items = append(q.items, queuedEvent{
		isTerminal: false,
		envelope:   env,
	})
	q.signalLocked()
	q.mu.Unlock()
}

func (q *eventQueue) push(eventType string, payload any) {
	if eventType == "" {
		return
	}
	env := CoreEventEnvelope{
		Type: eventType,
		Data: payload,
	}
	switch v := payload.(type) {
	case models.SetipSyncPromptEvent:
		cp := v
		env.SessionID = cp.SessionID
		if cp.ServerID != "" {
			srvID := cp.ServerID
			env.ServerID = &srvID
		}
		env.SetipPrompt = &cp
	case *models.SetipSyncPromptEvent:
		if v != nil {
			cp := *v
			env.SessionID = cp.SessionID
			if cp.ServerID != "" {
				srvID := cp.ServerID
				env.ServerID = &srvID
			}
			env.SetipPrompt = &cp
			env.Data = cp
		}
	case models.ComposeUpdatePrompt:
		cp := v
		env.SessionID = cp.SessionID
		env.Dir = cp.Dir
		env.Path = cp.Dir
		if cp.ServerID != "" {
			srvID := cp.ServerID
			env.ServerID = &srvID
		}
		env.ComposePrompt = &cp
	case *models.ComposeUpdatePrompt:
		if v != nil {
			cp := *v
			env.SessionID = cp.SessionID
			env.Dir = cp.Dir
			env.Path = cp.Dir
			if cp.ServerID != "" {
				srvID := cp.ServerID
				env.ServerID = &srvID
			}
			env.ComposePrompt = &cp
			env.Data = cp
		}
	case models.ComposeUpdateProgressEvent:
		cp := v
		env.SessionID = cp.SessionID
		env.Dir = cp.Dir
		env.Path = cp.Dir
		env.ComposeProgress = &cp
	case *models.ComposeUpdateProgressEvent:
		if v != nil {
			cp := *v
			env.SessionID = cp.SessionID
			env.Dir = cp.Dir
			env.Path = cp.Dir
			env.ComposeProgress = &cp
			env.Data = cp
		}
	case models.DockerUpdateSummary:
		cp := v
		env.SessionID = cp.SessionID
		if cp.ServerID != "" {
			srvID := cp.ServerID
			env.ServerID = &srvID
		}
		env.DockerUpdate = &cp
	case *models.DockerUpdateSummary:
		if v != nil {
			cp := *v
			env.SessionID = cp.SessionID
			if cp.ServerID != "" {
				srvID := cp.ServerID
				env.ServerID = &srvID
			}
			env.DockerUpdate = &cp
			env.Data = cp
		}
	case models.RemoteProxyStatus:
		cp := v
		env.SessionID = cp.SessionID
		env.RemoteProxy = &cp
	case *models.RemoteProxyStatus:
		if v != nil {
			cp := *v
			env.SessionID = cp.SessionID
			env.RemoteProxy = &cp
			env.Data = cp
		}
	case models.ProxyDownloadProgressEvent:
		cp := v
		env.SessionID = cp.SessionID
		env.Path = cp.DestPath
		env.ProxyDownload = &cp
	case *models.ProxyDownloadProgressEvent:
		if v != nil {
			cp := *v
			env.SessionID = cp.SessionID
			env.Path = cp.DestPath
			env.ProxyDownload = &cp
			env.Data = cp
		}
	case models.WebDAVSyncView:
		cp := v
		env.WebDAV = &cp
	case *models.WebDAVSyncView:
		if v != nil {
			cp := *v
			env.WebDAV = &cp
			env.Data = cp
		}
	case map[string]string:
		env.SessionID = v["sessionId"]
		env.Dir = v["dir"]
		p := v["path"]
		if p == "" {
			p = v["dir"]
		}
		env.Path = p
	}
	q.pushEnvelope(env)
}

func (q *eventQueue) clear() {
	q.mu.Lock()
	clear(q.items)
	q.items = q.items[:0]
	q.signalLocked()
	q.mu.Unlock()
}

func (q *eventQueue) popBatch(maxBatch int) []CoreEventEnvelope {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return nil
	}
	if maxBatch <= 0 {
		maxBatch = defaultWaitMaxBatch
	} else if maxBatch > maxWaitMaxBatch {
		maxBatch = maxWaitMaxBatch
	}
	n := min(maxBatch, len(q.items))
	out := make([]CoreEventEnvelope, n)
	for i := 0; i < n; i++ {
		it := q.items[i]
		if it.isTerminal {
			out[i] = CoreEventEnvelope{
				Type:      "terminal:data",
				SessionID: it.sessionID,
				DataB64:   base64.StdEncoding.EncodeToString(it.rawTerm),
			}
		} else {
			out[i] = it.envelope
		}
		q.items[i] = queuedEvent{}
	}
	remaining := len(q.items) - n
	if remaining == 0 {
		q.items = q.items[:0]
	} else {
		copy(q.items[:remaining], q.items[n:])
		clear(q.items[remaining:])
		q.items = q.items[:remaining]
		q.signalLocked()
	}
	return out
}

func (q *eventQueue) waitJSON(timeoutMs, maxBatch int) string {
	batch := q.popBatch(maxBatch)
	if len(batch) == 0 && timeoutMs > 0 {
		timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
		select {
		case <-q.notifyCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
		batch = q.popBatch(maxBatch)
	}
	if len(batch) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// EmitTerminalData implements sshclient.TerminalDataSink to enqueue raw PTY chunks
// directly without intermediate Base64 encode/decode allocations.
func (e *Engine) EmitTerminalData(sessionID string, chunk []byte) {
	if sessionID == "" || len(chunk) == 0 {
		return
	}
	e.events.pushTerminalData(sessionID, chunk)
}

// Emit implements sshclient.EventSink for Engine.
func (e *Engine) Emit(eventName string, data ...any) {
	if len(data) == 0 {
		return
	}
	switch eventName {
	case "terminal:data":
		if m, ok := data[0].(map[string]string); ok {
			sid := m["sessionId"]
			b64 := m["data"]
			if sid != "" && b64 != "" {
				if decoded, err := base64.StdEncoding.DecodeString(b64); err == nil && len(decoded) > 0 {
					e.events.pushTerminalData(sid, decoded)
				}
			}
		}
	case "session:cwd":
		if m, ok := data[0].(map[string]string); ok {
			sid := m["sessionId"]
			p := m["path"]
			if p == "" {
				p = m["cwd"]
			}
			if sid != "" && p != "" {
				e.events.pushEnvelope(CoreEventEnvelope{
					Type:      "session:cwd",
					SessionID: sid,
					Path:      p,
					CWD:       p,
				})
			}
		}
	case "autocomplete:dir-ready":
		if m, ok := data[0].(map[string]string); ok {
			sid := m["sessionId"]
			p := m["path"]
			if sid != "" && p != "" {
				e.events.pushEnvelope(CoreEventEnvelope{
					Type:      "autocomplete:dir-ready",
					SessionID: sid,
					Path:      p,
				})
			}
		}
	case "session:status":
		if info, ok := data[0].(models.SessionInfo); ok {
			cp := info
			e.events.pushEnvelope(CoreEventEnvelope{
				Type:    "session:status",
				Session: &cp,
			})
		}
	case "host:os":
		if ev, ok := data[0].(models.HostOSEvent); ok {
			cp := ev
			e.events.pushEnvelope(CoreEventEnvelope{
				Type:   "host:os",
				HostOS: &cp,
			})
		}
	case "sftp:progress":
		if prog, ok := data[0].(models.TransferProgress); ok {
			cp := prog
			if cp.Status == "done" {
				cp.Status = "completed"
			}
			e.events.pushEnvelope(CoreEventEnvelope{
				Type:     "sftp:progress",
				Progress: &cp,
			})
		}
	case "command:recorded":
		if rec, ok := data[0].(*models.CommandRecord); ok && rec != nil {
			srvID := rec.ServerID
			e.events.pushEnvelope(CoreEventEnvelope{
				Type:     "history:updated",
				ServerID: &srvID,
			})
		}
	case "sftp:peer-done":
		if m, ok := data[0].(map[string]any); ok {
			sid, _ := m["dstSessionId"].(string)
			if sid == "" {
				sid, _ = m["srcSessionId"].(string)
			}
			dstDir, _ := m["dstDir"].(string)
			e.events.pushEnvelope(CoreEventEnvelope{
				Type:      "sftp:peer-done",
				SessionID: sid,
				Path:      dstDir,
			})
		}
	case "tunnel:status":
		if tv, ok := data[0].(models.TunnelView); ok {
			cp := tv
			e.events.pushEnvelope(CoreEventEnvelope{
				Type:   "tunnel:status",
				Tunnel: &cp,
			})
		}
	case "proxy:session-status":
		switch v := data[0].(type) {
		case models.RemoteProxyStatus:
			e.events.push("proxy:session-status", v)
		case *models.RemoteProxyStatus:
			if v != nil {
				e.events.push("proxy:session-status", *v)
			}
		}
	case "proxy:download-progress":
		switch v := data[0].(type) {
		case models.ProxyDownloadProgressEvent:
			e.events.push("proxy:download-progress", v)
		case *models.ProxyDownloadProgressEvent:
			if v != nil {
				e.events.push("proxy:download-progress", *v)
			}
		}
	}
}

func (e *Engine) handleSyncEvent(eventName string, payload any) {
	switch eventName {
	case "sync:flow_status":
		if st, ok := payload.(models.SyncFlowStatus); ok {
			cp := st
			e.events.pushEnvelope(CoreEventEnvelope{
				Type:   "sync:flow",
				Status: &cp,
			})
		}
	case "sync:inbox_updated":
		e.triggerInboxRefresh()
	}
}

func (e *Engine) bumpInboxEpoch() {
	e.inboxMu.Lock()
	e.inboxEpoch.Add(1)
	e.inboxMu.Unlock()
}

func (e *Engine) bumpInboxEpochAndStopRefresh() {
	e.inboxMu.Lock()
	e.inboxEpoch.Add(1)
	e.inboxFetchDirty = false
	e.inboxMu.Unlock()
}

func (e *Engine) triggerInboxRefresh() {
	e.inboxMu.Lock()
	if e.inboxFetchRunning {
		e.inboxFetchDirty = true
		e.inboxMu.Unlock()
		return
	}
	e.inboxFetchRunning = true
	e.inboxFetchDirty = false
	e.inboxWg.Add(1)
	e.inboxMu.Unlock()

	go func() {
		defer e.inboxWg.Done()
		for {
			ctx := e.bgContext()
			store, err := e.unlockedStore()
			if err != nil || ctx.Err() != nil {
				e.inboxMu.Lock()
				e.inboxFetchRunning = false
				e.inboxFetchDirty = false
				e.inboxMu.Unlock()
				return
			}

			e.inboxMu.Lock()
			epoch := e.inboxEpoch.Load()
			e.inboxMu.Unlock()

			items, lErr := e.syncMgr.ListInbox(ctx, store)

			e.inboxMu.Lock()
			if lErr == nil && ctx.Err() == nil && !store.IsLocked() && e.inboxEpoch.Load() == epoch {
				if items == nil {
					items = []models.SyncInboxItem{}
				}
				e.events.pushEnvelope(CoreEventEnvelope{
					Type:  "sync:inbox",
					Items: &items,
				})
			}
			if !e.inboxFetchDirty || ctx.Err() != nil || store.IsLocked() {
				e.inboxFetchRunning = false
				e.inboxFetchDirty = false
				e.inboxMu.Unlock()
				return
			}
			e.inboxFetchDirty = false
			e.inboxMu.Unlock()
		}
	}()
}
