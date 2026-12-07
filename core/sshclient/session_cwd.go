package sshclient

import (
	"path"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
)

const (
	dirCacheTTL        = 20 * time.Second
	maxDirCacheEntries = 64
)

func (m *Manager) getSession(id string) *sessionState {
	m.mu.RLock()
	s := m.sessions[id]
	m.mu.RUnlock()
	return s
}

var closedWarmupCh = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

func (m *Manager) emitSessionCWD(sessionID, cleanPath string) {
	if sessionID == "" || cleanPath == "" {
		return
	}
	m.emit("session:cwd", map[string]string{
		"sessionId": sessionID,
		"path":      cleanPath,
		"cwd":       cleanPath,
	})
}

func (m *Manager) handleOSC7CWD(s *sessionState, cwd string) {
	if m == nil || s == nil || strings.TrimSpace(cwd) == "" {
		return
	}
	clean := cleanAbsPath(cwd)
	s.mu.Lock()
	if s.closed || s.userClosed {
		s.mu.Unlock()
		return
	}
	s.osc7Active = true
	s.cwdSeq++
	changed := s.currentDir != clean
	s.currentDir = clean
	sid := s.info.SessionID
	s.mu.Unlock()

	if changed && sid != "" {
		m.warmDirCacheAsync(sid, clean)
		m.emitSessionCWD(sid, clean)
	}
}

func (m *Manager) SetSessionCWD(sid, remote string) {
	p := strings.TrimSpace(remote)
	s := m.getSession(sid)
	if p == "" || s == nil {
		return
	}
	clean := cleanAbsPath(p)
	s.mu.Lock()
	changed := s.currentDir != clean
	s.currentDir = clean
	s.cwdSeq++
	s.mu.Unlock()
	if changed {
		m.warmDirCacheAsync(sid, clean)
	}
}

func (m *Manager) GetSessionCWD(sid string) string {
	s := m.getSession(sid)
	if s == nil {
		return "/"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.currentDir != "" {
		return s.currentDir
	}
	if s.info.HomeDir != "" {
		return s.info.HomeDir
	}
	return "/"
}

func (m *Manager) GetSessionHomeDir(sid string) string {
	s := m.getSession(sid)
	if s == nil {
		return "/"
	}
	s.mu.Lock()
	h := s.info.HomeDir
	s.mu.Unlock()
	if h == "" {
		return "/"
	}
	return h
}

func sessionDirTargetLocked(s *sessionState, dir string) string {
	home, cur := s.info.HomeDir, s.currentDir
	if home == "" {
		home = "/"
	}
	if cur == "" {
		cur = home
	}
	return resolveRemoteDir(dir, cur, home)
}

func cloneDirEntries(src []models.SFTPFileEntry) []models.SFTPFileEntry {
	out := make([]models.SFTPFileEntry, len(src))
	copy(out, src)
	return out
}

func peekCacheLocked(s *sessionState, target string) ([]models.SFTPFileEntry, bool) {
	c, ok := s.dirCache[target]
	if !ok {
		return nil, false
	}
	if time.Since(c.fetchedAt) >= dirCacheTTL {
		delete(s.dirCache, target)
		return nil, false
	}
	s.dirCacheSeq++
	c.lastSeq = s.dirCacheSeq
	s.dirCache[target] = c
	return cloneDirEntries(c.entries), true
}

func putDirCacheIfGen(s *sessionState, target string, entries []models.SFTPFileEntry, expectedGen uint64) {
	cp := cloneDirEntries(entries)
	now := time.Now()
	s.mu.Lock()
	if !s.closed && !s.userClosed && s.dirCacheGen == expectedGen {
		if s.dirCache == nil {
			s.dirCache = make(map[string]dirCacheEntry)
		}
		for k, v := range s.dirCache {
			if k != target && !v.fetchedAt.IsZero() && now.Sub(v.fetchedAt) >= dirCacheTTL {
				delete(s.dirCache, k)
			}
		}
		s.dirCacheSeq++
		s.dirCache[target] = dirCacheEntry{
			entries:   cp,
			fetchedAt: now,
			lastSeq:   s.dirCacheSeq,
		}
		for len(s.dirCache) > maxDirCacheEntries {
			var (
				evictKey string
				evictEnt dirCacheEntry
				hasEvict bool
			)
			for k, v := range s.dirCache {
				if k == target {
					continue
				}
				if !hasEvict || v.lastSeq < evictEnt.lastSeq ||
					(v.lastSeq == evictEnt.lastSeq && v.fetchedAt.Before(evictEnt.fetchedAt)) {
					evictKey = k
					evictEnt = v
					hasEvict = true
				}
			}
			if !hasEvict {
				break
			}
			delete(s.dirCache, evictKey)
		}
	}
	s.mu.Unlock()
}

func (m *Manager) getDirCacheGen(sid string) (uint64, bool) {
	s := m.getSession(sid)
	if s == nil {
		return 0, false
	}
	s.mu.Lock()
	gen := s.dirCacheGen
	s.mu.Unlock()
	return gen, true
}

func (m *Manager) warmDirCacheAsync(sid, dirPath string) <-chan struct{} {
	if m == nil || sid == "" {
		return nil
	}
	m.mu.RLock()
	s := m.sessions[sid]
	hasDialHook := m.sftpDial != nil
	m.mu.RUnlock()
	if s == nil {
		return nil
	}
	s.mu.Lock()
	target := sessionDirTargetLocked(s, dirPath)
	if cached, ok := peekCacheLocked(s, target); ok {
		isCur := !s.closed && !s.userClosed && target == sessionDirTargetLocked(s, "")
		srvID := s.info.ServerID
		s.mu.Unlock()
		if isCur {
			m.notifyCWDDiscovered(sid, srvID, target, cached)
		}
		return closedWarmupCh
	}
	canWarm := !s.closed && !s.userClosed && (s.sftpClient != nil || (s.dialRes != nil && s.dialRes.Client != nil) || hasDialHook)
	if canWarm {
		s.bgWg.Add(1)
	}
	s.mu.Unlock()
	if !canWarm {
		return nil
	}

	key := sid + "\x00" + target
	ch := make(chan struct{})
	actual, loaded := m.dirWarmupInFlight.LoadOrStore(key, ch)
	if !loaded {
		go func() {
			defer s.bgWg.Done()
			var ready bool
			defer func() {
				m.dirWarmupInFlight.Delete(key)
				close(ch)
				if ready {
					m.emit("autocomplete:dir-ready", map[string]string{
						"sessionId": sid,
						"path":      target,
					})
				}
			}()
			if entries := m.CachedDirEntries(sid, target); entries != nil {
				var (
					isCur        bool
					srvID        string
					cachedCopy   []models.SFTPFileEntry
				)
				s.mu.Lock()
				cachedCopy, ready = peekCacheLocked(s, target)
				if ready && !s.closed && !s.userClosed && target == sessionDirTargetLocked(s, "") {
					isCur = true
					srvID = s.info.ServerID
				}
				s.mu.Unlock()
				if isCur {
					m.notifyCWDDiscovered(sid, srvID, target, cachedCopy)
				}
			}
		}()
		return ch
	}
	s.bgWg.Done()
	if waitCh, ok := actual.(chan struct{}); ok {
		return waitCh
	}
	return nil
}

// PeekCachedDirEntries returns fresh cached entries without blocking on SFTP,
// and triggers a deduped background warm-up on miss when connected.
func (m *Manager) PeekCachedDirEntries(sid, dirPath string) []models.SFTPFileEntry {
	s := m.getSession(sid)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	target := sessionDirTargetLocked(s, dirPath)
	if out, ok := peekCacheLocked(s, target); ok {
		s.mu.Unlock()
		return out
	}
	s.mu.Unlock()
	_ = m.warmDirCacheAsync(sid, target)
	return nil
}

// WaitCachedDirEntries returns cached directory entries immediately on hit, or triggers
// background SFTP warmup (including lazy SFTP initialization) and waits up to maxWait.
func (m *Manager) WaitCachedDirEntries(sid, remoteDir string, maxWait time.Duration) []models.SFTPFileEntry {
	s := m.getSession(sid)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	target := sessionDirTargetLocked(s, remoteDir)
	if out, ok := peekCacheLocked(s, target); ok {
		s.mu.Unlock()
		return out
	}
	stopCh := s.stopCh
	s.mu.Unlock()

	waitCh := m.warmDirCacheAsync(sid, target)
	if waitCh == nil || maxWait <= 0 {
		return nil
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-waitCh:
	case <-stopCh:
		return nil
	case <-timer.C:
		return nil
	}

	s.mu.Lock()
	out, _ := peekCacheLocked(s, target)
	s.mu.Unlock()
	return out
}

// CachedDirEntries returns SFTP entries (including dotfiles) with a 20s cache.
func (m *Manager) CachedDirEntries(sid, dir string) []models.SFTPFileEntry {
	s := m.getSession(sid)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	sc := s.sftpClient
	stopCh := s.stopCh
	closed := s.closed || s.userClosed
	target := sessionDirTargetLocked(s, dir)
	if out, ok := peekCacheLocked(s, target); ok {
		s.mu.Unlock()
		return out
	}
	gen := s.dirCacheGen
	s.mu.Unlock()
	if closed {
		return nil
	}
	if sc == nil {
		if stopCh != nil {
			select {
			case <-stopCh:
				return nil
			default:
			}
		}
		var err error
		sc, err = m.getSFTP(sid)
		if err != nil || sc == nil {
			return nil
		}
	}
	infos, err := sc.ReadDir(target)
	if err != nil {
		if isSFTPConnError(err) {
			m.invalidateSFTP(sid, sc)
		}
		return nil
	}
	entries, bErr := buildSFTPEntries(sc, target, infos)
	if bErr != nil {
		if isSFTPConnError(bErr) {
			m.invalidateSFTP(sid, sc)
		}
		return nil
	}
	putDirCacheIfGen(s, target, entries, gen)
	return entries
}

func (m *Manager) updateDirCacheIfGen(sid, dir string, entries []models.SFTPFileEntry, expectedGen uint64) {
	if s := m.getSession(sid); s != nil {
		putDirCacheIfGen(s, dir, entries, expectedGen)
	}
}

func (m *Manager) invalidateDirCache(sid, dir string) {
	if s := m.getSession(sid); s != nil {
		s.mu.Lock()
		s.dirCacheGen++
		delete(s.dirCache, path.Clean(dir))
		s.mu.Unlock()
	}
}

func (m *Manager) invalidateDirTreeCache(sid, target string) {
	s := m.getSession(sid)
	if s == nil {
		return
	}
	clean := path.Clean(target)
	prefix := clean + "/"
	if clean == "/" {
		prefix = "/"
	}
	s.mu.Lock()
	s.dirCacheGen++
	delete(s.dirCache, path.Dir(clean))
	delete(s.dirCache, clean)
	for k := range s.dirCache {
		if strings.HasPrefix(k, prefix) {
			delete(s.dirCache, k)
		}
	}
	s.mu.Unlock()
}

func cleanAbsPath(p string) string {
	clean := path.Clean(p)
	if !strings.HasPrefix(clean, "/") {
		return "/" + clean
	}
	return clean
}

func resolveRemoteDir(dir, curDir, homeDir string) string {
	d := strings.TrimSpace(dir)
	switch {
	case d == "":
		d = curDir
	case d == "~":
		d = homeDir
	case strings.HasPrefix(d, "~/"):
		d = path.Join(homeDir, d[2:])
	case !strings.HasPrefix(d, "/"):
		d = path.Join(curDir, d)
	}
	return cleanAbsPath(d)
}
