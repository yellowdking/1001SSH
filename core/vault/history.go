package vault

import (
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/GravitySSH/core/models"
)

func (s *Store) RecordCommand(serverID, serverName, sessionID, command string) (*models.CommandRecord, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errVaultClosed
	}
	if s.locked {
		return nil, errVaultLocked
	}
	if !s.data.Settings.RecordCommands {
		return nil, nil
	}

	rec := models.CommandRecord{
		ID:         uuid.NewString(),
		Command:    command,
		ServerID:   serverID,
		ServerName: serverName,
		SessionID:  sessionID,
		ExecutedAt: time.Now(),
	}

	// Tail-append in chronological order so recording is amortized O(1) without
	// copying all existing history entries or unrelated vault slices.
	s.data.History = append(s.data.History, rec)
	maxEntries := s.data.Settings.MaxHistoryEntries
	if maxEntries <= 0 {
		maxEntries = 2000
	}
	if len(s.data.History) > maxEntries {
		excess := len(s.data.History) - maxEntries
		clear(s.data.History[:excess])
		s.data.History = s.data.History[excess:]
		if cap(s.data.History) > maxEntries*2 {
			compacted := make([]models.CommandRecord, len(s.data.History), maxEntries)
			copy(compacted, s.data.History)
			s.data.History = compacted
		}
	}

	s.scheduleFlushLocked()
	return &rec, nil
}

func (s *Store) ListHistory(serverID string, limit int) []models.CommandRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 300
	}
	out := make([]models.CommandRecord, 0, min(limit, len(s.data.History)))
	for i := len(s.data.History) - 1; i >= 0; i-- {
		rec := s.data.History[i]
		if serverID != "" && rec.ServerID != serverID {
			continue
		}
		out = append(out, rec)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func (s *Store) DeleteHistoryEntry(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	for i, h := range s.data.History {
		if h.ID == id {
			prevHistory := cloneHistory(s.data.History)
			s.data.History = append(s.data.History[:i], s.data.History[i+1:]...)
			if err := s.saveLocked(); err != nil {
				s.data.History = prevHistory
				return err
			}
			return nil
		}
	}
	return nil
}

func (s *Store) ClearHistory(serverID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	prevHistory := cloneHistory(s.data.History)
	if serverID == "" {
		s.data.History = []models.CommandRecord{}
	} else {
		kept := make([]models.CommandRecord, 0, len(s.data.History))
		for _, h := range s.data.History {
			if h.ServerID != serverID {
				kept = append(kept, h)
			}
		}
		s.data.History = kept
	}
	if err := s.saveLocked(); err != nil {
		s.data.History = prevHistory
		return err
	}
	return nil
}
