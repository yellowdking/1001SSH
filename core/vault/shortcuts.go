package vault

import (
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/yellowdking/GravitySSH/core/models"
)

func (s *Store) ListShortcuts() []models.CommandShortcut {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.CommandShortcut, len(s.data.Shortcuts))
	copy(out, s.data.Shortcuts)
	return out
}

func (s *Store) GetShortcut(id string) (models.CommandShortcut, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sc := range s.data.Shortcuts {
		if sc.ID == id {
			return sc, true
		}
	}
	return models.CommandShortcut{}, false
}

func (s *Store) SaveShortcut(sc models.CommandShortcut) (models.CommandShortcut, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.CommandShortcut{}, errVaultClosed
	}
	if s.locked {
		return models.CommandShortcut{}, errVaultLocked
	}

	sc.Name = strings.TrimSpace(sc.Name)
	sc.Command = strings.TrimSpace(sc.Command)
	if sc.Command == "" {
		return models.CommandShortcut{}, errors.New("快捷命令内容不能为空")
	}
	if sc.Name == "" {
		firstLine := strings.Split(sc.Command, "\n")[0]
		runes := []rune(firstLine)
		if len(runes) > 32 {
			firstLine = string(runes[:32]) + "..."
		}
		sc.Name = firstLine
	}
	if strings.TrimSpace(sc.Category) == "" {
		sc.Category = "常用"
	}

	now := time.Now()
	sc.UpdatedAt = now
	prevShortcuts := cloneShortcuts(s.data.Shortcuts)

	for i, existing := range s.data.Shortcuts {
		if sc.ID != "" && existing.ID == sc.ID {
			sc.CreatedAt = existing.CreatedAt
			sc.UseCount = existing.UseCount
			s.data.Shortcuts[i] = sc
			if err := s.saveLocked(); err != nil {
				s.data.Shortcuts = prevShortcuts
				return models.CommandShortcut{}, err
			}
			s.resetAutoSnapshotThrottleLocked()
			return sc, nil
		}
	}

	sc.ID = uuid.NewString()
	sc.CreatedAt = now
	s.data.Shortcuts = append([]models.CommandShortcut{sc}, s.data.Shortcuts...)
	if err := s.saveLocked(); err != nil {
		s.data.Shortcuts = prevShortcuts
		return models.CommandShortcut{}, err
	}
	s.resetAutoSnapshotThrottleLocked()
	return sc, nil
}

func (s *Store) DeleteShortcut(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errVaultClosed
	}
	if s.locked {
		return errVaultLocked
	}
	for i, sc := range s.data.Shortcuts {
		if sc.ID == id {
			s.autoSnapshotBeforeMutationLocked("删除快捷命令前备份")
			prevShortcuts := cloneShortcuts(s.data.Shortcuts)
			s.data.Shortcuts = append(s.data.Shortcuts[:i], s.data.Shortcuts[i+1:]...)
			if err := s.saveLocked(); err != nil {
				s.data.Shortcuts = prevShortcuts
				return err
			}
			return nil
		}
	}
	return nil
}

func (s *Store) IncrementShortcutUse(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.locked {
		return
	}
	for i := range s.data.Shortcuts {
		if s.data.Shortcuts[i].ID == id {
			s.data.Shortcuts[i].UseCount++
			s.scheduleFlushLocked()
			return
		}
	}
}
