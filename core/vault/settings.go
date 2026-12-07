package vault

import (
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/schema"
)

func (s *Store) GetSettings() models.AppSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.Settings
}

func (s *Store) SaveSettings(settings models.AppSettings) (models.AppSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return models.AppSettings{}, errVaultClosed
	}
	if s.locked {
		return models.AppSettings{}, errVaultLocked
	}
	settings = schema.SanitizeSettings(settings)
	settings.SyncRelayURL = ""

	prev := s.data.Settings
	s.data.Settings = settings
	if err := s.saveLocked(); err != nil {
		s.data.Settings = prev
		return models.AppSettings{}, err
	}
	return settings, nil
}
