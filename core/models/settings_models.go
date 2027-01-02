package models

import (
	"runtime"
	"strings"
)

const (
	ThemeObsidian = "obsidian"
	ThemeDaylight = "daylight"
)

// NormalizeTheme maps legacy or unknown theme names to the two curated themes.
func NormalizeTheme(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ThemeDaylight, "light":
		return ThemeDaylight
	default:
		return ThemeObsidian
	}
}

type AppSettings struct {
	Theme                   string    `json:"theme"`
	AutocompleteEnabled     bool      `json:"autocompleteEnabled"`
	AutocompleteFromHistory bool      `json:"autocompleteFromHistory"`
	AutoOpenSFTP            bool      `json:"autoOpenSftp"`
	TerminalFontFamily      string    `json:"terminalFontFamily"`
	TerminalFontSize        int       `json:"terminalFontSize"`
	DefaultKeepAliveSeconds int       `json:"defaultKeepAliveSeconds"`
	MaxHistoryEntries       int       `json:"maxHistoryEntries"`
	RecordCommands          bool      `json:"recordCommands"`
	MonitorBarEnabled       bool      `json:"monitorBarEnabled"`
	AutoHealthCheck         bool      `json:"autoHealthCheck"`
	SFTPFollowTerminal      bool      `json:"sftpFollowTerminal"`
	PasteGuardEnabled       bool      `json:"pasteGuardEnabled"`
	KeywordHighlightEnabled bool      `json:"keywordHighlightEnabled"`
	AutoSwitchEnglishIME    bool      `json:"autoSwitchEnglishIme"`
	CheckUpdatesOnStartup   bool      `json:"checkUpdatesOnStartup"`
	SyncRelayURL            string    `json:"syncRelayUrl,omitempty"`
	ScrollbackLines         int       `json:"scrollbackLines"`
	AutoLockMinutes         int       `json:"autoLockMinutes"`
	CloseToTray             bool      `json:"closeToTray"`
	AppProxyEnabled         bool      `json:"appProxyEnabled"`
	AppProxyType            ProxyType `json:"appProxyType"` // "http" | "socks5" | "none"
	AppProxyHost            string    `json:"appProxyHost"`
	AppProxyPort            int       `json:"appProxyPort"`
	AppProxyUsername        string    `json:"appProxyUsername"`
	AppProxyPassword        string    `json:"appProxyPassword,omitempty"`
}

func DefaultSettings() AppSettings {
	fontFamily := "\"SF Mono\", \"Menlo\", \"Monaco\", \"Cascadia Mono\", \"JetBrains Mono\", \"Consolas\", \"Courier New\", monospace"
	if runtime.GOOS == "windows" {
		fontFamily = "\"Cascadia Mono\", \"JetBrains Mono\", \"Consolas\", \"SF Mono\", \"Menlo\", monospace"
	}
	switch runtime.GOOS {
	case "ios":
		fontFamily = "Menlo, \"SF Mono\", monospace"
	case "android":
		fontFamily = "monospace"
	}
	return AppSettings{
		Theme:                   ThemeObsidian,
		ScrollbackLines:         5000,
		AutocompleteEnabled:     true,
		AutocompleteFromHistory: true,
		AutoOpenSFTP:            true,
		TerminalFontFamily:      fontFamily,
		TerminalFontSize:        14,
		DefaultKeepAliveSeconds: 30,
		MaxHistoryEntries:       2000,
		RecordCommands:          true,
		MonitorBarEnabled:       true,
		AutoHealthCheck:         true,
		SFTPFollowTerminal:      true,
		PasteGuardEnabled:       true,
		KeywordHighlightEnabled: true,
		AutoSwitchEnglishIME:    runtime.GOOS == "windows" || runtime.GOOS == "darwin",
		CheckUpdatesOnStartup:   true,
		CloseToTray:             runtime.GOOS == "windows",
		AppProxyEnabled:         false,
		AppProxyType:            ProxyHTTP,
		AppProxyPort:            0,
	}
}

func (s AppSettings) EffectiveAppProxy() ProxyConfig {
	host := strings.TrimSpace(s.AppProxyHost)
	if !s.AppProxyEnabled || host == "" || s.AppProxyPort <= 0 {
		return ProxyConfig{Type: ProxyNone}
	}
	pt := ProxyType(strings.ToLower(strings.TrimSpace(string(s.AppProxyType))))
	if pt != ProxySOCKS5 {
		pt = ProxyHTTP
	}
	return ProxyConfig{
		Type:     pt,
		Host:     host,
		Port:     s.AppProxyPort,
		Username: strings.TrimSpace(s.AppProxyUsername),
		Password: s.AppProxyPassword,
	}
}

type VaultData struct {
	Version       int                          `json:"version"`
	Servers       []ServerConfig               `json:"servers"`
	SSHKeys       []SSHKeyRecord               `json:"sshKeys"`
	Shortcuts     []CommandShortcut            `json:"shortcuts"`
	Templates     []BuiltinTemplate            `json:"templates"`
	Tunnels       []TunnelRule                 `json:"tunnels,omitempty"`
	Tombstones    map[string]string            `json:"tombstones,omitempty"`
	History       []CommandRecord              `json:"history"`
	Settings      AppSettings                  `json:"settings"`
	Sync          VaultSyncState               `json:"sync"`
	WebDAV        WebDAVSyncConfig             `json:"webdav,omitempty"`
	SetipProfiles map[string]SetipServerConfig `json:"setipProfiles,omitempty"`
	SetipCombos   []SetipComboPreset           `json:"setipCombos,omitempty"`
}

type VaultSecurityInfo struct {
	Encrypted     bool   `json:"encrypted"`
	Engine        string `json:"engine"`
	MachineBound  bool   `json:"machineBound"`
	UserBound     bool   `json:"userBound"`
	VaultPath     string `json:"vaultPath"`
	KeyCount      int    `json:"keyCount"`
	ShortcutCount int    `json:"shortcutCount"`
	ServerCount   int    `json:"serverCount"`
	TemplateCount int    `json:"templateCount"`
	TunnelCount   int    `json:"tunnelCount"`
}
