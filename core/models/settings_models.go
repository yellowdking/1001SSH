package models

import "runtime"

type AppSettings struct {
	AutocompleteEnabled     bool   `json:"autocompleteEnabled"`
	AutocompleteFromHistory bool   `json:"autocompleteFromHistory"`
	AutoOpenSFTP            bool   `json:"autoOpenSftp"`
	TerminalFontFamily      string `json:"terminalFontFamily"`
	TerminalFontSize        int    `json:"terminalFontSize"`
	DefaultKeepAliveSeconds int    `json:"defaultKeepAliveSeconds"`
	MaxHistoryEntries       int    `json:"maxHistoryEntries"`
	RecordCommands          bool   `json:"recordCommands"`
	MonitorBarEnabled       bool   `json:"monitorBarEnabled"`
	SFTPFollowTerminal      bool   `json:"sftpFollowTerminal"`
	PasteGuardEnabled       bool   `json:"pasteGuardEnabled"`
	KeywordHighlightEnabled bool   `json:"keywordHighlightEnabled"`
	AutoSwitchEnglishIME    bool   `json:"autoSwitchEnglishIme"`
	CheckUpdatesOnStartup   bool   `json:"checkUpdatesOnStartup"`
	SyncRelayURL            string `json:"syncRelayUrl,omitempty"`
	ScrollbackLines         int    `json:"scrollbackLines"`
	AutoLockMinutes         int    `json:"autoLockMinutes"`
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
		SFTPFollowTerminal:      true,
		PasteGuardEnabled:       true,
		KeywordHighlightEnabled: true,
		AutoSwitchEnglishIME:    runtime.GOOS == "windows" || runtime.GOOS == "darwin",
		CheckUpdatesOnStartup:   true,
	}
}

type VaultData struct {
	Version    int               `json:"version"`
	Servers    []ServerConfig    `json:"servers"`
	SSHKeys    []SSHKeyRecord    `json:"sshKeys"`
	Shortcuts  []CommandShortcut `json:"shortcuts"`
	Templates  []BuiltinTemplate `json:"templates"`
	Tunnels    []TunnelRule      `json:"tunnels,omitempty"`
	Tombstones map[string]string `json:"tombstones,omitempty"`
	History    []CommandRecord   `json:"history"`
	Settings   AppSettings       `json:"settings"`
	Sync       VaultSyncState    `json:"sync"`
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
