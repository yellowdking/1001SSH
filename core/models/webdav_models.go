package models

type WebDAVSyncConfig struct {
	Enabled            bool   `json:"enabled"`
	URL                string `json:"url"`
	Username           string `json:"username"`
	Password           string `json:"password,omitempty"`
	SyncPassword       string `json:"syncPassword,omitempty"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify,omitempty"`
	LastSyncAt         string `json:"lastSyncAt,omitempty"`
	LastSyncDigest     string `json:"lastSyncDigest,omitempty"`
}

type WebDAVSyncSaveRequest struct {
	Enabled                  bool   `json:"enabled"`
	URL                      string `json:"url"`
	KeepExistingURL          bool   `json:"keepExistingUrl"`
	Username                 string `json:"username"`
	KeepExistingUsername     bool   `json:"keepExistingUsername"`
	Password                 string `json:"password"`
	KeepExistingPassword     bool   `json:"keepExistingPassword"`
	SyncPassword             string `json:"syncPassword"`
	KeepExistingSyncPassword bool   `json:"keepExistingSyncPassword"`
	InsecureSkipVerify       bool   `json:"insecureSkipVerify"`
}

type WebDAVSyncView struct {
	Configured         bool   `json:"configured"`
	Enabled            bool   `json:"enabled"`
	HasURL             bool   `json:"hasUrl"`
	HasUsername        bool   `json:"hasUsername"`
	HasPassword        bool   `json:"hasPassword"`
	HasSyncPassword    bool   `json:"hasSyncPassword"`
	InsecureSkipVerify bool   `json:"insecureSkipVerify"`
	LastSyncAt         string `json:"lastSyncAt,omitempty"`
	Syncing            bool   `json:"syncing"`
	LastError          string `json:"lastError,omitempty"`
}

type WebDAVTestResult struct {
	OK           bool   `json:"ok"`
	LatencyMs    int64  `json:"latencyMs"`
	RemoteExists bool   `json:"remoteExists"`
	Message      string `json:"message"`
}

type WebDAVRestoreResult struct {
	ServerCount   int    `json:"serverCount"`
	KeyCount      int    `json:"keyCount"`
	ShortcutCount int    `json:"shortcutCount"`
	TemplateCount int    `json:"templateCount"`
	TunnelCount   int    `json:"tunnelCount"`
	SyncedAt      string `json:"syncedAt"`
}

type WebDAVArchivePayload struct {
	SchemaVersion int                          `json:"schemaVersion"`
	AppVersion    string                       `json:"appVersion,omitempty"`
	ExportedAt    string                       `json:"exportedAt"`
	Servers       []ServerConfig               `json:"servers"`
	SSHKeys       []SSHKeyRecord               `json:"sshKeys"`
	Shortcuts     []CommandShortcut            `json:"shortcuts"`
	Templates     []BuiltinTemplate            `json:"templates"`
	Tunnels       []TunnelRule                 `json:"tunnels,omitempty"`
	Tombstones    map[string]string            `json:"tombstones,omitempty"`
	SetipProfiles map[string]SetipServerConfig `json:"setipProfiles,omitempty"`
	SetipCombos   []SetipComboPreset           `json:"setipCombos,omitempty"`
	Settings      AppSettings                  `json:"settings"`
}
