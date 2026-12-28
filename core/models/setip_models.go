package models

type SetipRunMode string

const (
	SetipModeLocal  SetipRunMode = "local"
	SetipModeServer SetipRunMode = "server"
)

type SetipProvinceInfo struct {
	Index int    `json:"index"`
	Code  string `json:"code"`
	Name  string `json:"name"`
	Short string `json:"short"`
}

type SetipComboPreset struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Regions   []string `json:"regions"`
	ComboKey  string   `json:"comboKey"`
	UpdatedAt string   `json:"updatedAt,omitempty"`
}

type SetipRuleSpec struct {
	Ports   string `json:"ports"`
	Regions string `json:"regions"`
	Enabled bool   `json:"enabled"`
	Label   string `json:"label,omitempty"`
}

type SetipPortForwardSpec struct {
	ListenPort string `json:"listenPort"`
	TargetHost string `json:"targetHost"`
	TargetPort string `json:"targetPort"`
	Proto      string `json:"proto"` // "tcp" | "udp" | "both"
	GeoIP      string `json:"geoip,omitempty"`
	Label      string `json:"label,omitempty"`
	Enabled    bool   `json:"enabled"`
}

type SetipServerConfig struct {
	ServerID                string                 `json:"serverId"`
	Mode                    SetipRunMode           `json:"mode"`
	Mirror                  string                 `json:"mirror,omitempty"`
	Rules                   []SetipRuleSpec        `json:"rules"`
	Forwards                []SetipPortForwardSpec `json:"forwards,omitempty"`
	WhitelistV4             string                 `json:"whitelistV4,omitempty"`
	WhitelistV6             string                 `json:"whitelistV6,omitempty"`
	EnableNPM               bool                   `json:"enableNpm"`
	NPMGroups               []string               `json:"npmGroups,omitempty"`
	NPMCFRealIP             bool                   `json:"npmCfRealIp"`
	LastPushedListAt        string                 `json:"lastPushedListAt,omitempty"`
	LastPushedScriptVersion string                 `json:"lastPushedScriptVersion,omitempty"`
	LastAppliedAt           string                 `json:"lastAppliedAt,omitempty"`
}

type SetipListCacheStatus struct {
	Ready         bool                `json:"ready"`
	UpdatedAt     string              `json:"updatedAt,omitempty"`
	ScriptVersion string              `json:"scriptVersion,omitempty"`
	ScriptSHA256  string              `json:"scriptSha256,omitempty"`
	FileCount     int                 `json:"fileCount"`
	ComboCount    int                 `json:"comboCount"`
	TotalBytes    int64               `json:"totalBytes"`
	Combos        []SetipComboPreset  `json:"combos"`
	Provinces     []SetipProvinceInfo `json:"provinces"`
}

type SetipInspectResult struct {
	ServerID            string                 `json:"serverId"`
	Installed           bool                   `json:"installed"`
	Version             string                 `json:"version,omitempty"`
	LocalScriptVersion  string                 `json:"localScriptVersion,omitempty"`
	NeedsScriptUpgrade  bool                   `json:"needsScriptUpgrade"`
	LegacyDetected      bool                   `json:"legacyDetected,omitempty"`
	HasResiduals        bool                   `json:"hasResiduals,omitempty"`
	Arch                string                 `json:"arch,omitempty"`
	Unconfirmed         bool                   `json:"unconfirmed,omitempty"`
	Mode                SetipRunMode           `json:"mode"`
	Mirror              string                 `json:"mirror,omitempty"`
	Paused              bool                   `json:"paused"`
	EnableCron          bool                   `json:"enableCron"`
	Rules               []SetipRuleSpec        `json:"rules"`
	Forwards            []SetipPortForwardSpec `json:"forwards,omitempty"`
	WhitelistV4         string                 `json:"whitelistV4,omitempty"`
	WhitelistV6         string                 `json:"whitelistV6,omitempty"`
	EnableNPM           bool                   `json:"enableNpm"`
	NPMGroups           []string               `json:"npmGroups,omitempty"`
	NPMCFRealIP         bool                   `json:"npmCfRealIp"`
	CacheFileCount      int                    `json:"cacheFileCount"`
	ServerListUpdatedAt string                 `json:"serverListUpdatedAt,omitempty"`
	LocalListUpdatedAt  string                 `json:"localListUpdatedAt,omitempty"`
	NeedsListPush       bool                   `json:"needsListPush"`
}

type SetipSyncPromptEvent struct {
	SessionID           string `json:"sessionId"`
	ServerID            string `json:"serverId"`
	ServerName          string `json:"serverName"`
	ServerListAt        string `json:"serverListAt,omitempty"`
	LocalListAt         string `json:"localListAt,omitempty"`
	ServerScriptVersion string `json:"serverScriptVersion,omitempty"`
	LocalScriptVersion  string `json:"localScriptVersion,omitempty"`
	NeedsScriptUpgrade  bool   `json:"needsScriptUpgrade"`
	NeedsListRefresh    bool   `json:"needsListRefresh"`
}
