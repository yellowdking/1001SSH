package models

// Legacy v1/v2 -> v3 upgrade helper models (Windows desktop only; removable once servers are migrated).

type SetipLegacyNPMGroup struct {
	Name    string `json:"name"`
	Regions string `json:"regions"`
	Enabled bool   `json:"enabled"`
}

type SetipLegacyUpgradePlan struct {
	ServerID      string                 `json:"serverId"`
	OldVersion    string                 `json:"oldVersion"`
	TargetVersion string                 `json:"targetVersion"`
	Arch          string                 `json:"arch"`
	Mode          SetipRunMode           `json:"mode"`
	Rules         []SetipRuleSpec        `json:"rules"`
	Forwards      []SetipPortForwardSpec `json:"forwards,omitempty"`
	NPMGroups     []SetipLegacyNPMGroup  `json:"npmGroups,omitempty"`
	WhitelistV4   string                 `json:"whitelistV4,omitempty"`
	WhitelistV6   string                 `json:"whitelistV6,omitempty"`
	EnableFW      bool                   `json:"enableFw"`
	EnablePF      bool                   `json:"enablePf"`
	EnableNPM     bool                   `json:"enableNpm"`
	EnableCron    bool                   `json:"enableCron"`
	Warnings      []string               `json:"warnings,omitempty"`
	HasLegacyConf bool                   `json:"hasLegacyConf"`
	HasLegacyBin  bool                   `json:"hasLegacyBin"`
}

type SetipLegacyUpgradeProgressEvent struct {
	SessionID string `json:"sessionId"`
	ServerID  string `json:"serverId"`
	Stage     string `json:"stage"`
	Percent   int    `json:"percent"`
	Message   string `json:"message"`
	Done      bool   `json:"done"`
	Error     string `json:"error,omitempty"`
}

type SetipLegacyUpgradeResult struct {
	ServerID          string            `json:"serverId"`
	OldVersion        string            `json:"oldVersion"`
	NewVersion        string            `json:"newVersion"`
	Mode              SetipRunMode      `json:"mode"`
	Arch              string            `json:"arch"`
	FWRulesMigrated   int               `json:"fwRulesMigrated"`
	PFRulesMigrated   int               `json:"pfRulesMigrated"`
	NPMGroupsMigrated int               `json:"npmGroupsMigrated"`
	BackupPath        string            `json:"backupPath"`
	Config            SetipServerConfig `json:"config"`
}
