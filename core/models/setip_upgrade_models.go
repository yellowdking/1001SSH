package models

// Temporary Windows-only server upgrade helper models (to be removed once all servers are on setip >= v3.2.4).

type SetipUpgradeNPMGroup struct {
	Name    string `json:"name"`
	Regions string `json:"regions"`
	Enabled bool   `json:"enabled"`
}

type SetipUpgradePlan struct {
	ServerID      string                 `json:"serverId"`
	OldVersion    string                 `json:"oldVersion"`
	TargetVersion string                 `json:"targetVersion"`
	Arch          string                 `json:"arch"`
	Mode          SetipRunMode           `json:"mode"`
	Rules         []SetipRuleSpec        `json:"rules"`
	Forwards      []SetipPortForwardSpec `json:"forwards,omitempty"`
	NPMGroups     []SetipUpgradeNPMGroup `json:"npmGroups,omitempty"`
	WhitelistV4   string                 `json:"whitelistV4,omitempty"`
	WhitelistV6   string                 `json:"whitelistV6,omitempty"`
	EnableFW      bool                   `json:"enableFw"`
	EnablePF      bool                   `json:"enablePf"`
	EnableNPM     bool                   `json:"enableNpm"`
	EnableCron    bool                   `json:"enableCron"`
	Warnings      []string               `json:"warnings,omitempty"`
	HasLegacyConf bool                   `json:"hasLegacyConf"`
	HasTOMLConf   bool                   `json:"hasTomlConf"`
	HasBinary     bool                   `json:"hasBinary"`
	HasResiduals  bool                   `json:"hasResiduals"`
	NeedUpgrade   bool                   `json:"needUpgrade"`
}

type SetipUpgradeProgressEvent struct {
	SessionID string `json:"sessionId"`
	ServerID  string `json:"serverId"`
	Stage     string `json:"stage"`
	Percent   int    `json:"percent"`
	Message   string `json:"message"`
	Done      bool   `json:"done"`
	Error     string `json:"error,omitempty"`
}

type SetipUpgradeResult struct {
	ServerID          string            `json:"serverId"`
	OldVersion        string            `json:"oldVersion"`
	NewVersion        string            `json:"newVersion"`
	Mode              SetipRunMode      `json:"mode"`
	Arch              string            `json:"arch"`
	FWRulesMigrated   int               `json:"fwRulesMigrated"`
	PFRulesMigrated   int               `json:"pfRulesMigrated"`
	NPMGroupsMigrated int               `json:"npmGroupsMigrated"`
	RulesSkipped      int               `json:"rulesSkipped"`
	ResidualsCleaned  bool              `json:"residualsCleaned"`
	BackupPath        string            `json:"backupPath"`
	Warnings          []string          `json:"warnings,omitempty"`
	Config            SetipServerConfig `json:"config"`
}
