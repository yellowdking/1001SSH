package models

type HealthSeverity string

const (
	HealthSeverityOK       HealthSeverity = "ok"
	HealthSeverityInfo     HealthSeverity = "info"
	HealthSeverityWarn     HealthSeverity = "warn"
	HealthSeverityCritical HealthSeverity = "critical"
)

type HealthRiskTier string

const (
	HealthRiskL1 HealthRiskTier = "L1" // Safe cleanup / low-risk idempotent tuning (batchable)
	HealthRiskL2 HealthRiskTier = "L2" // Controlled system/package update (individual confirm + preview)
	HealthRiskL3 HealthRiskTier = "L3" // High-risk / advisory only
)

type HealthCheckOptions struct {
	Deep         bool `json:"deep"`
	RefreshIndex bool `json:"refreshIndex"`
}

type HealthCheckItem struct {
	ID             string         `json:"id"`
	Category       string         `json:"category"` // "system" | "updates" | "cleanup" | "tuning" | "security"
	Title          string         `json:"title"`
	StatusText     string         `json:"statusText"`
	Severity       HealthSeverity `json:"severity"`
	Actionable     bool           `json:"actionable"`
	ActionID       string         `json:"actionId,omitempty"`
	ActionLabel    string         `json:"actionLabel,omitempty"`
	RiskTier       HealthRiskTier `json:"riskTier,omitempty"`
	DefaultChecked bool           `json:"defaultChecked,omitempty"`
	ReclaimBytes   int64          `json:"reclaimBytes,omitempty"`
	CommandPreview string         `json:"commandPreview,omitempty"`
	Detail         string         `json:"detail,omitempty"`
}

type ServerHealthReport struct {
	SessionID       string            `json:"sessionId"`
	ServerID        string            `json:"serverId"`
	Supported       bool              `json:"supported"`
	OSName          string            `json:"osName"`
	OSFamily        string            `json:"osFamily"` // "debian" | "rhel" | "alpine" | "arch" | "other"
	Kernel          string            `json:"kernel"`
	Arch            string            `json:"arch"`
	Virt            string            `json:"virt"`
	IsContainer     bool              `json:"isContainer"`
	IsRoot          bool              `json:"isRoot"`
	HasSudoNoPass   bool              `json:"hasSudoNoPass"`
	HasSystemd      bool              `json:"hasSystemd"`
	MemTotalMB      int64             `json:"memTotalMb"`
	SwapTotalMB     int64             `json:"swapTotalMb"`
	PkgIndexStale   bool              `json:"pkgIndexStale"`
	PkgIndexAgeDays int               `json:"pkgIndexAgeDays"`
	SecurityUpdates int               `json:"securityUpdates"`
	TotalUpdates    int               `json:"totalUpdates"`
	HasKernelUpdate   bool              `json:"hasKernelUpdate"`
	KernelUpdatePkg   string            `json:"kernelUpdatePkg,omitempty"`
	HasAuthorizedKeys bool              `json:"hasAuthorizedKeys"`
	RebootRequired    bool              `json:"rebootRequired"`
	IssueCount      int               `json:"issueCount"`
	ActionableCount int               `json:"actionableCount"`
	HasCritical     bool              `json:"hasCritical"`
	DeepScanned     bool              `json:"deepScanned"`
	CheckedAt       string            `json:"checkedAt"`
	DurationMs      int64             `json:"durationMs"`
	Items           []HealthCheckItem `json:"items"`
}

type HealthUpdatePreviewItem struct {
	Name       string `json:"name"`
	Security   bool   `json:"security"`
	Kernel     bool   `json:"kernel"`
	HighImpact bool   `json:"highImpact"`
	Detail     string `json:"detail,omitempty"`
}

type HealthUpdatePreview struct {
	OSFamily        string                    `json:"osFamily"`
	SecurityOnly    bool                      `json:"securityOnly"`
	TotalCount      int                       `json:"totalCount"`
	SecurityCount   int                       `json:"securityCount"`
	HasKernelUpdate bool                      `json:"hasKernelUpdate"`
	KernelPackages  []string                  `json:"kernelPackages,omitempty"`
	HighImpactNames []string                  `json:"highImpactNames,omitempty"`
	Packages        []HealthUpdatePreviewItem `json:"packages"`
	CommandPreview  string                    `json:"commandPreview"`
}

type HealthActionProgressEvent struct {
	SessionID string `json:"sessionId"`
	ActionID  string `json:"actionId"`
	Title     string `json:"title"`
	Status    string `json:"status"` // "running" | "done" | "error"
	Message   string `json:"message,omitempty"`
	Output    string `json:"output,omitempty"`
	Error     string `json:"error,omitempty"`
	Done      bool   `json:"done"`
}

type HealthActionResult struct {
	ActionID   string `json:"actionId"`
	Title      string `json:"title"`
	OK         bool   `json:"ok"`
	DurationMs int64  `json:"durationMs"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
}

type HealthOptimizeResult struct {
	SessionID string               `json:"sessionId"`
	Results   []HealthActionResult `json:"results"`
	Report    ServerHealthReport   `json:"report"`
}
