package models

type ListeningPortItem struct {
	Proto     string `json:"proto"`
	LocalAddr string `json:"localAddr"`
	Port      int    `json:"port"`
	PID       int    `json:"pid"`
	Process   string `json:"process"`
}

type ProcessItem struct {
	PID        int     `json:"pid"`
	User       string  `json:"user"`
	CPUPercent float64 `json:"cpuPercent"`
	MemPercent float64 `json:"memPercent"`
	Command    string  `json:"command"`
}

type DockerContainerItem struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Image          string   `json:"image"`
	State          string   `json:"state"`
	Status         string   `json:"status"`
	Ports          string   `json:"ports"`
	ImageID        string   `json:"imageId,omitempty"`
	ImageCreated   string   `json:"imageCreated,omitempty"`
	RepoDigests    []string `json:"repoDigests,omitempty"`
	ComposeDir     string   `json:"composeDir,omitempty"`
	ComposeService string   `json:"composeService,omitempty"`
	ImageStale     bool     `json:"imageStale,omitempty"`
}

type DockerContainerUpdateStatus struct {
	ContainerID    string `json:"containerId"`
	ContainerName  string `json:"containerName"`
	Image          string `json:"image"`
	ComposeDir     string `json:"composeDir,omitempty"`
	ComposeService string `json:"composeService,omitempty"`
	LocalImageID   string `json:"localImageId,omitempty"`
	LocalCreated   string `json:"localCreated,omitempty"`
	RemoteDigest   string `json:"remoteDigest,omitempty"`
	RemoteCreated  string `json:"remoteCreated,omitempty"`
	HasUpdate      bool   `json:"hasUpdate"`
	LocalTagNewer  bool   `json:"localTagNewer,omitempty"`
	CheckError     string `json:"checkError,omitempty"`
}

type DockerUpdateSummary struct {
	SessionID       string                        `json:"sessionId"`
	ServerID        string                        `json:"serverId"`
	DockerAvailable bool                          `json:"dockerAvailable"`
	TotalChecked    int                           `json:"totalChecked"`
	UpdatableCount  int                           `json:"updatableCount"`
	CheckedAt       string                        `json:"checkedAt"`
	Items           []DockerContainerUpdateStatus `json:"items"`
}

type DockerProxyUpdateResult struct {
	Image             string   `json:"image"`
	RecreatedCount    int      `json:"recreatedCount"`
	StandaloneSkipped []string `json:"standaloneSkipped,omitempty"`
	SkippedPull       bool     `json:"skippedPull,omitempty"`
	Message           string   `json:"message"`
	Warning           string   `json:"warning,omitempty"`
}

type ComposeImageUpdateItem struct {
	Service       string `json:"service"`
	Image         string `json:"image"`
	LocalDigest   string `json:"localDigest,omitempty"`
	RemoteDigest  string `json:"remoteDigest,omitempty"`
	LocalCreated  string `json:"localCreated,omitempty"`
	RemoteCreated string `json:"remoteCreated,omitempty"`
	HasUpdate     bool   `json:"hasUpdate"`
}

type ComposeUpdatePrompt struct {
	SessionID   string                   `json:"sessionId"`
	ServerID    string                   `json:"serverId"`
	Dir         string                   `json:"dir"`
	ComposeFile string                   `json:"composeFile"`
	Images      []ComposeImageUpdateItem `json:"images"`
	CheckedAt   string                   `json:"checkedAt"`
}

type ComposeUpdateProgressEvent struct {
	SessionID string `json:"sessionId"`
	Dir       string `json:"dir"`
	Mode      string `json:"mode"` // "direct" | "proxy"
	Stage     string `json:"stage"`
	Percent   int    `json:"percent"`
	Message   string `json:"message"`
	Done      bool   `json:"done"`
	Error     string `json:"error,omitempty"`
	Warning   string `json:"warning,omitempty"`
}

type OpsSnapshot struct {
	Ports           []ListeningPortItem   `json:"ports"`
	Processes       []ProcessItem         `json:"processes"`
	Containers      []DockerContainerItem `json:"containers"`
	DockerAvailable bool                  `json:"dockerAvailable"`
	CollectedAt     string                `json:"collectedAt"`
}

type BatchExecRequest struct {
	ServerIDs  []string `json:"serverIds"`
	Group      string   `json:"group,omitempty"`
	Command    string   `json:"command"`
	TimeoutSec int      `json:"timeoutSec,omitempty"`
}

type BatchExecResult struct {
	ServerID   string `json:"serverId"`
	ServerName string `json:"serverName"`
	Host       string `json:"host"`
	OK         bool   `json:"ok"`
	ExitCode   int    `json:"exitCode"`
	DurationMs int64  `json:"durationMs"`
	Output     string `json:"output"`
	Error      string `json:"error,omitempty"`
}

type ServerLatencyResult struct {
	ServerID  string `json:"serverId"`
	Reachable bool   `json:"reachable"`
	LatencyMs int64  `json:"latencyMs"`
	CheckedAt string `json:"checkedAt"`
	Error     string `json:"error,omitempty"`
}

type SFTPPeerTransferRequest struct {
	SrcSessionID string   `json:"srcSessionId"`
	SrcServerID  string   `json:"srcServerId,omitempty"`
	SrcPaths     []string `json:"srcPaths"`
	DstSessionID string   `json:"dstSessionId,omitempty"`
	DstServerID  string   `json:"dstServerId,omitempty"`
	DstDir       string   `json:"dstDir"`
	DeleteSource bool     `json:"deleteSource,omitempty"`
}

type SFTPPeerTransferResult struct {
	FilesTransferred int    `json:"filesTransferred"`
	BytesTransferred int64  `json:"bytesTransferred"`
	DstDir           string `json:"dstDir"`
	Moved            bool   `json:"moved,omitempty"`
	SourceDeleteWarn string `json:"sourceDeleteWarn,omitempty"`
	TransferMode     string `json:"transferMode,omitempty"`
}

type VaultSnapshotInfo struct {
	ID            string `json:"id"`
	CreatedAt     string `json:"createdAt"`
	Reason        string `json:"reason"`
	SizeBytes     int64  `json:"sizeBytes"`
	ServerCount   int    `json:"serverCount"`
	KeyCount      int    `json:"keyCount"`
	ShortcutCount int    `json:"shortcutCount"`
	TemplateCount int    `json:"templateCount"`
	TunnelCount   int    `json:"tunnelCount"`
}
