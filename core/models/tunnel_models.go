package models

const (
	TunnelModeLocal   = "local"
	TunnelModeRemote  = "remote"
	TunnelModeDynamic = "dynamic"

	TunnelStatusStopped = "stopped"
	TunnelStatusRunning = "running"
	TunnelStatusError   = "error"
)

type TunnelRule struct {
	ID         string `json:"id"`
	ServerID   string `json:"serverId"`
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	BindHost   string `json:"bindHost"`
	ListenPort int    `json:"listenPort"`
	TargetHost string `json:"targetHost"`
	TargetPort int    `json:"targetPort"`
	AutoStart  bool   `json:"autoStart"`
	CreatedAt  string `json:"createdAt"`
	UpdatedAt  string `json:"updatedAt"`
}

type TunnelView struct {
	TunnelRule
	ServerName  string `json:"serverName"`
	Status      string `json:"status"`
	ListenAddr  string `json:"listenAddr"`
	TargetAddr  string `json:"targetAddr"`
	ActiveConns int    `json:"activeConns"`
	BytesTx     int64  `json:"bytesTx"`
	BytesRx     int64  `json:"bytesRx"`
	LastError   string `json:"lastError,omitempty"`
}
