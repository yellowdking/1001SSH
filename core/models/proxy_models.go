package models

type ProxyTestResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latencyMs"`
	Message   string `json:"message"`
}

type RemoteProxyStatus struct {
	SessionID        string `json:"sessionId"`
	Enabled          bool   `json:"enabled"`
	ListenPort       int    `json:"listenPort"`
	HTTPProxyURL     string `json:"httpProxyUrl,omitempty"`
	SOCKSProxyURL    string `json:"socksProxyUrl,omitempty"`
	ViaAppProxy      bool   `json:"viaAppProxy"`
	Transport        string `json:"transport,omitempty"` // "ssh-reverse" | "stdio-bridge"
	ActiveConns      int    `json:"activeConns"`
	BytesTransferred int64  `json:"bytesTransferred"`
}

type ProxyDownloadRequest struct {
	SessionID         string `json:"sessionId"`
	URL               string `json:"url"`
	DestPath          string `json:"destPath,omitempty"`
	ExecuteInTerminal bool   `json:"executeInTerminal"`
	ScriptArgs        string `json:"scriptArgs,omitempty"`
}

type ProxyDownloadResult struct {
	SessionID    string `json:"sessionId"`
	URL          string `json:"url"`
	SavedPath    string `json:"savedPath"`
	BytesWritten int64  `json:"bytesWritten"`
	Executed     bool   `json:"executed"`
}

type ProxyDownloadProgressEvent struct {
	SessionID  string `json:"sessionId"`
	URL        string `json:"url"`
	DestPath   string `json:"destPath,omitempty"`
	BytesRead  int64  `json:"bytesRead"`
	TotalBytes int64  `json:"totalBytes"`
	Percent    int    `json:"percent"`
	Message    string `json:"message"`
	Done       bool   `json:"done"`
	Error      string `json:"error,omitempty"`
}
