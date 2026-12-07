package models

// DiagnosticEntry is one redacted blackbox record.
type DiagnosticEntry struct {
	Seq        uint64 `json:"seq"`
	Timestamp  string `json:"timestamp"`
	Level      string `json:"level"`
	Domain     string `json:"domain"`
	Stage      string `json:"stage"`
	Code       string `json:"code"`
	DurationMs int64  `json:"durationMs"`
	Source     string `json:"source"`
	Detail     string `json:"detail"`
}

// DiagnosticSummary is a snapshot of the in-memory diagnostic blackbox.
type DiagnosticSummary struct {
	TotalRecorded uint64            `json:"totalRecorded"`
	ErrorCount    int               `json:"errorCount"`
	Entries       []DiagnosticEntry `json:"entries"`
}

// LegacyAndroidImportRequest carries decrypted legacy Android data (including
// plaintext secrets) for one-time migration into the Go vault.
// Existing IDs are never overwritten.
type LegacyAndroidServer = ServerConfig

type LegacyAndroidImportRequest struct {
	Servers   []ServerConfig    `json:"servers"`
	SSHKeys   []SSHKeyRecord    `json:"sshKeys"`
	Shortcuts []CommandShortcut `json:"shortcuts"`
	Templates []BuiltinTemplate `json:"templates"`
	Tunnels   []TunnelRule      `json:"tunnels,omitempty"`
	History   []CommandRecord   `json:"history"`
	Settings  *AppSettings      `json:"settings,omitempty"`
	Sync      *VaultSyncState   `json:"sync,omitempty"`
}

// LegacyImportPayload is an alias for LegacyAndroidImportRequest.
type LegacyImportPayload = LegacyAndroidImportRequest
