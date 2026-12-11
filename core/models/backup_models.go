package models

// BackupInspectResult describes a picked portable backup file before importing.
type BackupInspectResult struct {
	Encrypted     bool   `json:"encrypted"`
	ExportedAt    string `json:"exportedAt,omitempty"`
	SourceDevice  string `json:"sourceDevice,omitempty"`
	ServerCount   int    `json:"serverCount"`
	KeyCount      int    `json:"keyCount"`
	ShortcutCount int    `json:"shortcutCount"`
	TemplateCount int    `json:"templateCount"`
	TunnelCount   int    `json:"tunnelCount"`
	HasSettings   bool   `json:"hasSettings"`
}

// BackupExportResult reports the result of exporting config backup to a file.
type BackupExportResult struct {
	Cancelled     bool   `json:"cancelled,omitempty"`
	FilePath      string `json:"filePath,omitempty"`
	Encrypted     bool   `json:"encrypted"`
	ServerCount   int    `json:"serverCount"`
	KeyCount      int    `json:"keyCount"`
	ShortcutCount int    `json:"shortcutCount"`
	TemplateCount int    `json:"templateCount"`
	TunnelCount   int    `json:"tunnelCount"`
}

// BackupFilePickResult returns the chosen backup file path and inspected metadata.
type BackupFilePickResult struct {
	Cancelled bool                 `json:"cancelled,omitempty"`
	FilePath  string               `json:"filePath,omitempty"`
	FileName  string               `json:"fileName,omitempty"`
	Inspect   *BackupInspectResult `json:"inspect,omitempty"`
}

// BackupExportRPCResult returns serialized backup content over Engine JSON RPC (for mobile DocumentWriter).
type BackupExportRPCResult struct {
	Content       string `json:"content"`
	Encrypted     bool   `json:"encrypted"`
	ServerCount   int    `json:"serverCount"`
	KeyCount      int    `json:"keyCount"`
	ShortcutCount int    `json:"shortcutCount"`
	TemplateCount int    `json:"templateCount"`
	TunnelCount   int    `json:"tunnelCount"`
}
