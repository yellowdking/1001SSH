package schema

import (
	"encoding/json"
	"runtime"
)

func serverSchema() EntitySchema {
	return EntitySchema{Entity: "Server", Version: 1, Fields: []FieldSpec{
		strField("id", "id", "", false),
		strField("name", "name", "", false),
		strField("group", "group", "", false),
		strField("color", "color", "", false),
		strField("host", "host", "", true),
		intField("port", "port", 22, 1, 65535),
		strField("username", "username", "root", false),
		enumField("authType", "authType", "password", "password", "key", "both"),
		secretField("password", "password"),
		strField("sshKeyId", "sshKeyId", "", false),
		enumField("proxyType", "proxy.type", "none", "none", "socks5", "http"),
		strField("proxyHost", "proxy.host", "", false),
		intField("proxyPort", "proxy.port", 0, 0, 65535),
		secretField("proxyPassword", "proxy.password"),
		enumField("jumpMode", "jumpHost.mode", "none", "none", "server", "custom"),
		intField("keepAliveSec", "keepAliveSeconds", 30, 0, 3600),
		intField("connectTimeoutSec", "timeoutSeconds", 15, 3, 120),
		intField("execTimeoutSec", "execTimeoutSeconds", 30, 5, 600),
		strField("defaultRemotePath", "defaultRemotePath", "", false),
		strField("startupCommand", "startupCommand", "", false),
		boolField("tmuxAutoAttach", "tmuxAutoAttach", false),
		strField("tmuxSessionName", "tmuxSessionName", "", false),
		strField("notes", "notes", "", false),
	}}
}

func settingsSchema() EntitySchema {
	d := DefaultFontFamily()
	return EntitySchema{Entity: "AppSettings", Version: 1, Fields: []FieldSpec{
		enumField("theme", "theme", "obsidian", "obsidian", "daylight"),
		boolField("autocompleteEnabled", "autocompleteEnabled", true),
		boolField("autocompleteFromHistory", "autocompleteFromHistory", true),
		boolField("autoOpenSftp", "autoOpenSftp", true),
		strField("terminalFontFamily", "terminalFontFamily", d, false),
		intField("terminalFontSize", "terminalFontSize", 14, 10, 32),
		intField("defaultKeepAliveSeconds", "defaultKeepAliveSeconds", 30, 0, 600),
		intField("maxHistoryEntries", "maxHistoryEntries", 2000, 50, 20000),
		intField("scrollbackLines", "scrollbackLines", 5000, 500, 100000),
		intField("autoLockMinutes", "autoLockMinutes", 0, 0, 1440),
		boolField("closeToTray", "closeToTray", runtime.GOOS == "windows"),
		boolField("recordCommands", "recordCommands", true),
		boolField("monitorBarEnabled", "monitorBarEnabled", true),
		boolField("sftpFollowTerminal", "sftpFollowTerminal", true),
		boolField("pasteGuardEnabled", "pasteGuardEnabled", true),
		boolField("keywordHighlightEnabled", "keywordHighlightEnabled", true),
		boolField("autoSwitchEnglishIme", "autoSwitchEnglishIme", runtime.GOOS == "windows" || runtime.GOOS == "darwin"),
		boolField("checkUpdatesOnStartup", "checkUpdatesOnStartup", true),
		strField("syncRelayUrl", "syncRelayUrl", "", false),
		boolField("appProxyEnabled", "appProxyEnabled", false),
		enumField("appProxyType", "appProxyType", "http", "none", "http", "socks5"),
		strField("appProxyHost", "appProxyHost", "", false),
		intField("appProxyPort", "appProxyPort", 0, 0, 65535),
		strField("appProxyUsername", "appProxyUsername", "", false),
		secretField("appProxyPassword", "appProxyPassword"),
	}}
}

func sshKeySchema() EntitySchema {
	return EntitySchema{Entity: "SSHKey", Version: 1, Fields: []FieldSpec{
		strField("id", "id", "", true),
		strField("name", "name", "", true),
		enumField("keyType", "keyType", "ed25519", "ed25519", "rsa", "ecdsa"),
		strField("fingerprint", "fingerprint", "", false),
		strField("publicKey", "publicKey", "", false),
		secretField("privateKeyPem", "privateKeyPem"),
		secretField("passphrase", "passphrase"),
		strField("comment", "comment", "", false),
	}}
}

func shortcutSchema() EntitySchema {
	return EntitySchema{Entity: "CommandShortcut", Version: 1, Fields: []FieldSpec{
		strField("id", "id", "", true),
		strField("name", "name", "", true),
		strField("command", "command", "", true),
		strField("description", "description", "", false),
		strField("category", "category", "", false),
		boolField("autoExecute", "autoExecute", false),
		boolField("pinned", "pinned", false),
		intField("useCount", "useCount", 0, 0, 1<<30),
	}}
}

func tunnelSchema() EntitySchema {
	return EntitySchema{Entity: "Tunnel", Version: 1, Fields: []FieldSpec{
		strField("id", "id", "", false),
		strField("serverId", "serverId", "", true),
		strField("name", "name", "", false),
		enumField("mode", "mode", "local", "local", "remote", "dynamic"),
		strField("bindHost", "bindHost", "127.0.0.1", false),
		intField("listenPort", "listenPort", 0, 0, 65535),
		strField("targetHost", "targetHost", "", false),
		intField("targetPort", "targetPort", 0, 0, 65535),
		boolField("autoStart", "autoStart", false),
		strField("createdAt", "createdAt", "", false),
		strField("updatedAt", "updatedAt", "", false),
	}}
}

func syncStateSchema() EntitySchema {
	return EntitySchema{Entity: "VaultSyncState", Version: 1, Fields: []FieldSpec{
		{Name: "masterSeed", JSONKey: "masterSeedB64u", Type: TypeSecret, Secret: true, MergePolicy: "local"},
		strField("localLabel", "localLabel", "", false),
		boolField("officialRelayUnlocked", "officialRelayUnlocked", false),
		{Name: "pendingTokenDeletes", JSONKey: "pendingTokenDeletes", Type: TypeStringList, MergePolicy: "union"},
	}}
}

// DefaultFontFamily mirrors models.DefaultSettings for the running platform.
func DefaultFontFamily() string {
	switch runtime.GOOS {
	case "windows":
		return "\"Cascadia Mono\", \"JetBrains Mono\", \"Consolas\", \"SF Mono\", \"Menlo\", monospace"
	case "ios":
		return "Menlo, \"SF Mono\", monospace"
	case "android":
		return "monospace"
	}
	return "\"SF Mono\", \"Menlo\", \"Monaco\", \"Cascadia Mono\", \"JetBrains Mono\", \"Consolas\", \"Courier New\", monospace"
}

// ListSchemas returns all registered entity schemas (JSON-serializable).
func ListSchemas() []EntitySchema {
	return []EntitySchema{serverSchema(), settingsSchema(), sshKeySchema(), shortcutSchema(), tunnelSchema(), syncStateSchema()}
}

// SchemasJSON is a convenience for UI/tests.
func SchemasJSON() ([]byte, error) { return json.Marshal(ListSchemas()) }

// Lookup returns a field spec by entity and name.
func Lookup(entity, name string) (FieldSpec, bool) {
	for _, s := range ListSchemas() {
		if s.Entity != entity {
			continue
		}
		for _, f := range s.Fields {
			if f.Name == name {
				return f, true
			}
		}
	}
	return FieldSpec{}, false
}
