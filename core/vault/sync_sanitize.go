package vault

import (
	"strings"

	"github.com/google/uuid"
	"github.com/yellowdking/GravitySSH/core/models"
)

func sanitizeKeys(in []models.SSHKeyRecord) []models.SSHKeyRecord {
	keys, _, _ := sanitizeKeysWithMap(in)
	return keys
}

func sanitizeKeysWithMap(in []models.SSHKeyRecord) ([]models.SSHKeyRecord, map[string]string, map[string]bool) {
	seenID := make(map[string]bool, len(in))
	byFP := make(map[string]string, len(in))
	keyMap := make(map[string]string, len(in))
	validIDs := make(map[string]bool, len(in))
	out := make([]models.SSHKeyRecord, 0, len(in))
	for _, rawKey := range in {
		origID := strings.TrimSpace(rawKey.ID)
		k, hasPEM, ok := sanitizeIncomingSSHKey(rawKey)
		if !ok || !hasPEM {
			continue
		}
		if k.Fingerprint != "" {
			if existingID, dupFP := byFP[k.Fingerprint]; dupFP {
				if origID != "" {
					keyMap[origID] = existingID
				}
				continue
			}
		}
		k.ID = recordIDOrNew(origID)
		if seenID[k.ID] {
			k.ID = uuid.NewString()
		}
		if k.Name == "" {
			k.Name = defaultGeneratedKeyName(k.KeyType, out)
		}
		seenID[k.ID] = true
		validIDs[k.ID] = true
		if k.Fingerprint != "" {
			byFP[k.Fingerprint] = k.ID
		}
		if origID != "" {
			if _, exists := keyMap[origID]; !exists {
				keyMap[origID] = k.ID
			}
		}
		out = append(out, k)
	}
	return out, keyMap, validIDs
}

func sanitizeServer(srv models.ServerConfig, defaultKeepAlive int) (models.ServerConfig, bool) {
	srv.ID = recordIDOrNew(srv.ID)
	if !normalizeServerConfig(&srv, defaultKeepAlive) {
		return models.ServerConfig{}, false
	}
	return srv, true
}

func sanitizeServers(in []models.ServerConfig, defaultKeepAlive int) []models.ServerConfig {
	out, _, _ := sanitizeServersWithMapsAndIDs(in, defaultKeepAlive, nil, nil)
	return out
}

func sanitizeServersWithMaps(
	in []models.ServerConfig,
	defaultKeepAlive int,
	keyMap map[string]string,
	validKeyIDs map[string]bool,
) []models.ServerConfig {
	out, _, _ := sanitizeServersWithMapsAndIDs(in, defaultKeepAlive, keyMap, validKeyIDs)
	return out
}

func sanitizeServersWithMapsAndIDs(
	in []models.ServerConfig,
	defaultKeepAlive int,
	keyMap map[string]string,
	validKeyIDs map[string]bool,
) ([]models.ServerConfig, map[string]string, map[string]bool) {
	out := make([]models.ServerConfig, 0, len(in))
	indices := make([]int, 0, len(in))
	seenID := make(map[string]bool, len(in))
	srvIDMap := make(map[string]string, len(in))

	for _, rawSrv := range in {
		origID := strings.TrimSpace(rawSrv.ID)
		clean, ok := sanitizeServer(rawSrv, defaultKeepAlive)
		if !ok {
			continue
		}
		if seenID[clean.ID] {
			clean.ID = uuid.NewString()
		}
		seenID[clean.ID] = true
		if origID != "" {
			if _, exists := srvIDMap[origID]; !exists {
				srvIDMap[origID] = clean.ID
			}
		}
		if keyMap != nil {
			clean.SSHKeyID = remapID(keyMap, clean.SSHKeyID)
			clean.JumpHost.SSHKeyID = remapID(keyMap, clean.JumpHost.SSHKeyID)
		}
		if validKeyIDs != nil {
			if clean.SSHKeyID != "" && !validKeyIDs[clean.SSHKeyID] {
				clean.SSHKeyID = ""
				if clean.AuthType == models.AuthKey || clean.AuthType == models.AuthBoth {
					clean.AuthType = models.AuthPassword
				}
			}
			if clean.JumpHost.SSHKeyID != "" && !validKeyIDs[clean.JumpHost.SSHKeyID] {
				clean.JumpHost.SSHKeyID = ""
				if clean.JumpHost.AuthType == models.AuthKey || clean.JumpHost.AuthType == models.AuthBoth {
					clean.JumpHost.AuthType = models.AuthPassword
				}
			}
		}
		indices = append(indices, len(out))
		out = append(out, clean)
	}
	for i := range out {
		if out[i].JumpHost.Mode == models.JumpServer {
			out[i].JumpHost.ServerID = remapID(srvIDMap, out[i].JumpHost.ServerID)
		}
	}
	breakJumpCycles(out, indices)
	return out, srvIDMap, seenID
}

func sanitizeShortcuts(in []models.CommandShortcut) []models.CommandShortcut {
	out := make([]models.CommandShortcut, 0, len(in))
	for _, sc := range in {
		sc.Command = strings.TrimSpace(sc.Command)
		if sc.Command == "" {
			continue
		}
		sc.Name = strings.TrimSpace(sc.Name)
		if sc.Name == "" {
			sc.Name = sc.Command
		}
		sc.Category = strings.TrimSpace(sc.Category)
		sc.Description = strings.TrimSpace(sc.Description)
		sc.ID = recordIDOrNew(sc.ID)
		out = append(out, sc)
	}
	return out
}

func sanitizeTemplates(in []models.BuiltinTemplate) []models.BuiltinTemplate {
	validPresets := builtinPresetIDSet()
	seenPreset := make(map[string]bool)
	seenID := make(map[string]bool)
	out := make([]models.BuiltinTemplate, 0, len(in))
	for _, tpl := range in {
		tpl.Name = strings.TrimSpace(tpl.Name)
		tpl.Command = strings.TrimSpace(tpl.Command)
		if tpl.Name == "" || tpl.Command == "" {
			continue
		}
		tpl.ID = strings.TrimSpace(tpl.ID)
		tpl.PresetID = strings.TrimSpace(tpl.PresetID)
		if tpl.PresetID != "" {
			if !validPresets[tpl.PresetID] || seenPreset[tpl.PresetID] || (tpl.ID != "" && tpl.ID != tpl.PresetID) {
				tpl.PresetID = ""
			} else {
				seenPreset[tpl.PresetID] = true
				tpl.ID = tpl.PresetID
			}
		}
		if tpl.PresetID == "" {
			if tpl.ID == "" || validPresets[tpl.ID] || seenID[tpl.ID] {
				tpl.ID = uuid.NewString()
			}
		}
		seenID[tpl.ID] = true
		out = append(out, tpl)
	}
	return out
}
