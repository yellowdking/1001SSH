package engine

import (
	"errors"

	"github.com/yellowdking/GravitySSH/core/models"
)

func (e *Engine) dispatchKeysRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "listSSHKeys":
		store, _, err := e.readyDeps()
		if err != nil {
			return nil, true, err
		}
		keys := store.ListSSHKeys()
		if keys == nil {
			keys = []models.SSHKeyMeta{}
		}
		return keys, true, nil

	case "generateSSHKey":
		var req struct {
			Name       string `json:"name"`
			Algorithm  string `json:"algorithm"`
			Passphrase string `json:"passphrase"`
			Comment    string `json:"comment"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		meta, err := store.GenerateSSHKey(req.Name, req.Algorithm, req.Passphrase, req.Comment)
		return meta, true, err

	case "importSSHKey":
		var req struct {
			Name       string `json:"name"`
			PEMContent string `json:"pemContent"`
			Passphrase string `json:"passphrase"`
			Comment    string `json:"comment"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if len(req.PEMContent) > 256*1024 {
			return nil, true, errors.New("密钥内容体积过大")
		}
		meta, err := store.ImportSSHKey(req.Name, req.PEMContent, req.Passphrase, req.Comment)
		return meta, true, err

	case "renameSSHKey":
		var req struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		meta, err := store.RenameSSHKey(req.ID, req.Name)
		return meta, true, err

	case "deleteSSHKey":
		var req struct {
			ID string `json:"id"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		store, _, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		if err := store.DeleteSSHKey(req.ID); err != nil {
			return nil, true, err
		}
		return true, true, nil

	case "deploySSHKey":
		var req struct {
			KeyID        string   `json:"keyId"`
			ServerIDs    []string `json:"serverIds"`
			NewPort      int      `json:"newPort"`
			ClearOldKeys bool     `json:"clearOldKeys"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.DeploySSHKeyToServers(e.bgContext(), req.KeyID, req.ServerIDs, req.NewPort, req.ClearOldKeys)
		if res == nil {
			res = []models.KeyDeployResult{}
		}
		return res, true, err

	case "unlockSSHKeyToPassword":
		var req struct {
			KeyID     string   `json:"keyId"`
			ServerIDs []string `json:"serverIds"`
			Password  string   `json:"password"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		_, sshMgr, err := e.unlockedDeps()
		if err != nil {
			return nil, true, err
		}
		res, err := sshMgr.RestorePasswordLoginForKey(e.bgContext(), req.KeyID, req.ServerIDs, req.Password)
		if res == nil {
			res = []models.KeyDeployResult{}
		}
		return res, true, err

	default:
		return nil, false, nil
	}
}
