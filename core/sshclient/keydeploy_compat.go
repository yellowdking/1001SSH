package sshclient

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"golang.org/x/crypto/ssh"
)

// getKeyDeployPostProbeDialTimeout/setKeyDeployPostProbeDialTimeout alias the post-hardening
// verification dial timeout knob (shared with getKeyDeployVerifyTimeout).
func getKeyDeployPostProbeDialTimeout() time.Duration { return getKeyDeployVerifyTimeout() }

func setKeyDeployPostProbeDialTimeout(d time.Duration) time.Duration {
	return setKeyDeployVerifyTimeout(d)
}

func formatKeyDeploySuccessMessage(newPort, finalPort int, clearOldKeys bool) string {
	switch {
	case newPort > 0 && clearOldKeys:
		return fmt.Sprintf("已部署 · 端口 %d · 已清除旧密钥", finalPort)
	case newPort > 0:
		return fmt.Sprintf("已部署 · 端口 %d", finalPort)
	case clearOldKeys:
		return "已部署 · 已清除旧密钥"
	default:
		return "已部署"
	}
}

func rollbackDetail(rbOut []byte, rbErr error) string {
	detail := strings.TrimSpace(string(rbOut))
	if detail == "" {
		detail = rbErr.Error()
	}
	return tailUTF8Safe(detail, 120)
}

func formatClearOldKeysRollbackMessage(rbOut []byte, rbErr error) string {
	if rbErr == nil {
		return "清理原有密钥失败，已回滚"
	}
	return "清理原有密钥失败，回滚异常: " + rollbackDetail(rbOut, rbErr)
}

func formatPostProbeRollbackMessage(newPort, oldPort int, rbOut []byte, rbErr error) string {
	portChanged := newPort > 0 && newPort != oldPort
	if rbErr == nil {
		if portChanged {
			return fmt.Sprintf("端口 %d 未连通，已回滚（请先放行防火墙/安全组）", newPort)
		}
		return "密钥复核失败，已回滚"
	}
	if portChanged {
		return fmt.Sprintf("端口 %d 未连通，回滚异常: %s", newPort, rollbackDetail(rbOut, rbErr))
	}
	return "密钥复核失败，回滚异常: " + rollbackDetail(rbOut, rbErr)
}

// probeKeyAuthOnce performs one fresh key-auth dial against host:port pinned to expectedHostKey.
func (m *Manager) probeKeyAuthOnce(ctx context.Context, srv *models.ServerConfig, keyID string, port int, expectedHostKey ssh.PublicKey, dialTimeout time.Duration) error {
	return m.probeDeployedKey(ctx, srv, port, keyID, expectedHostKey, dialTimeout)
}

// probePostHardening verifies key login on the final port with retries.
func (m *Manager) probePostHardening(ctx context.Context, srv *models.ServerConfig, keyID string, finalPort int, expectedHostKey ssh.PublicKey) error {
	if m.verifyHardenedEndpoint(ctx, srv, finalPort, keyID, expectedHostKey) {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fmt.Errorf("端口 %d 密钥复核失败", finalPort)
}
