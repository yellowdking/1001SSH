package sshclient

import (
	"context"
	"fmt"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/schema"
	"golang.org/x/crypto/ssh"
)

func buildTmuxAutoAttachCommand(srv *models.ServerConfig) string {
	if srv == nil || !srv.TmuxAutoAttach {
		return ""
	}
	safeName := schema.SanitizeTmuxSessionName(srv.TmuxSessionName, true)
	return fmt.Sprintf("if command -v tmux >/dev/null 2>&1; then exec tmux new-session -A -s '%s'; else exec \"${SHELL:-/bin/sh}\" -l; fi", safeName)
}

func openShellSession(ctx context.Context, dialRes *DialResult, cols, rows int) (*shellHandles, error) {
	return openShellSessionWithConfig(ctx, dialRes, nil, cols, rows)
}

func openShellSessionWithConfig(ctx context.Context, dialRes *DialResult, srv *models.ServerConfig, cols, rows int) (*shellHandles, error) {
	tmuxCmd := buildTmuxAutoAttachCommand(srv)
	if tmuxCmd != "" {
		sh, err := openPTYSessionCommand(ctx, dialRes, cols, rows, tmuxCmd)
		if err == nil {
			return sh, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		// Fallback to a plain interactive shell on a fresh SSH session (e.g. restricted shell appliance).
		return openPTYSessionCommand(ctx, dialRes, cols, rows, "")
	}
	return openPTYSessionCommand(ctx, dialRes, cols, rows, "")
}

func openPTYSessionCommand(ctx context.Context, dialRes *DialResult, cols, rows int, startCmd string) (*shellHandles, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("打开远程 Shell 已取消: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		dialRes.Close()
	})
	abort := func(sshSess *ssh.Session, prefix string, err error) (*shellHandles, error) {
		stopped := stopCancel()
		if sshSess != nil {
			_ = sshSess.Close()
		}
		if !stopped || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%s: %w", prefix, ctx.Err())
			}
			return nil, fmt.Errorf("%s: %w", prefix, context.Canceled)
		}
		return nil, fmt.Errorf("%s: %w", prefix, err)
	}

	sshSess, err := dialRes.Client.NewSession()
	if err != nil {
		return abort(nil, "创建 SSH 会话失败", err)
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sshSess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		return abort(sshSess, "请求 PTY 终端失败", err)
	}
	_ = sshSess.Setenv("LANG", "en_US.UTF-8")
	_ = sshSess.Setenv("LC_CTYPE", "en_US.UTF-8")
	if err := ctx.Err(); err != nil {
		return abort(sshSess, "初始化终端环境失败", err)
	}

	stdin, err := sshSess.StdinPipe()
	if err != nil {
		return abort(sshSess, "获取 stdin 失败", err)
	}
	stdout, err := sshSess.StdoutPipe()
	if err != nil {
		return abort(sshSess, "获取 stdout 失败", err)
	}
	stderr, err := sshSess.StderrPipe()
	if err != nil {
		return abort(sshSess, "获取 stderr 失败", err)
	}
	if startCmd != "" {
		if err := sshSess.Start(startCmd); err != nil {
			return abort(sshSess, "启动远程 tmux 会话失败", err)
		}
	} else {
		if err := sshSess.Shell(); err != nil {
			return abort(sshSess, "启动远程 Shell 失败", err)
		}
	}
	stopped := stopCancel()
	if !stopped || ctx.Err() != nil {
		_ = sshSess.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("启动远程 Shell 失败: %w", ctx.Err())
		}
		return nil, fmt.Errorf("启动远程 Shell 失败: %w", context.Canceled)
	}
	return &shellHandles{sshSess: sshSess, stdin: stdin, stdout: stdout, stderr: stderr}, nil
}
