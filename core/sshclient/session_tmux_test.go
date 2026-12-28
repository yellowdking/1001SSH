package sshclient

import (
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestBuildTmuxAutoAttachCommandSanitization(t *testing.T) {
	if cmd := buildTmuxAutoAttachCommand(&models.ServerConfig{TmuxAutoAttach: false}); cmd != "" {
		t.Fatalf("expected empty command when disabled, got %q", cmd)
	}
	cmd := buildTmuxAutoAttachCommand(&models.ServerConfig{TmuxAutoAttach: true, TmuxSessionName: "  "})
	want := "if command -v tmux >/dev/null 2>&1; then exec tmux new-session -A -s 'gssh'; else exec \"${SHELL:-/bin/sh}\" -l; fi"
	if cmd != want {
		t.Fatalf("expected default gssh tmux command %q, got %q", want, cmd)
	}
}
