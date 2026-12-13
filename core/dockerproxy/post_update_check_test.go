package dockerproxy

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestParsePostUpdateHealthOutput(t *testing.T) {
	t.Run("detects postgres named collation mismatch", func(t *testing.T) {
		raw := strings.Join([]string{
			"__GSSH_HSTATE__|abc123456789|/metatube-postgres|running|0",
			"__GSSH_HLOG_START__|abc123456789",
			`2026-12-13 10:21:58.904 CST [253] WARNING:  collation "nocase" has version mismatch`,
			`2026-12-13 10:21:58.904 CST [254] WARNING:  collation "nocase" has version mismatch`,
			"__GSSH_HLOG_END__",
		}, "\n")
		got := parsePostUpdateHealthOutput(raw)
		want := "metatube-postgres 检测到排序规则版本不匹配（nocase），建议手工执行 REINDEX 并刷新版本"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("detects database-level collation mismatch and crashed status", func(t *testing.T) {
		raw := strings.Join([]string{
			"__GSSH_HSTATE__|111122223333|/appdb|running|0",
			"__GSSH_HLOG_START__|111122223333",
			`WARNING: database "appdb" has a collation version mismatch`,
			"__GSSH_HLOG_END__",
			"__GSSH_HSTATE__|444455556666|/broken-web|restarting|3",
			"__GSSH_HLOG_START__|444455556666",
			"fatal error starting server",
			"__GSSH_HLOG_END__",
		}, "\n")
		got := parsePostUpdateHealthOutput(raw)
		if !strings.Contains(got, "appdb 检测到排序规则版本不匹配（appdb）") {
			t.Fatalf("expected database collation mismatch warning, got %q", got)
		}
		if !strings.Contains(got, "broken-web 更新后状态异常（restarting），请查看日志") {
			t.Fatalf("expected restarting warning, got %q", got)
		}
	})

	t.Run("returns empty when healthy and logs clean", func(t *testing.T) {
		raw := strings.Join([]string{
			"__GSSH_HSTATE__|999900001111|/metatube|running|0",
			"__GSSH_HLOG_START__|999900001111",
			"[GIN] 2026/12/13 - 02:21:30 | 200 | 1.2ms | GET /",
			"__GSSH_HLOG_END__",
		}, "\n")
		if got := parsePostUpdateHealthOutput(raw); got != "" {
			t.Fatalf("expected empty warning, got %q", got)
		}
	})
}

type readOnlyHealthMockSSH struct {
	commands []string
}

func (m *readOnlyHealthMockSSH) ExecOnSession(_ context.Context, _ string, cmd string, _ io.Reader, _ time.Duration) ([]byte, error) {
	m.commands = append(m.commands, cmd)
	if strings.Contains(cmd, "__GSSH_COMPOSE_NAME_START__") {
		return []byte("__GSSH_COMPOSE_NAME_START__\ndocker-compose.yml\n__GSSH_COMPOSE_NAME_END__\n" +
			"__GSSH_DOCKER_INFO_START__\nlinux|x86_64|\n__GSSH_DOCKER_INFO_END__\n" +
			"__GSSH_COMPOSE_YAML_START__\nservices:\n  postgres:\n    image: postgres:15-alpine\n__GSSH_COMPOSE_YAML_END__\n" +
			"__GSSH_COMPOSE_ENV_START__\n\n__GSSH_COMPOSE_ENV_END__\n"), nil
	}
	if strings.Contains(cmd, "__DK_PS__") {
		return []byte(strings.Join([]string{
			"__DK_AVAIL=1__",
			"__DK_INFO__|linux|x86_64|",
			"__DK_PS__|pg111222333|metatube-postgres|postgres:15-alpine|running",
			"__DK_META__|pg111222333|postgres:15-alpine|sha256:pgimg|/opt/metatube|postgres",
		}, "\n")), nil
	}
	if strings.Contains(cmd, "__GSSH_HSTATE__") {
		return []byte(strings.Join([]string{
			"__GSSH_HSTATE__|pg111222333|/metatube-postgres|running|0",
			"__GSSH_HLOG_START__|pg111222333",
			`WARNING:  collation "nocase" has version mismatch`,
			"__GSSH_HLOG_END__",
		}, "\n")), nil
	}
	return []byte("OK\n"), nil
}

func TestInspectPostUpdateHealthIsStrictlyReadOnly(t *testing.T) {
	origDelay := postUpdateInspectDelay
	postUpdateInspectDelay = 0
	t.Cleanup(func() { postUpdateInspectDelay = origDelay })

	sshMock := &readOnlyHealthMockSSH{}
	got := InspectPostUpdateHealth(context.Background(), sshMock, "s1", []string{"/opt/metatube"}, nil)
	want := "metatube-postgres 检测到排序规则版本不匹配（nocase），建议手工执行 REINDEX 并刷新版本"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, c := range sshMock.commands {
		low := strings.ToLower(c)
		if strings.Contains(low, "docker exec") || strings.Contains(low, "psql") || strings.Contains(low, "reindex") || strings.Contains(low, "alter collation") {
			t.Fatalf("post-update inspection must be strictly read-only, saw command: %s", c)
		}
	}

	var events []models.ComposeUpdateProgressEvent
	err := RunComposeUpdate(context.Background(), sshMock, "s1", "/opt/metatube", "direct", nil, models.ProxyConfig{Type: models.ProxyNone}, func(ev models.ComposeUpdateProgressEvent) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("RunComposeUpdate failed: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("expected progress events")
	}
	last := events[len(events)-1]
	if !last.Done || last.Message != "更新完成" || last.Warning != want {
		t.Fatalf("unexpected final event: %+v", last)
	}
}
