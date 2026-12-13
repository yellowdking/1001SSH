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
			"__GSSH_HSTATE__|444455556666|/broken-web|restarting|3|1|false|",
			"__GSSH_HLOG_START__|444455556666",
			"fatal error starting server",
			"__GSSH_HLOG_END__",
		}, "\n")
		got := parsePostUpdateHealthOutput(raw)
		if !strings.Contains(got, "appdb 检测到排序规则版本不匹配（appdb），建议手工执行 REINDEX 并刷新版本") {
			t.Fatalf("expected database collation mismatch warning, got %q", got)
		}
		if !strings.Contains(got, "broken-web 更新后状态异常（restarting，退出码 1），请查看日志") {
			t.Fatalf("expected restarting warning, got %q", got)
		}
	})

	t.Run("handles extended inspect fields across runtime states", func(t *testing.T) {
		raw := strings.Join([]string{
			"__GSSH_HSTATE__|id-oom|/worker|exited|0|137|true|",
			"__GSSH_HLOG_START__|id-oom",
			"Killed",
			"__GSSH_HLOG_END__",
			"__GSSH_HSTATE__|id-init|/db-init|exited|0|0|false|",
			"__GSSH_HLOG_START__|id-init",
			"init migration completed successfully",
			"__GSSH_HLOG_END__",
			"__GSSH_HSTATE__|id-unhealthy|/api|running|0|0|false|unhealthy",
			"__GSSH_HLOG_START__|id-unhealthy",
			"healthcheck timeout",
			"__GSSH_HLOG_END__",
			"__GSSH_HSTATE__|id-restart|/redis|running|2|0|false|healthy",
			"__GSSH_HLOG_START__|id-restart",
			"Ready to accept connections tcp",
			"__GSSH_HLOG_END__",
		}, "\n")
		got := parsePostUpdateHealthOutput(raw)
		if !strings.Contains(got, "worker 更新后状态异常（exited，退出码 137），更新后发生内存溢出（OOM），请检查内存限制") {
			t.Fatalf("expected OOM warning, got %q", got)
		}
		if strings.Contains(got, "db-init") {
			t.Fatalf("clean exited code 0 container should not produce warning, got %q", got)
		}
		if !strings.Contains(got, "api 健康检查异常（unhealthy），请查看日志") {
			t.Fatalf("expected unhealthy warning, got %q", got)
		}
		if !strings.Contains(got, "redis 更新后发生重启（2 次），请查看日志") {
			t.Fatalf("expected restart warning, got %q", got)
		}
	})

	t.Run("detects cross-ecosystem log alerts and strips ansi colors", func(t *testing.T) {
		cases := []struct {
			name    string
			status  string
			logLine string
			wantSub string
		}{
			{
				name:    "postgres major data dir mismatch",
				status:  "exited|0|1|false|",
				logLine: `FATAL:  database files are incompatible with server`,
				wantSub: "数据目录与当前 PostgreSQL 版本不兼容，需按官方流程升级数据",
			},
			{
				name:    "mysql upgrade alert",
				status:  "running|0|0|false|",
				logLine: `[ERROR] Native table 'performance_schema'.'events' has the wrong structure, please run mysql_upgrade`,
				wantSub: "检测到 MySQL/MariaDB 版本或表结构兼容异常",
			},
			{
				name:    "mariadb crashed table",
				status:  "running|0|0|false|",
				logLine: `ERROR 145 (HY000): Table './db/items' is marked as crashed and should be repaired`,
				wantSub: "检测到 MySQL/MariaDB 版本或表结构兼容异常",
			},
			{
				name:    "innodb corruption",
				status:  "exited|0|1|false|",
				logLine: `InnoDB: Database page corruption on disk or a failed file read`,
				wantSub: "检测到数据库文件损坏告警",
			},
			{
				name:    "redis rdb incompatibility",
				status:  "exited|0|1|false|",
				logLine: `# Can't handle RDB format version 12`,
				wantSub: "检测到 Redis/Valkey 持久化文件不兼容或损坏",
			},
			{
				name:    "mongodb fcv incompatibility",
				status:  "exited|0|14|false|",
				logLine: `UPGRADE PROBLEM: Found an invalid featureCompatibilityVersion document`,
				wantSub: "检测到 MongoDB 兼容版本或存储引擎异常",
			},
			{
				name:    "sqlite corruption",
				status:  "running|0|0|false|",
				logLine: `SqliteError: database disk image is malformed`,
				wantSub: "检测到 SQLite 数据库损坏",
			},
			{
				name:    "npm knex migration failure",
				status:  "running|0|0|false|",
				logLine: "\x1b[31mERROR\x1b[0m Knex: error while migrating sqlite",
				wantSub: "检测到数据库迁移失败",
			},
			{
				name:    "nginx npm config error",
				status:  "running|0|0|false|",
				logLine: `nginx: [emerg] unknown directive "proxy_foo" in /etc/nginx/conf.d/proxy.conf:12`,
				wantSub: "检测到 Nginx 配置错误",
			},
			{
				name:    "caddy traefik proxy error",
				status:  "exited|0|1|false|",
				logLine: `Error: loading initial config: loading new config: http app module failed`,
				wantSub: "检测到代理配置异常",
			},
			{
				name:    "port conflict",
				status:  "exited|0|1|false|",
				logLine: `listen tcp 0.0.0.0:8080: bind: address already in use (EADDRINUSE)`,
				wantSub: "检测到端口被占用",
			},
			{
				name:    "volume permission error",
				status:  "running|0|0|false|",
				logLine: `open /data/config.json: permission denied`,
				wantSub: "检测到挂载目录或文件权限异常",
			},
			{
				name:    "disk full",
				status:  "running|0|0|false|",
				logLine: `write /var/lib/data/db.wal: no space left on device`,
				wantSub: "检测到磁盘空间不足，请及时清理",
			},
			{
				name:    "tls cert failure",
				status:  "running|0|0|false|",
				logLine: `failed to load TLS certificate: x509: certificate has expired`,
				wantSub: "检测到 TLS 证书加载异常",
			},
			{
				name:    "arch or glibc mismatch",
				status:  "exited|0|126|false|",
				logLine: `exec /usr/bin/app: exec format error`,
				wantSub: "检测到运行环境或架构不兼容",
			},
			{
				name:    "missing required env",
				status:  "exited|0|1|false|",
				logLine: `Error: environment variable DB_PASSWORD is required`,
				wantSub: "检测到配置或环境变量异常",
			},
			{
				name:    "node oom",
				status:  "exited|0|134|false|",
				logLine: `FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory`,
				wantSub: "检测到应用内存溢出（OOM），请检查内存限制",
			},
			{
				name:    "s6 or node fatal fallback on running container",
				status:  "running|0|0|false|",
				logLine: "\x1b[31mError: Cannot find module '/app/dist/index.js'\x1b[0m",
				wantSub: "日志中检测到致命错误，请查看日志",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				raw := strings.Join([]string{
					"__GSSH_HSTATE__|cid1|/svc|" + tc.status,
					"__GSSH_HLOG_START__|cid1",
					tc.logLine,
					"__GSSH_HLOG_END__",
				}, "\n")
				got := parsePostUpdateHealthOutput(raw)
				if !strings.Contains(got, tc.wantSub) {
					t.Fatalf("got %q, want substring %q", got, tc.wantSub)
				}
			})
		}
	})

	t.Run("ignores benign log lines and HTTP 403 noise", func(t *testing.T) {
		raw := strings.Join([]string{
			"__GSSH_HSTATE__|999900001111|/metatube|running|0|0|false|healthy",
			"__GSSH_HLOG_START__|999900001111",
			"[GIN] 2026/12/13 - 02:21:30 | 200 | 1.2ms | GET /",
			"INFO starting server with --log-level=fatal",
			"INFO non-fatal warning ignored fatal=false",
			`nginx 1.2.3.4 "GET /admin HTTP/1.1" 403 Forbidden`,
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
			"__GSSH_HSTATE__|pg111222333|/metatube-postgres|running|0|0|false|",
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
		if strings.Contains(low, "docker exec") ||
			strings.Contains(low, "psql") ||
			strings.Contains(low, "mysql") ||
			strings.Contains(low, "redis-cli") ||
			strings.Contains(low, "mongosh") ||
			strings.Contains(low, "reindex") ||
			strings.Contains(low, "alter collation") {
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
