package sshclient

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"text/template"
)

func TestOpsParsersTableDrivenCrossDistro(t *testing.T) {
	t.Run("processes", func(t *testing.T) {
		cases := []struct {
			name      string
			raw       string
			wantCount int
			wantFirst string
			wantCPU   float64
		}{
			{
				name: "gnu_7col_ps_with_rss_comm_args",
				raw: strings.Join([]string{
					"  1024 www-data  45.2  8.5 104856 nginx           nginx: master process /usr/sbin/nginx -g daemon off;",
					"   812 root       0.4  1.2  18432 sshd            sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
					"     2 root       0.0  0.0      0 kthreadd        [kthreadd]",
				}, "\n"),
				wantCount: 3,
				wantFirst: "nginx: master process /usr/sbin/nginx -g daemon off;",
				wantCPU:   45.2,
			},
			{
				name: "alpine_busybox_5col_ps_vsz_comm_args",
				raw: strings.Join([]string{
					"    1 root      1648 init     /sbin/init",
					"  452 root       12m dropbear /usr/sbin/dropbear -F -E -p 22",
					"  890 dnsmasq   2456 dnsmasq  /usr/sbin/dnsmasq -k --user=dnsmasq",
				}, "\n"),
				wantCount: 3,
				wantFirst: "/sbin/init",
				wantCPU:   0,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := parseProcesses(tc.raw)
				if len(got) != tc.wantCount {
					t.Fatalf("got %d processes, want %d: %+v", len(got), tc.wantCount, got)
				}
				if got[0].Command != tc.wantFirst || got[0].CPUPercent != tc.wantCPU {
					t.Fatalf("unexpected first process: %+v", got[0])
				}
			})
		}
	})

	t.Run("listening_ports", func(t *testing.T) {
		cases := []struct {
			name      string
			raw       string
			wantPorts []int
			wantPID0  int
		}{
			{
				name: "centos7_ss_with_netid_and_state_headers",
				raw: strings.Join([]string{
					"Netid  State      Recv-Q Send-Q Local Address:Port               Peer Address:Port",
					"State       Recv-Q Send-Q Local Address:Port               Peer Address:Port",
					"tcp    LISTEN     0      128    *:22                             *:*                   users:((\"sshd\",pid=1050,fd=3))",
					"tcp    ESTAB      0      0      10.0.0.5:22                      10.0.0.99:51234       users:((\"sshd\",pid=2099,fd=4))",
					"udp    UNCONN     0      0      127.0.0.1:323                    *:*                   users:((\"chronyd\",pid=712,fd=5))",
				}, "\n"),
				wantPorts: []int{22, 323},
				wantPID0:  1050,
			},
			{
				name: "alpine_busybox_netstat_with_5col_udp",
				raw: strings.Join([]string{
					"Active Internet connections (only servers)",
					"Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name",
					"tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      452/dropbear",
					"udp        0      0 0.0.0.0:68              0.0.0.0:*",
					"udp        0      0 127.0.0.1:53            0.0.0.0:*                           890/dnsmasq",
				}, "\n"),
				wantPorts: []int{22, 68, 53},
				wantPID0:  452,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := parseListeningPorts(tc.raw)
				if len(got) != len(tc.wantPorts) {
					t.Fatalf("got %d ports, want %d: %+v", len(got), len(tc.wantPorts), got)
				}
				for i, wp := range tc.wantPorts {
					if got[i].Port != wp {
						t.Fatalf("port[%d] = %d, want %d (all=%+v)", i, got[i].Port, wp, got)
					}
				}
				if got[0].PID != tc.wantPID0 {
					t.Fatalf("got[0].PID = %d, want %d", got[0].PID, tc.wantPID0)
				}
			})
		}
	})

	t.Run("docker_availability", func(t *testing.T) {
		cases := []struct {
			name      string
			raw       string
			wantAvail bool
			wantCount int
		}{
			{
				name:      "permission_denied_or_stopped_daemon",
				raw:       "permission denied while trying to connect to the Docker daemon socket\n__DOCKER_AVAILABLE=0__\n",
				wantAvail: false,
				wantCount: 0,
			},
			{
				name:      "running_daemon_zero_containers",
				raw:       "__DOCKER_AVAILABLE=1__\n",
				wantAvail: true,
				wantCount: 0,
			},
			{
				name:      "running_daemon_with_containers",
				raw:       "__DOCKER_AVAILABLE=1__\n0123456789abcdef0123456789abcdef\tweb\tnginx:alpine\trunning\tUp 5m\t0.0.0.0:80->80/tcp\n",
				wantAvail: true,
				wantCount: 1,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				containers, avail := parseDockerLines(tc.raw)
				if avail != tc.wantAvail || len(containers) != tc.wantCount {
					t.Fatalf("avail=%v count=%d, want avail=%v count=%d", avail, len(containers), tc.wantAvail, tc.wantCount)
				}
			})
		}
	})

	t.Run("docker_meta_sha256_restore_and_stale", func(t *testing.T) {
		raw := strings.Join([]string{
			"__DOCKER_AVAILABLE=1__",
			"abcdef0123456789abcdef0123456789\tnpm\tsha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23111111111111111\trunning\tUp 8 minutes\t0.0.0.0:80->80/tcp",
			"__DOCKER_META__\tabcdef0123456789abcdef0123456789\tjc21/nginx-proxy-manager:latest\tsha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23111111111111111\t/opt/npm\tapp",
			`__DOCKER_IMG__	sha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23111111111111111	2026-10-15T08:00:00Z	["jc21/nginx-proxy-manager@sha256:old123"]`,
			"__DOCKER_TAG__\tjc21/nginx-proxy-manager:latest\tsha256:new999\t2026-12-10T12:00:00Z",
		}, "\n")
		containers, avail := parseDockerLines(raw)
		if !avail || len(containers) != 1 {
			t.Fatalf("expected 1 container with avail=true, got avail=%v len=%d", avail, len(containers))
		}
		c := containers[0]
		if c.Image != "jc21/nginx-proxy-manager:latest" {
			t.Fatalf("expected Config.Image restored from sha256, got %q", c.Image)
		}
		if c.ImageCreated != "2026-10-15T08:00:00Z" || c.ComposeDir != "/opt/npm" || c.ComposeService != "app" || !c.ImageStale {
			t.Fatalf("unexpected container metadata: %+v", c)
		}
	})

	t.Run("docker_pipe_delimited_and_repotags_repodigests_fallback", func(t *testing.T) {
		raw := strings.Join([]string{
			"__DOCKER_AVAILABLE=1__",
			"1111222233334444\tnpm\tsha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23111111111111111\trunning\tUp 1 hour\t80/tcp",
			"__DOCKER_META__|1111222233334444|sha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23111111111111111|sha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23111111111111111|/opt/npm|npm",
			`__DOCKER_IMG__|sha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23111111111111111|2026-12-10T01:02:03Z|["jc21/nginx-proxy-manager@sha256:abc123"]|["jc21/nginx-proxy-manager:latest"]`,
			"__DOCKER_TAG__|jc21/nginx-proxy-manager:latest|sha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23111111111111111|2026-12-10T01:02:03Z",
		}, "\n")
		containers, avail := parseDockerLines(raw)
		if !avail || len(containers) != 1 {
			t.Fatalf("expected 1 container, got avail=%v len=%d", avail, len(containers))
		}
		if containers[0].Image != "jc21/nginx-proxy-manager:latest" {
			t.Fatalf("expected RepoTags fallback, got %q", containers[0].Image)
		}
		if containers[0].ImageCreated != "2026-12-10T01:02:03Z" || containers[0].ComposeDir != "/opt/npm" || !containers[0].ImageStale {
			t.Fatalf("unexpected container: %+v", containers[0])
		}

		// Verify RepoDigests fallback when both Config.Image and RepoTags are empty
		rawDigestOnly := strings.Join([]string{
			"__DOCKER_AVAILABLE=1__",
			"2222333344445555\tapp\tsha256:deadbeef1111\trunning\tUp 5m\t80/tcp",
			"__DOCKER_META__|2222333344445555|sha256:deadbeef1111|sha256:deadbeef1111||",
			`__DOCKER_IMG__|sha256:deadbeef1111|2026-12-01T00:00:00Z|["ghcr.io/example/app@sha256:fedcba"]|[]`,
		}, "\n")
		digContainers, _ := parseDockerLines(rawDigestOnly)
		if len(digContainers) != 1 || digContainers[0].Image != "ghcr.io/example/app" {
			t.Fatalf("expected RepoDigests repo fallback, got %+v", digContainers)
		}
	})
}

func TestDockerInspectGoTemplateNilLabelsAndMissingKeySafety(t *testing.T) {
	tmplStr := `{{.Id}}|{{.Config.Image}}|{{.Image}}|{{with .Config.Labels}}{{with (index . "com.docker.compose.project.working_dir")}}{{.}}{{end}}{{end}}|{{with .Config.Labels}}{{with (index . "com.docker.compose.service")}}{{.}}{{end}}{{end}}`
	tmpl, err := template.New("inspect").Funcs(template.FuncMap{
		"json": func(v any) string {
			b, _ := json.Marshal(v)
			return string(b)
		},
	}).Parse(tmplStr)
	if err != nil {
		t.Fatalf("parse inspect template failed: %v", err)
	}

	type cfgStruct struct {
		Image  string
		Labels map[string]string
	}
	type containerStruct struct {
		Id     string
		Image  string
		Config cfgStruct
	}

	inputs := []any{
		containerStruct{Id: "c1", Image: "sha256:aaa", Config: cfgStruct{Image: "nginx:latest", Labels: nil}},
		containerStruct{Id: "c2", Image: "sha256:bbb", Config: cfgStruct{Image: "redis:7", Labels: map[string]string{"other": "1"}}},
		map[string]any{"Id": "c3", "Image": "sha256:ccc", "Config": map[string]any{"Image": "busybox:latest", "Labels": nil}},
		map[string]any{"Id": "c4", "Image": "sha256:ddd", "Config": map[string]any{"Image": "alpine:3", "Labels": map[string]any{"com.docker.compose.service": "web"}}},
	}

	for _, in := range inputs {
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, in); err != nil {
			t.Fatalf("execute failed for %#v: %v", in, err)
		}
		out := buf.String()
		if strings.Contains(out, "<no value>") {
			t.Fatalf("unexpected <no value> in output %q", out)
		}
	}
}

func TestBuildOpsInspectCommandCrossDistroFallbacks(t *testing.T) {
	cmd, err := buildOpsInspectCommand("all")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ss -tulpnH",
		"ss -tulpn",
		"netstat -tulpn",
		"ps -eo pid=,user=,pcpu=,pmem=,rss=,comm=,args=",
		"ps -o pid,user,vsz,comm,args",
		"_dout=$(docker ps -a",
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("expected inspect command to include %q, got:\n%s", want, cmd)
		}
	}
}

func TestOpsParsersSSNetstatLsofPsAndDocker(t *testing.T) {
	ssSample := `tcp   LISTEN 0   4096   0.0.0.0:22      0.0.0.0:*   users:(("sshd",pid=901,fd=3))
tcp   LISTEN 0   511       [::]:443        [::]:*   users:(("nginx",pid=1024,fd=8))
udp   UNCONN 0   0      127.0.0.53%lo:53 0.0.0.0:*  users:(("systemd-resolve",pid=410,fd=12))`
	portsSS := parseListeningPorts(ssSample)
	if len(portsSS) != 3 || portsSS[0].Port != 22 || portsSS[0].PID != 901 || portsSS[1].Port != 443 || portsSS[2].LocalAddr != "127.0.0.53" {
		t.Fatalf("unexpected ss parsed ports: %+v", portsSS)
	}

	netstatSample := `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:8080            0.0.0.0:*               LISTEN      3310/node
udp        0      0 127.0.0.1:8125          0.0.0.0:*                           4412/statsd`
	portsNS := parseListeningPorts(netstatSample)
	if len(portsNS) != 2 || portsNS[0].Port != 8080 || portsNS[0].Process != "node" || portsNS[1].Proto != "udp" || portsNS[1].PID != 4412 {
		t.Fatalf("unexpected netstat parsed ports: %+v", portsNS)
	}

	lsofSample := `COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
ControlCe 589   me    8u  IPv4 0x1122334455667788      0t0  TCP *:7000 (LISTEN)
postgres  992   pg    5u  IPv6 0x9988776655443322      0t0  TCP [::1]:5432 (LISTEN)`
	portsLsof := parseListeningPorts(lsofSample)
	if len(portsLsof) != 2 || portsLsof[0].Port != 7000 || portsLsof[0].LocalAddr != "0.0.0.0" || portsLsof[1].Port != 5432 || portsLsof[1].LocalAddr != "::1" {
		t.Fatalf("unexpected lsof parsed ports: %+v", portsLsof)
	}

	psSample := `  1024 www-data  32.5  8.1 nginx -g daemon off;
   901 root       0.1  0.4 sshd`
	procs := parseProcessLines(psSample)
	if len(procs) != 2 || procs[0].PID != 1024 || procs[0].CPUPercent != 32.5 || procs[0].Command != "nginx -g daemon off;" {
		t.Fatalf("unexpected parsed processes: %+v", procs)
	}

	containers, avail := parseDockerLines("__DOCKER_AVAILABLE=0__\n")
	if avail || len(containers) != 0 {
		t.Fatalf("expected dockerAvailable=false, got avail=%v containers=%+v", avail, containers)
	}

	containers2, avail2 := parseDockerLines("__DOCKER_AVAILABLE=1__\n0123456789abcdef0123456789abcdef\tapi\tgolang:1.26\trunning\tUp 2d\t8080/tcp\n")
	if !avail2 || len(containers2) != 1 || containers2[0].ID != "0123456789ab" {
		t.Fatalf("expected 12-char trimmed container ID, got avail=%v %+v", avail2, containers2)
	}
}
