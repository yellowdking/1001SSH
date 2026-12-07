package sshclient

import (
	"strings"
	"testing"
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
