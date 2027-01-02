package sshclient

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestParseHealthProbeOutputDebianDeep(t *testing.T) {
	raw := `---GSSH_H_META---
UNAME=Linux
OS_ID=debian
OS_LIKE=
OS_PRETTY=Debian GNU/Linux 12 (bookworm)
KERNEL=6.1.0-21-amd64
ARCH=x86_64
VIRT=kvm
UID=0
SUDO_NP=0
HAS_SYSD=1
MEM_KB=2048000
MEM_AVAIL_KB=1024000
SWAP_KB=0
OOM_KILL=2
REBOOT=1
NOW_EPOCH=1760000000
---GSSH_H_DISK---
/ 72% 10485760
---GSSH_H_INODE---
/ 88%
---GSSH_H_UNITS---
nginx.service loaded failed failed A high performance web server
---GSSH_H_PKG---
PM=apt
IDX_TS=1759000000
APT_TOT=12
APT_SEC=3
KERN_PKG=linux-image-6.1.0-22-amd64
---GSSH_H_SSH---
permitrootlogin=yes
passwordauthentication=yes
HAS_AUTH_KEYS=1
---GSSH_H_DOCKER---
DOCKER_OK=1
web-api|restarting|Restarting (1) 5 seconds ago
---GSSH_H_SPACE---
JOURNAL=Archived and active journals take up 1.4G in the file system.
PKG_CACHE_KB=420000
DKDF=Images|1.2GB (40%)
DKDF=Build Cache|600MB
DK_DANGLING_CNT=4
`
	rep := parseHealthProbeOutput(raw, "sess-1", "srv-1", true)
	if !rep.Supported {
		t.Fatal("expected supported report")
	}
	if rep.OSFamily != "debian" {
		t.Fatalf("expected debian, got %q", rep.OSFamily)
	}
	if rep.SecurityUpdates != 3 || rep.TotalUpdates != 12 {
		t.Fatalf("unexpected updates: sec=%d tot=%d", rep.SecurityUpdates, rep.TotalUpdates)
	}
	if !rep.PkgIndexStale || rep.PkgIndexAgeDays < 10 {
		t.Fatalf("expected stale pkg index, got stale=%v age=%d", rep.PkgIndexStale, rep.PkgIndexAgeDays)
	}
	if !rep.RebootRequired || !rep.HasCritical {
		t.Fatalf("expected rebootRequired=true hasCritical=true, got %v %v", rep.RebootRequired, rep.HasCritical)
	}

	if !rep.HasKernelUpdate || rep.KernelUpdatePkg != "linux-image-6.1.0-22-amd64" {
		t.Fatalf("expected kernel update detected, got has=%v pkg=%q", rep.HasKernelUpdate, rep.KernelUpdatePkg)
	}

	byID := make(map[string]models.HealthCheckItem, len(rep.Items))
	for _, it := range rep.Items {
		byID[it.ID] = it
	}

	for _, must := range []string{
		"pkg_updates", "reboot_required", "disk_usage", "inode_usage",
		"failed_units", "oom_kills", "docker_unhealthy", "ssh_auth",
		"journal_logs", "pkg_cache", "docker_dangling", "swap",
	} {
		if _, ok := byID[must]; !ok {
			t.Fatalf("missing expected item %q", must)
		}
	}
	if _, hasBBR := byID["bbr"]; hasBBR {
		t.Fatal("bbr should not be reported")
	}
	if byID["pkg_updates"].RiskTier != models.HealthRiskL2 || byID["pkg_updates"].DefaultChecked {
		t.Fatalf("pkg_updates must be L2 and default unchecked: %+v", byID["pkg_updates"])
	}
	if !byID["journal_logs"].DefaultChecked || byID["journal_logs"].RiskTier != models.HealthRiskL1 {
		t.Fatalf("journal_logs must be L1 and default checked: %+v", byID["journal_logs"])
	}
	if byID["swap"].DefaultChecked {
		t.Fatalf("swap must be default unchecked")
	}
}

func TestParseHealthProbeSuppressesContainerAndLargeMemSwap(t *testing.T) {
	raw := `---GSSH_H_META---
UNAME=Linux
OS_ID=ubuntu
OS_PRETTY=Ubuntu 24.04 LTS
KERNEL=6.8.0
ARCH=x86_64
VIRT=docker
UID=0
SUDO_NP=0
HAS_SYSD=0
MEM_KB=16384000
SWAP_KB=0
OOM_KILL=0
REBOOT=0
NOW_EPOCH=1760000000
---GSSH_H_NET---
CC=cubic
AVAIL_CC=cubic bbr
`
	rep := parseHealthProbeOutput(raw, "s", "v", false)
	if !rep.IsContainer {
		t.Fatal("expected IsContainer=true")
	}
	for _, it := range rep.Items {
		if it.ID == "bbr" || it.ID == "swap" || it.ID == "failed_units" {
			t.Fatalf("unexpected item %q inside container", it.ID)
		}
	}
}

func TestValidateHealthActionBatch(t *testing.T) {
	if _, err := validateHealthActionBatch(nil); err == nil {
		t.Fatal("expected error for empty batch")
	}
	if _, err := validateHealthActionBatch([]string{"clean_journal", "upgrade_security"}); err == nil {
		t.Fatal("expected error mixing L1 and L2")
	}
	specs, err := validateHealthActionBatch([]string{"clean_journal", "clean_pkg_cache", "create_swap"})
	if err != nil || len(specs) != 3 {
		t.Fatalf("expected 3 L1 specs, got %d err=%v", len(specs), err)
	}
	if _, err := validateHealthActionBatch([]string{"enable_bbr"}); err == nil {
		t.Fatal("expected enable_bbr to be rejected")
	}
	specsL2, err := validateHealthActionBatch([]string{"upgrade_security"})
	if err != nil || len(specsL2) != 1 {
		t.Fatalf("expected single L2 spec, got %d err=%v", len(specsL2), err)
	}
	specsKern, err := validateHealthActionBatch([]string{"upgrade_kernel"})
	if err != nil || len(specsKern) != 1 {
		t.Fatalf("expected single kernel L2 spec, got %d err=%v", len(specsKern), err)
	}
	if _, err := validateHealthActionBatch([]string{"upgrade_security", "upgrade_kernel"}); err == nil {
		t.Fatal("expected error mixing two L2 specs")
	}
	if specs, err := validateHealthActionBatch([]string{"reboot_server"}); err != nil || len(specs) != 1 {
		t.Fatalf("expected reboot_server standalone ok, got %d err=%v", len(specs), err)
	}
	if specs, err := validateHealthActionBatch([]string{"disable_ssh_password"}); err != nil || len(specs) != 1 {
		t.Fatalf("expected disable_ssh_password standalone ok, got %d err=%v", len(specs), err)
	}
	if _, err := validateHealthActionBatch([]string{"clean_journal", "reboot_server"}); err == nil {
		t.Fatal("expected error mixing L1 and L3")
	}
}

func TestParseUpdatePreviewOutput(t *testing.T) {
	raw := `PM=debian
Inst openssl [3.0.11] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64])
Inst linux-image-6.1.0-22-amd64 (6.1.94-1 Debian-Security:12/stable-security [amd64])
Inst curl [7.88.1] (7.88.1-10+deb12u6 Debian:12/stable [amd64])
`
	prev := parseUpdatePreviewOutput(raw, true)
	if prev.TotalCount != 3 || prev.SecurityCount != 2 || len(prev.Packages) != 2 {
		t.Fatalf("unexpected preview: %+v", prev)
	}
	if !prev.HasKernelUpdate || len(prev.KernelPackages) != 1 || prev.KernelPackages[0] != "linux-image-6.1.0-22-amd64" {
		t.Fatalf("unexpected kernel preview: %+v", prev)
	}
	if len(prev.HighImpactNames) != 1 || prev.HighImpactNames[0] != "linux-image-6.1.0-22-amd64" {
		t.Fatalf("unexpected high impact packages: %+v", prev.HighImpactNames)
	}
}

func TestBuildIssueLogCommand(t *testing.T) {
	cmd, err := buildIssueLogCommand("failed_units", "mnt-smb.mount, bad;rm -rf /")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cmd == "" {
		t.Fatal("expected non-empty command")
	}
	if _, err := buildIssueLogCommand("unknown_item", ""); err == nil {
		t.Fatal("expected error for unknown item")
	}
}

func TestWrapDetachedPkgUpgradeAndBootGuard(t *testing.T) {
	wrapped := wrapDetachedPkgUpgrade("echo hello")
	for _, must := range []string{
		"1001ssh-pkg-upgrade.pid",
		"1001ssh-pkg-upgrade.log",
		"1001ssh-pkg-upgrade.rc",
		`trap "" HUP PIPE`,
		"nohup sh -c",
		`wait "$UPG_PID"`,
		"echo hello",
	} {
		if !strings.Contains(wrapped, must) {
			t.Fatalf("expected wrapped upgrade script to contain %q", must)
		}
	}

	kernSpec := healthActionCatalog["upgrade_kernel"]
	if !strings.Contains(kernSpec.Script, "153600") || !strings.Contains(kernSpec.Script, "/boot") {
		t.Fatal("expected upgrade_kernel to include /boot free-space guard")
	}

	if !isDetachedUpgradeInterrupt(context.DeadlineExceeded) {
		t.Fatal("expected DeadlineExceeded to be detected as detached interrupt")
	}
	if !isDetachedUpgradeInterrupt(io.EOF) {
		t.Fatal("expected io.EOF to be detected as detached interrupt")
	}
	if !isDetachedUpgradeInterrupt(errors.New("write tcp: broken pipe")) {
		t.Fatal("expected broken pipe to be detected as detached interrupt")
	}
	if isDetachedUpgradeInterrupt(errors.New("exit status 100")) {
		t.Fatal("normal package manager exit error should not be misclassified as connection interrupt")
	}
}
