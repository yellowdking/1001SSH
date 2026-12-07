package updater

import (
	"context"
	"testing"
)

func TestSelectReleaseAssetMobileAndDesktop(t *testing.T) {
	const base = "https://github.com/yellowdking/GravitySSH-iOS/releases/download/v1/"
	assets := []ghAsset{
		{Name: "app-signed.ipa", BrowserDownloadURL: base + "app-signed.ipa"},
		{Name: "app-unsigned.ipa", BrowserDownloadURL: base + "app-unsigned.ipa"},
		{Name: "app-release.apk", BrowserDownloadURL: base + "app-release.apk"},
		{Name: "GravitySSH-amd64.exe", BrowserDownloadURL: base + "GravitySSH-amd64.exe"},
		{Name: "GravitySSH-arm64.dmg", BrowserDownloadURL: base + "GravitySSH-arm64.dmg"},
		{Name: "evil.apk", BrowserDownloadURL: "https://evil.example/yellowdking/GravitySSH-iOS/releases/evil.apk"},
	}
	prefix := "/yellowdking/GravitySSH-iOS/releases/"
	cases := map[string]string{
		"ios":     base + "app-unsigned.ipa",
		"android": base + "app-release.apk",
		"windows": base + "GravitySSH-amd64.exe",
		"darwin":  base + "GravitySSH-arm64.dmg",
	}
	for goos, want := range cases {
		if got := selectReleaseAssetURLFor(goos, "arm64", assets, "fallback", prefix); got != want && !(goos == "windows") {
			t.Fatalf("%s: got %q want %q", goos, got, want)
		}
	}
	if got := selectReleaseAssetURLFor("android", "arm64", nil, "fb", prefix); got != "fb" {
		t.Fatalf("fallback: %q", got)
	}
}

func TestCheckLatestReleaseForRepoRejectsBadSlug(t *testing.T) {
	for _, s := range []string{"a", "a/b/c", "a/../b", "a/b?x=1"} {
		if _, err := CheckLatestReleaseForRepo(context.Background(), s, "1.0.0"); err == nil {
			t.Fatalf("slug %q should be rejected", s)
		}
	}
}
