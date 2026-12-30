//go:build windows

package dragout

import "testing"

func TestResolveKnownFallbackDirs(t *testing.T) {
	if d := fallbackDesktopDir(); d == "" {
		t.Fatal("expected non-empty desktop dir")
	}
	if d := fallbackDownloadsDir(); d == "" {
		t.Fatal("expected non-empty downloads dir")
	}
}
