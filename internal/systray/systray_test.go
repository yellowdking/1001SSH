//go:build windows

package systray

import (
	"runtime"
	"testing"
	"unsafe"
)

func TestWin32StructSizesAndTrayLifecycle(t *testing.T) {
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		if got := unsafe.Sizeof(notifyIconDataW{}); got != 976 {
			t.Fatalf("NOTIFYICONDATAW size = %d, want 976", got)
		}
		if got := unsafe.Sizeof(wndClassExW{}); got != 80 {
			t.Fatalf("WNDCLASSEXW size = %d, want 80", got)
		}
	}

	tray := Start(Options{
		Tooltip:     "1001SSH-Test",
		WindowTitle: "1001SSH-Test",
	})
	if tray == nil {
		t.Fatal("expected non-nil tray")
	}
	tray.Stop()
	// Idempotent second Stop must not block or panic.
	tray.Stop()
}
