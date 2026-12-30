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

func TestClassifyDropWindow(t *testing.T) {
	cases := []struct {
		name     string
		rootCls  string
		childCls string
		want     string
	}{
		{"explorer listview", "CabinetWClass", "SysListView32", "explorer"},
		{"explorer defview", "CabinetWClass", "SHELLDLL_DefView", "explorer"},
		{"explore class", "ExploreWClass", "DirectUIHWND", "explorer"},
		{"desktop progman", "Progman", "SysListView32", "desktop"},
		{"desktop workerw", "WorkerW", "SHELLDLL_DefView", "desktop"},
		{"other app listview", "Chrome_WidgetWin_1", "SysListView32", "other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyDropWindow(tc.rootCls, tc.childCls); got != tc.want {
				t.Fatalf("classifyDropWindow(%q, %q) = %q, want %q", tc.rootCls, tc.childCls, got, tc.want)
			}
		})
	}
}
