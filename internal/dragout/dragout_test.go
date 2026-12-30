package dragout

import (
	"runtime"
	"testing"
)

func TestSanitizeLocalFileName(t *testing.T) {
	cases := map[string]string{
		"report.pdf":     "report.pdf",
		"a:b*c?d<e>f":    "a_b_c_d_e_f",
		`dir/sub\file|x`: "dir_sub_file_x",
		"bad.name. ":     "bad.name",
		"..":             "download",
		"":               "download",
	}
	for in, want := range cases {
		if got := SanitizeLocalFileName(in); got != want {
			t.Fatalf("SanitizeLocalFileName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveKnownFallbackDirs(t *testing.T) {
	if runtime.GOOS != "windows" {
		return
	}
	if d := fallbackDesktopDir(); d == "" {
		t.Fatal("expected non-empty desktop dir")
	}
	if d := fallbackDownloadsDir(); d == "" {
		t.Fatal("expected non-empty downloads dir")
	}
}
