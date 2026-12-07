package diag

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRedact(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	in := "x -----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY----- gssh-sync://relay?token=abc&pin=1 ak=SECRET1 password=hunter2 passphrase=zz " + hex + " Authorization: Bearer abc.def 1001xxbox"
	out := Redact(in)
	for _, leak := range []string{"AAAA", "abc&pin", "SECRET1", "hunter2", "zz ", hex, "abc.def", "1001xxbox", "token=abc"} {
		if strings.Contains(out, leak) {
			t.Fatalf("leak %q in %q", leak, out)
		}
	}
}

func TestRecorderRing(t *testing.T) {
	r := NewRecorder()
	for i := 0; i < 300; i++ {
		r.RecordInfo("d", "s", 1, fmt.Sprintf("n%d password=p%d", i, i))
	}
	r.RecordError("ssh", "dial", 5, New(ErrSSHDial, "ssh", "dial", "boom"))
	s := r.Snapshot(0)
	if len(s.Entries) != 256 || s.TotalRecorded != 301 || s.ErrorCount != 1 {
		t.Fatalf("%d %d %d", len(s.Entries), s.TotalRecorded, s.ErrorCount)
	}
	if s.Entries[255].Code != string(ErrSSHDial) || strings.Contains(r.ExportText(10), "p299") {
		t.Fatal("bad export")
	}
	if len(r.Snapshot(5).Entries) != 5 {
		t.Fatal("limit")
	}
	r.Clear()
	if len(r.Snapshot(0).Entries) != 0 {
		t.Fatal("clear")
	}
}

func TestCodeOf(t *testing.T) {
	if CodeOf(nil) != OK || CodeOf(errors.New("x")) != ErrInternal {
		t.Fatal("basic")
	}
	w := Wrap(ErrVaultLocked, "v", "s", "m", errors.New("c"))
	if CodeOf(fmt.Errorf("outer: %w", w)) != ErrVaultLocked || !strings.Contains(w.Error(), "c") {
		t.Fatal("wrap")
	}
	if CodeOf(errors.New("ssh: unable to authenticate")) != ErrSSHAuth {
		t.Fatal("classify")
	}
}
