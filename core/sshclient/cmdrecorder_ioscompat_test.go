package sshclient

import (
	"reflect"
	"testing"
)

func TestCommandRecorderBasicAndEditingIOS(t *testing.T) {
	var recorded []string
	rec := NewCommandRecorder(func(cmd string) {
		recorded = append(recorded, cmd)
	})

	// Simple command
	rec.Feed([]byte("docker ps -a\r"))
	// Backspace correction
	rec.Feed([]byte("apt updaet\x7f\x7fte\r"))
	// Ctrl+C cancels line
	rec.Feed([]byte("rm -rf /tmp/oops\x03"))
	// Ctrl+U clears line then new command
	rec.Feed([]byte("wrong\x15systemctl status nginx\n"))
	// Left arrow edit
	rec.Feed([]byte("ls -l\x1b[Da\r"))
	// Bracketed paste with multiple lines committed by Enter
	rec.Feed([]byte("\x1b[200~apk update\napk add curl\n\x1b[201~\r"))
	// Bracketed paste split across chunks + aborted with Ctrl+C must NOT record anything!
	rec.Feed([]byte("\x1b[20"))
	rec.Feed([]byte("0~rm -rf /tmp/aborted\necho second\x1b[20"))
	rec.Feed([]byte("1~\x03"))
	// 8-bit CSI (\x9b200~ ... \x9b201~) aborted with Ctrl+C
	rec.Feed([]byte("\x9b200~echo csi8-aborted\r\n\x9b201~\x03"))
	// Ctrl+W deletes previous word
	rec.Feed([]byte("git checkout wrong\x17main\r"))

	want := []string{
		"docker ps -a",
		"apt update",
		"systemctl status nginx",
		"ls -al",
		"apk update",
		"apk add curl",
		"git checkout main",
	}
	if !reflect.DeepEqual(recorded, want) {
		t.Fatalf("recorded mismatch:\ngot:  %#v\nwant: %#v", recorded, want)
	}
}
