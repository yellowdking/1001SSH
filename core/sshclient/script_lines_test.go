package sshclient

import (
	"reflect"
	"strings"
	"testing"
)

func TestSplitScriptExecLinesHeredocAndComments(t *testing.T) {
	script := strings.Join([]string{
		"# leading comment stripped",
		"",
		"cat <<'EOF' > /tmp/test.conf",
		"# comment inside heredoc preserved",
		"",
		"port=8080",
		"EOF",
		"  # indented comment outside heredoc stripped",
		"cat <<-END",
		"\thello",
		"",
		"\tEND",
		"echo ready",
	}, "\n")
	got := SplitScriptExecLines(script)
	want := []string{
		"cat <<'EOF' > /tmp/test.conf",
		"# comment inside heredoc preserved",
		"",
		"port=8080",
		"EOF",
		"cat <<-END",
		"\thello",
		"",
		"\tEND",
		"echo ready",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SplitScriptExecLines mismatch:\ngot:  %#v\nwant: %#v", got, want)
	}
}
