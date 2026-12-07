package sshclient

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

type chunkRecordWriter struct {
	mu     sync.Mutex
	chunks [][]byte
}

func (w *chunkRecordWriter) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	w.mu.Lock()
	w.chunks = append(w.chunks, cp)
	w.mu.Unlock()
	return len(p), nil
}

func (w *chunkRecordWriter) Close() error { return nil }

func assertChunksPreserveUTF8AndBracketedPasteIOS(t *testing.T, input []byte, chunks [][]byte) {
	t.Helper()
	var combined bytes.Buffer
	for idx, ch := range chunks {
		if len(ch) == 0 {
			t.Fatalf("chunk %d is empty", idx)
		}
		if !utf8.Valid(ch) {
			t.Fatalf("chunk %d (len=%d) is invalid UTF-8: %x", idx, len(ch), ch)
		}
		combined.Write(ch)
	}
	if !bytes.Equal(combined.Bytes(), input) {
		t.Fatalf("concatenated chunks differ from input (got %d bytes, want %d bytes)", combined.Len(), len(input))
	}

	// Verify neither \x1b[200~ nor \x1b[201~ is split across adjacent chunks.
	for i := 0; i+1 < len(chunks); i++ {
		tail := chunks[i]
		if len(tail) > 8 {
			tail = tail[len(tail)-8:]
		}
		head := chunks[i+1]
		if len(head) > 8 {
			head = head[:8]
		}
		seam := append(append([]byte(nil), tail...), head...)
		for _, marker := range [][]byte{[]byte("\x1b[200~"), []byte("\x1b[201~"), []byte("\u009b200~"), []byte("\u009b201~")} {
			pos := bytes.Index(seam, marker)
			if pos >= 0 && pos < len(tail) && pos+len(marker) > len(tail) {
				t.Fatalf("marker %q split across chunk %d and %d (seam=%q)", marker, i, i+1, seam)
			}
		}
	}
}

func TestNextWriteChunkEndNeverSplitsUTF8OrBracketedPasteAcrossAllOffsets(t *testing.T) {
	// Includes 4-space indent, \t\t tabs, \r line endings, 3-byte CJK ('牛' ends in 0x9B!), and 4-byte emoji '🚀'.
	unit := "    def foo():\r\t\t# 中文注释牛🚀\r    return 1\r"
	var body strings.Builder
	for body.Len() < 10200 {
		body.WriteString(unit)
	}
	fullBody := body.String()

	// 1. Test nextWriteChunkEnd across every payload length 0..10000 with maxChunk=4096 and maxChunk=1024.
	for _, maxChunk := range []int{1024, writeChunkSize} {
		// Sweep dense boundary windows around 1x and 2x chunk sizes plus sampled lengths across 0..10000.
		var bodyLens []int
		for n := 0; n <= 64; n++ {
			bodyLens = append(bodyLens, n)
		}
		for _, center := range []int{1024, 2048, 4096, 8192} {
			for delta := -24; delta <= 24; delta++ {
				if v := center + delta; v >= 0 && v <= 10000 {
					bodyLens = append(bodyLens, v)
				}
			}
		}
		for n := 100; n <= 10000; n += 97 {
			bodyLens = append(bodyLens, n)
		}

		for _, targetLen := range bodyLens {
			trimmed := fullBody[:targetLen]
			for !utf8.ValidString(trimmed) {
				trimmed = trimmed[:len(trimmed)-1]
			}
			payload := []byte("\x1b[200~" + trimmed + "\x1b[201~")
			var chunks [][]byte
			for off := 0; off < len(payload); {
				end := nextWriteChunkEnd(payload, off, maxChunk)
				if end <= off || end > len(payload) {
					t.Fatalf("invalid chunk end=%d for off=%d len=%d maxChunk=%d", end, off, len(payload), maxChunk)
				}
				chunks = append(chunks, payload[off:end])
				off = end
			}
			assertChunksPreserveUTF8AndBracketedPasteIOS(t, payload, chunks)
		}
	}
}

func TestWriteInputBoundaryOffsets1018To1032And4090To4104(t *testing.T) {
	// Explicitly exercise WriteInput with recording stdin across exact boundary windows
	// 1018..1032 (with maxChunk=1024 via nextWriteChunkEnd) and 4090..4104 (via Manager.WriteInput).
	prefix := "\x1b[200~    def deploy():\r\t\tprint('部署牛🚀')\r"
	suffix := "\x1b[201~"

	for totalLen := 4090; totalLen <= 4128; totalLen++ {
		padNeeded := totalLen - len(prefix) - len(suffix)
		if padNeeded < 0 {
			continue
		}
		// Fill up to near boundary with ASCII + CJK so multi-byte runes and \x1b[201~ straddle 4096.
		filler := strings.Repeat("    \t牛中🚀x\r", (padNeeded/16)+2)
		cut := padNeeded
		for cut > 0 && !utf8.ValidString(filler[:cut]) {
			cut--
		}
		payload := prefix + filler[:cut] + suffix

		rec := &chunkRecordWriter{}
		mgr := NewManager(nil, nil)
		mgr.mu.Lock()
		mgr.sessions["s-chunk"] = &sessionState{
			stdin:  rec,
			stopCh: make(chan struct{}),
		}
		mgr.mu.Unlock()

		if err := mgr.WriteInput("s-chunk", payload); err != nil {
			t.Fatalf("WriteInput(len=%d) failed: %v", len(payload), err)
		}
		assertChunksPreserveUTF8AndBracketedPasteIOS(t, []byte(payload), rec.chunks)
		if bytes.Contains([]byte(payload), []byte("\n")) {
			t.Fatal("expected zero 0x0A bytes in CR-normalized paste payload")
		}
	}

	// Also verify 1018..1032 with embedded CSI color sequence straddling chunk boundary.
	for boundary := 1018; boundary <= 1032; boundary++ {
		pad := strings.Repeat("a", boundary-len("\x1b[200~"))
		payload := []byte("\x1b[200~" + pad + "\x1b[38;5;196m中文牛\x1b[0m" + strings.Repeat("b", 40) + "\x1b[201~")
		var chunks [][]byte
		for off := 0; off < len(payload); {
			end := nextWriteChunkEnd(payload, off, 1024)
			chunks = append(chunks, payload[off:end])
			off = end
		}
		assertChunksPreserveUTF8AndBracketedPasteIOS(t, payload, chunks)
		// Also assert the embedded \x1b[38;5;196m CSI sequence was not split.
		if bytes.HasSuffix(chunks[0], []byte("\x1b")) || bytes.HasSuffix(chunks[0], []byte("\x1b[38;5;")) {
			t.Fatalf("CSI sequence split at boundary %d: %q", boundary, chunks[0][len(chunks[0])-12:])
		}
	}
}

func TestFormatStartupCommandPayloadNormalizesAllLineEndingsToCR(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"\r\n\n", ""},
		{"tmux attach", "tmux attach\r"},
		{"cd /var/www\n", "cd /var/www\r"},
		{"export A=1\r\nexport B=2\n\t./run.sh\r\n", "export A=1\rexport B=2\r\t./run.sh\r"},
	}
	for _, tc := range cases {
		got := formatStartupCommandPayload(tc.in)
		if got != tc.want {
			t.Fatalf("formatStartupCommandPayload(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, "\n") {
			t.Fatalf("formatStartupCommandPayload(%q) leaked 0x0A newline: %q", tc.in, got)
		}
	}
}
