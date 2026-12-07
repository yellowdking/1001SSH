package sshclient

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

type chunkRecordingWriteCloser struct {
	mu     sync.Mutex
	chunks [][]byte
}

func (w *chunkRecordingWriteCloser) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	w.mu.Lock()
	w.chunks = append(w.chunks, cp)
	w.mu.Unlock()
	return len(p), nil
}

func (w *chunkRecordingWriteCloser) Close() error { return nil }

func (w *chunkRecordingWriteCloser) snapshot() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.chunks))
	copy(out, w.chunks)
	return out
}

func sliceViaNextWriteChunkEnd(raw []byte, maxChunk int) [][]byte {
	var chunks [][]byte
	for offset := 0; offset < len(raw); {
		end := nextWriteChunkEnd(raw, offset, maxChunk)
		if end <= offset || end > len(raw) {
			panic("invalid nextWriteChunkEnd bounds")
		}
		chunks = append(chunks, raw[offset:end])
		offset = end
	}
	return chunks
}

func assertChunksPreserveUTF8AndBracketedPaste(t *testing.T, raw []byte, chunks [][]byte, maxChunk int) {
	t.Helper()
	var joined bytes.Buffer
	startCount := 0
	endCount := 0
	for idx, ch := range chunks {
		if len(ch) == 0 || len(ch) > maxChunk {
			t.Fatalf("chunk %d invalid length %d (maxChunk=%d)", idx, len(ch), maxChunk)
		}
		if !utf8.Valid(ch) {
			t.Fatalf("chunk %d is not valid UTF-8: %x", idx, ch)
		}
		startCount += bytes.Count(ch, []byte("\x1b[200~"))
		endCount += bytes.Count(ch, []byte("\x1b[201~"))
		joined.Write(ch)
	}
	if !bytes.Equal(joined.Bytes(), raw) {
		t.Fatalf("concatenated chunks do not match input byte-for-byte: got %d bytes, want %d bytes", joined.Len(), len(raw))
	}
	wantStarts := bytes.Count(raw, []byte("\x1b[200~"))
	wantEnds := bytes.Count(raw, []byte("\x1b[201~"))
	if startCount != wantStarts {
		t.Fatalf("\\x1b[200~ was split across chunks: saw %d intact markers, want %d", startCount, wantStarts)
	}
	if endCount != wantEnds {
		t.Fatalf("\\x1b[201~ was split across chunks: saw %d intact markers, want %d", endCount, wantEnds)
	}
}

func buildIndentedCJKPayload(targetBodyLen int) []byte {
	unit := "    def deploy_配置():\r\t\t# 牛国四图中文注释对齐果检查 🚀\r        return \"牛中\"\r"
	var b strings.Builder
	for b.Len() < targetBodyLen {
		b.WriteString(unit)
	}
	// Trim cleanly on a valid UTF-8 rune boundary to hit exact targetBodyLen when ASCII-padded.
	s := b.String()
	raw := []byte(s)
	if len(raw) > targetBodyLen {
		cut := targetBodyLen
		for cut > 0 && !utf8.RuneStart(raw[cut]) {
			cut--
		}
		raw = raw[:cut]
		for len(raw) < targetBodyLen {
			raw = append(raw, ' ')
		}
	}
	var framed bytes.Buffer
	framed.WriteString("\x1b[200~")
	framed.Write(raw)
	framed.WriteString("\x1b[201~")
	return framed.Bytes()
}

func TestNextWriteChunkEndNeverSplitsUTF8OrBracketedPasteAcrossAllLengths(t *testing.T) {
	// Exhaustive sweep across 0..10000 body bytes for both legacy 1024 and current 4096 chunk sizes,
	// specifically covering every boundary around 1018..1032 and 4090..4104.
	for _, maxChunk := range []int{1024, writeChunkSize} {
		for totalLen := 12; totalLen <= 10000; totalLen += 1 {
			// Focus dense 1-byte steps on 0..2100, 4050..4150, 8150..8250, and sample others every 7 bytes for speed.
			inCriticalWindow := totalLen <= 2100 ||
				(totalLen >= 4050 && totalLen <= 4150) ||
				(totalLen >= 8150 && totalLen <= 8250) ||
				totalLen%7 == 0
			if !inCriticalWindow {
				continue
			}
			bodyLen := totalLen - len("\x1b[200~") - len("\x1b[201~")
			payload := buildIndentedCJKPayload(bodyLen)
			chunks := sliceViaNextWriteChunkEnd(payload, maxChunk)
			assertChunksPreserveUTF8AndBracketedPaste(t, payload, chunks, maxChunk)
		}
	}
}

func TestNextWriteChunkEndPreservesSS3AndOSCSequences(t *testing.T) {
	prefix := strings.Repeat("a", 4094)
	// \x1bOA straddling 4096 -> backs up to 4094 so \x1bOA stays atomic
	rawSS3 := []byte(prefix + "\x1bOArest")
	chunksSS3 := sliceViaNextWriteChunkEnd(rawSS3, 4096)
	if len(chunksSS3) != 2 || string(chunksSS3[1]) != "\x1bOArest" {
		t.Fatalf("expected SS3 sequence to stay intact in second chunk, got %q", chunksSS3)
	}

	// OSC sequence terminated by ESC \ straddling 4096 -> backs up before \x1b]0;
	oscPrefix := strings.Repeat("b", 4088)
	rawOSC := []byte(oscPrefix + "\x1b]0;果host\x1b\\done")
	chunksOSC := sliceViaNextWriteChunkEnd(rawOSC, 4096)
	if len(chunksOSC) != 2 || !bytes.HasPrefix(chunksOSC[1], []byte("\x1b]0;果host\x1b\\")) {
		t.Fatalf("expected incomplete OSC sequence (even containing 0x9C continuation in '果') to stay atomic in second chunk, got %q", chunksOSC)
	}

	// CJK runes containing 0x9B continuation bytes ('牛'=E7 89 9B, '国'=E5 9B BD, '四'=E5 9B 9B, '图'=E5 9B BE)
	// within the trailing 16-byte window MUST NEVER be mistaken for C1 CSI or split mid-rune.
	for pad := 4075; pad <= 4096; pad++ {
		rawCJK := []byte(strings.Repeat("x", pad) + "牛中全国四图部署完成")
		chunksCJK := sliceViaNextWriteChunkEnd(rawCJK, 4096)
		assertChunksPreserveUTF8AndBracketedPaste(t, rawCJK, chunksCJK, 4096)
	}

	// UTF-8 C1 CSI (\u009b = C2 9B) straddling 4096 backs up before 0xC2 cleanly
	for pad := 4090; pad <= 4096; pad++ {
		rawUTF8C1 := []byte(strings.Repeat("y", pad) + "\u009b201~tail")
		chunksUTF8C1 := sliceViaNextWriteChunkEnd(rawUTF8C1, 4096)
		assertChunksPreserveUTF8AndBracketedPaste(t, rawUTF8C1, chunksUTF8C1, 4096)
		c1Count := 0
		for _, ch := range chunksUTF8C1 {
			c1Count += bytes.Count(ch, []byte("\u009b201~"))
		}
		if c1Count != 1 {
			t.Fatalf("expected UTF-8 C1 CSI \\u009b201~ to stay atomic at pad=%d, got %q", pad, chunksUTF8C1)
		}
	}
}

func TestWriteInputPreservesIndentedBracketedPasteAcrossBoundaryOffsets(t *testing.T) {
	if writeChunkSize != 4096 {
		t.Fatalf("expected writeChunkSize=4096, got %d", writeChunkSize)
	}

	// Test real Manager.WriteInput across exact 1018..1032 and 4090..4104 total byte lengths.
	var targetTotals []int
	for n := 1018; n <= 1032; n++ {
		targetTotals = append(targetTotals, n)
	}
	for n := 4090; n <= 4104; n++ {
		targetTotals = append(targetTotals, n)
	}

	for _, total := range targetTotals {
		bodyLen := total - len("\x1b[200~") - len("\x1b[201~")
		payload := buildIndentedCJKPayload(bodyLen)

		rec := &chunkRecordingWriteCloser{}
		mgr := NewManager(nil, nil)
		mgr.sessions["sess-boundary"] = &sessionState{
			stdin:  rec,
			stopCh: make(chan struct{}),
		}

		if err := mgr.WriteInput("sess-boundary", string(payload)); err != nil {
			t.Fatalf("WriteInput(total=%d) failed: %v", total, err)
		}
		chunks := rec.snapshot()
		assertChunksPreserveUTF8AndBracketedPaste(t, payload, chunks, writeChunkSize)

		// Payloads <= 4096 bytes (including 1018..1032) must be written atomically in 1 single SSH write!
		if len(payload) <= writeChunkSize && len(chunks) != 1 {
			t.Fatalf("expected payload len=%d (<= %d) to send in 1 atomic chunk, got %d chunks", len(payload), writeChunkSize, len(chunks))
		}
	}
}

func TestStartupCommandNormalizesLineEndingsToCRWithoutLF(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"\r\n\n", ""},
		{"cd /var/log && ls -la", "cd /var/log && ls -la\r"},
		{"export A=1\ncd /srv\n", "export A=1\rcd /srv\r"},
		{"  line1\r\n\tline2\r\n", "  line1\r\tline2\r"},
	}
	for _, tc := range cases {
		got := formatStartupCommandPayload(tc.in)
		if got != tc.want {
			t.Fatalf("formatStartupCommandPayload(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, "\n") {
			t.Fatalf("formatStartupCommandPayload(%q) leaked raw LF (0x0A): %q", tc.in, got)
		}
	}

	rec := &chunkRecordingWriteCloser{}
	mgr := NewManager(nil, nil)
	stopCh := make(chan struct{})
	mgr.sessions["sess-startup"] = &sessionState{
		stdin:  rec,
		stopCh: stopCh,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.scheduleStartupCommand("sess-startup", "export LANG=C\r\nnano /tmp/a\n", stopCh)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduleStartupCommand timed out")
	}
	chunks := rec.snapshot()
	if len(chunks) != 1 || string(chunks[0]) != "export LANG=C\rnano /tmp/a\r" {
		t.Fatalf("unexpected startup command PTY write: %q", chunks)
	}
}
