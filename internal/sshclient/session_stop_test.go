package sshclient

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yellowdking/GravitySSH/internal/models"
)

type noopWriteCloser struct {
	mu      sync.Mutex
	written int
	onChunk func(total int)
}

func (w *noopWriteCloser) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.written += len(p)
	total := w.written
	cb := w.onChunk
	w.mu.Unlock()
	if cb != nil {
		cb(total)
	}
	return len(p), nil
}

func (w *noopWriteCloser) Close() error { return nil }

func TestSessionExecContextCancelsImmediatelyOnStopCh(t *testing.T) {
	mgr := NewManager(nil, nil)
	stopCh := make(chan struct{})
	mgr.mu.Lock()
	mgr.sessions["sess-exec"] = &sessionState{stopCh: stopCh}
	mgr.mu.Unlock()

	ctx, cancel := mgr.sessionExecContext("sess-exec", 30*time.Second)
	defer cancel()

	select {
	case <-ctx.Done():
		t.Fatal("ctx should not be cancelled before stopCh closes")
	default:
	}

	close(stopCh)
	select {
	case <-ctx.Done():
	case <-time.After(500 * time.Millisecond):
		t.Fatal("expected sessionExecContext to cancel immediately when stopCh closes")
	}
	// Double cancel must be safe (idempotent sync.Once).
	cancel()
	cancel()
}

func TestWriteInputAbortsLargePasteImmediatelyOnStopCh(t *testing.T) {
	mgr := NewManager(nil, nil)
	stopCh := make(chan struct{})
	var closeOnce sync.Once
	sink := &noopWriteCloser{
		onChunk: func(total int) {
			if total >= writeChunkSize {
				closeOnce.Do(func() { close(stopCh) })
			}
		},
	}
	mgr.mu.Lock()
	mgr.sessions["sess-paste"] = &sessionState{
		stdin:  sink,
		stopCh: stopCh,
	}
	mgr.mu.Unlock()

	// 256 KiB payload would take ~1.25s if sleeping 5ms across all 256 chunks.
	bigPaste := strings.Repeat("A", 256*writeChunkSize)
	start := time.Now()
	err := mgr.WriteInput("sess-paste", bigPaste)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected WriteInput to return error when stopCh closes mid-paste")
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("expected immediate paste abort on stopCh close, took %v", elapsed)
	}
	if bytes.Repeat([]byte("A"), sink.written) == nil || sink.written >= len(bigPaste) {
		t.Fatalf("expected partial write before abort, wrote %d / %d", sink.written, len(bigPaste))
	}
}

func TestDisconnectAndCloseAllCancelActiveTransfers(t *testing.T) {
	mgr := NewManager(nil, nil)
	mgr.sessions["s1"] = &sessionState{stopCh: make(chan struct{})}
	mgr.sessions["s2"] = &sessionState{stopCh: make(chan struct{})}

	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel1()
	defer cancel2()
	mgr.registerTransfer("t1", "s1", cancel1)
	mgr.registerTransfer("t2", "s2", cancel2)

	mgr.Disconnect("s1")
	if ctx1.Err() == nil {
		t.Fatal("expected Disconnect(s1) to cancel s1 transfer context")
	}
	if ctx2.Err() != nil {
		t.Fatal("expected Disconnect(s1) not to cancel s2 transfer context")
	}

	mgr.CloseAll()
	if ctx2.Err() == nil {
		t.Fatal("expected CloseAll() to cancel remaining transfer contexts")
	}
}

func TestDialHTTPConnectRejectsControlCharsAndDirCacheClosedGuard(t *testing.T) {
	if _, err := dialHTTPConnect(context.Background(), "127.0.0.1:8080", "u", "p", "10.0.0.1:22\r\nX-Injected: 1", time.Second); err == nil {
		t.Fatal("expected CRLF in targetAddr to be rejected before dialing")
	}

	closedSess := &sessionState{closed: true}
	putDirCacheIfGen(closedSess, "/root", []models.SFTPFileEntry{{Name: "a"}}, 0)
	if closedSess.dirCache != nil {
		t.Fatal("expected putDirCacheIfGen not to re-allocate dirCache on closed session")
	}
}
