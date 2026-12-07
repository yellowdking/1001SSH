package diag

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const recorderCapacity = 256

// Entry is one redacted diagnostic record.
type Entry struct {
	Seq        uint64 `json:"seq"`
	Timestamp  string `json:"timestamp"`
	Level      string `json:"level"`
	Domain     string `json:"domain"`
	Stage      string `json:"stage"`
	Code       string `json:"code"`
	DurationMs int64  `json:"durationMs"`
	Source     string `json:"source"`
	Detail     string `json:"detail"`
}

// Summary is a snapshot of the recorder.
type Summary struct {
	TotalRecorded uint64  `json:"totalRecorded"`
	ErrorCount    int     `json:"errorCount"`
	Entries       []Entry `json:"entries"`
}

// Recorder is an in-memory ring buffer; it is never persisted.
type Recorder struct {
	mu    sync.Mutex
	buf   []Entry
	seq   uint64
	total uint64
}

func NewRecorder() *Recorder { return &Recorder{} }

var defaultRecorder = NewRecorder()

func DefaultRecorder() *Recorder { return defaultRecorder }

func (r *Recorder) add(e Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	r.total++
	e.Seq = r.seq
	e.Timestamp = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	e.Detail = Redact(e.Detail)
	if len(r.buf) >= recorderCapacity {
		copy(r.buf, r.buf[1:])
		r.buf = r.buf[:recorderCapacity-1]
	}
	r.buf = append(r.buf, e)
}

// RecordInfo records a non-error event.
func (r *Recorder) RecordInfo(domain, stage string, durationMs int64, detail string) {
	r.add(Entry{Level: "info", Domain: domain, Stage: stage, Code: string(OK), DurationMs: durationMs, Source: caller(2), Detail: detail})
}

// RecordError records a failure; nil err is ignored.
func (r *Recorder) RecordError(domain, stage string, durationMs int64, err error) {
	if err == nil {
		return
	}
	e := Entry{Level: "error", Domain: domain, Stage: stage, Code: string(CodeOf(err)), DurationMs: durationMs, Source: caller(2), Detail: err.Error()}
	var ce *CodedError
	if errors.As(err, &ce) {
		if ce.Domain != "" && domain == "" {
			e.Domain = ce.Domain
		}
		if ce.Stage != "" && stage == "" {
			e.Stage = ce.Stage
		}
		if ce.Source != "" {
			e.Source = ce.Source
		}
	}
	r.add(e)
}

func (r *Recorder) Snapshot(limit int) Summary {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := Summary{TotalRecorded: r.total}
	for _, e := range r.buf {
		if e.Level == "error" {
			s.ErrorCount++
		}
	}
	src := r.buf
	if limit > 0 && len(src) > limit {
		src = src[len(src)-limit:]
	}
	s.Entries = append([]Entry{}, src...)
	return s
}

func (r *Recorder) ExportText(limit int) string {
	s := r.Snapshot(limit)
	var b strings.Builder
	for _, e := range s.Entries {
		fmt.Fprintf(&b, "#%d %s %s %s/%s %s %dms %s %s\n", e.Seq, e.Timestamp, strings.ToUpper(e.Level), e.Domain, e.Stage, e.Code, e.DurationMs, e.Source, strings.ReplaceAll(e.Detail, "\n", " "))
	}
	return b.String()
}

func (r *Recorder) Clear() {
	r.mu.Lock()
	r.buf = nil
	r.mu.Unlock()
}
