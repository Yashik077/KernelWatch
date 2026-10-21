// Package output writes events and alerts as JSON Lines or text.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Yashik077/kernelwatch/internal/events"
	"github.com/Yashik077/kernelwatch/internal/rules"
	"github.com/Yashik077/kernelwatch/internal/score"
)

const (
	KindEvent = "event"
	KindAlert = "alert"
)

type Record struct {
	Kind     string          `json:"kind"`
	Event    *events.Event   `json:"event,omitempty"`
	Findings []rules.Finding `json:"findings,omitempty"`
	Alert    *score.Alert    `json:"alert,omitempty"`
}

type Writer struct {
	mu     sync.Mutex
	enc    *json.Encoder
	w      io.Writer
	closer io.Closer
	format string
}

// New wraps an existing writer. format is "json" or "text".
func New(w io.Writer, format string) (*Writer, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "text" {
		return nil, fmt.Errorf("output: unknown format %q (want json or text)", format)
	}
	ow := &Writer{w: w, format: format}
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		ow.enc = enc
	}
	return ow, nil
}

// Event writes an event together with the findings that matched it.
func (w *Writer) Event(ev events.Event, findings []rules.Finding) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.format == "json" {
		return w.enc.Encode(Record{Kind: KindEvent, Event: &ev, Findings: findings})
	}
	if len(findings) == 0 {
		return nil
	}
	ts := ev.Time().UTC().Format(time.RFC3339)
	for _, f := range findings {
		if _, err := fmt.Fprintf(w.w, "%s HIT   %-6s %s score=%d pid=%d comm=%s %s\n",
			ts, f.Severity, f.RuleID, f.Score, ev.PID, ev.Comm, ev.Summary()); err != nil {
			return err
		}
	}
	return nil
}

// Alert writes an alert record.
func (w *Writer) Alert(a score.Alert, ev events.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.format == "json" {
		return w.enc.Encode(Record{Kind: KindAlert, Event: &ev, Alert: &a})
	}
	ts := time.Unix(0, a.TsNs).UTC().Format(time.RFC3339)
	_, err := fmt.Fprintf(w.w, "%s ALERT %-6s pid=%d comm=%s score=%d rules=%s (%s)\n",
		ts, a.Severity, a.PID, a.Comm, a.Score, strings.Join(a.Rules, ","), a.Details)
	return err
}

// Open opens path for appending and wraps it. "-" and "" mean stdout.
func Open(path, format string) (*Writer, error) {
	if path == "" || path == "-" {
		return New(os.Stdout, format)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("output: open %s: %w", path, err)
	}
	w, err := New(f, format)
	if err != nil {
		f.Close()
		return nil, err
	}
	w.closer = f
	return w, nil
}

// Close closes the underlying file, if the writer owns one.
func (w *Writer) Close() error {
	if w.closer != nil {
		return w.closer.Close()
	}
	return nil
}
