// Package output writes events, alerts and stats records as JSON Lines
// ("json") or as human readable lines ("text").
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
	"github.com/Yashik077/kernelwatch/internal/metrics"
	"github.com/Yashik077/kernelwatch/internal/rules"
	"github.com/Yashik077/kernelwatch/internal/score"
)

// Kind values of a Record.
const (
	KindEvent = "event"
	KindAlert = "alert"
	KindStats = "stats"
)

// Record is one line of JSON output. Exactly one of the payload fields is
// set, depending on Kind.
type Record struct {
	Kind     string            `json:"kind"`
	Event    *events.Event     `json:"event,omitempty"`
	Findings []rules.Finding   `json:"findings,omitempty"`
	Alert    *score.Alert      `json:"alert,omitempty"`
	Stats    *metrics.Snapshot `json:"stats,omitempty"`
}

// Writer serialises records. It is safe for concurrent use.
type Writer struct {
	mu     sync.Mutex
	enc    *json.Encoder
	w      io.Writer
	closer io.Closer
	format string

	events uint64
	alerts uint64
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

// Open opens path for appending and wraps it. "-" and "" mean stdout.
// The file is created if it does not exist.
func Open(path, format string) (*Writer, error) {
	if path == "" || path == "-" {
		w, err := New(os.Stdout, format)
		if err != nil {
			return nil, err
		}
		return w, nil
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

// Format returns "json" or "text".
func (w *Writer) Format() string { return w.format }

// Events returns the number of event records written.
func (w *Writer) Events() uint64 { return w.events }

// Alerts returns the number of alert records written.
func (w *Writer) Alerts() uint64 { return w.alerts }

// Event writes an event together with the findings that matched it. Events
// without findings are only written in JSON mode; the text mode keeps the
// output readable by printing findings and alerts only.
func (w *Writer) Event(ev events.Event, findings []rules.Finding) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events++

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
	w.alerts++

	if w.format == "json" {
		return w.enc.Encode(Record{Kind: KindAlert, Event: &ev, Alert: &a})
	}
	ts := time.Unix(0, a.TsNs).UTC().Format(time.RFC3339)
	_, err := fmt.Fprintf(w.w, "%s ALERT %-6s pid=%d comm=%s score=%d rules=%s (%s)\n",
		ts, a.Severity, a.PID, a.Comm, a.Score, strings.Join(a.Rules, ","), a.Details)
	return err
}

// Stats writes a metrics snapshot.
func (w *Writer) Stats(s metrics.Snapshot) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.format == "json" {
		return w.enc.Encode(Record{Kind: KindStats, Stats: &s})
	}
	_, err := fmt.Fprintf(w.w, "%s STATS %s\n",
		time.Unix(0, s.TsNs).UTC().Format(time.RFC3339), metrics.FormatSnapshot(s))
	return err
}

// Close closes the underlying file, if the writer owns one. Stdout is left
// open.
func (w *Writer) Close() error {
	if w.closer != nil {
		return w.closer.Close()
	}
	return nil
}
