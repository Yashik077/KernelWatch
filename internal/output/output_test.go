package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Yashik077/kernelwatch/internal/events"
	"github.com/Yashik077/kernelwatch/internal/metrics"
	"github.com/Yashik077/kernelwatch/internal/rules"
	"github.com/Yashik077/kernelwatch/internal/score"
)

func sampleEvent() events.Event {
	return events.Event{
		Type: events.TypeExec, TsNs: 1793700000000000000, PID: 2201, PPID: 1,
		UID: 33, Comm: "nginx", Filename: "/bin/sh", Argv: "sh",
	}
}

func sampleFinding() rules.Finding {
	return rules.Finding{
		RuleID: "KW-101", Title: "shell or interpreter spawned by a network service",
		Severity: rules.SeverityHigh, Score: 80, PID: 2201, Comm: "nginx",
		TsNs: 1793700000000000000, EventType: "exec", Details: "exec /bin/sh (argv0=sh)",
	}
}

func TestJSONRecords(t *testing.T) {
	var buf bytes.Buffer
	w, err := New(&buf, "json")
	if err != nil {
		t.Fatal(err)
	}
	ev := sampleEvent()
	if err := w.Event(ev, []rules.Finding{sampleFinding()}); err != nil {
		t.Fatal(err)
	}
	if err := w.Alert(score.Alert{TsNs: ev.TsNs, PID: 2201, Comm: "nginx", Score: 80, Severity: "high", Rules: []string{"KW-101"}}, ev); err != nil {
		t.Fatal(err)
	}
	if err := w.Stats(metrics.Snapshot{TsNs: ev.TsNs, EventsTotal: 1, AlertsTotal: 1}); err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	var recs []Record
	for _, l := range lines {
		var r Record
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("bad json %q: %v", l, err)
		}
		recs = append(recs, r)
	}
	if recs[0].Kind != KindEvent || recs[0].Event == nil || len(recs[0].Findings) != 1 || recs[0].Alert != nil {
		t.Fatalf("event record: %+v", recs[0])
	}
	if !strings.Contains(lines[0], `"type":"exec"`) || !strings.Contains(lines[0], `"rule_id":"KW-101"`) {
		t.Errorf("unexpected event JSON: %s", lines[0])
	}
	if recs[1].Kind != KindAlert || recs[1].Alert == nil || recs[1].Alert.Score != 80 {
		t.Fatalf("alert record: %+v", recs[1])
	}
	if recs[2].Kind != KindStats || recs[2].Stats == nil || recs[2].Stats.EventsTotal != 1 {
		t.Fatalf("stats record: %+v", recs[2])
	}
	if w.Events() != 1 || w.Alerts() != 1 {
		t.Fatalf("counters: events=%d alerts=%d", w.Events(), w.Alerts())
	}
}

func TestTextFormat(t *testing.T) {
	var buf bytes.Buffer
	w, _ := New(&buf, "text")
	ev := sampleEvent()
	// A plain event without findings prints nothing in text mode.
	if err := w.Event(ev, nil); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("plain event printed in text mode: %q", buf.String())
	}
	if err := w.Event(ev, []rules.Finding{sampleFinding()}); err != nil {
		t.Fatal(err)
	}
	if err := w.Alert(score.Alert{TsNs: ev.TsNs, PID: 2201, Comm: "nginx", Score: 80, Severity: "high", Rules: []string{"KW-101"}, Details: "exec /bin/sh"}, ev); err != nil {
		t.Fatal(err)
	}
	if err := w.Stats(metrics.Snapshot{TsNs: ev.TsNs, EventsTotal: 5, EventsPerSec: 2.5, CPUPercent: 0.5, RSSKB: 4096}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "HIT   high   KW-101") {
		t.Errorf("missing HIT line:\n%s", out)
	}
	if !strings.Contains(out, "ALERT high   pid=2201 comm=nginx score=80 rules=KW-101") {
		t.Errorf("missing ALERT line:\n%s", out)
	}
	if !strings.Contains(out, "STATS events=5 (2.5/s)") {
		t.Errorf("missing STATS line:\n%s", out)
	}
}

func TestUnknownFormat(t *testing.T) {
	if _, err := New(&bytes.Buffer{}, "xml"); err == nil {
		t.Fatal("expected an error for an unknown format")
	}
	// empty format defaults to json
	w, err := New(&bytes.Buffer{}, "")
	if err != nil || w.Format() != "json" {
		t.Fatalf("default format: %v %v", w, err)
	}
}

func TestOpenFileAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	ev := sampleEvent()
	for i := 0; i < 2; i++ {
		w, err := Open(path, "json")
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Event(ev, nil); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(data)), "\n"); len(lines) != 2 {
		t.Fatalf("lines = %d, want 2 (append mode)", len(lines))
	}
}

func TestWriterIsConcurrencySafe(t *testing.T) {
	var buf bytes.Buffer
	w, _ := New(&buf, "json")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = w.Event(sampleEvent(), nil)
			}
		}()
	}
	wg.Wait()
	if w.Events() != 200 {
		t.Fatalf("events = %d, want 200", w.Events())
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 200 {
		t.Fatalf("lines = %d, want 200", len(lines))
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Fatalf("corrupted line: %q", l)
		}
	}
}
