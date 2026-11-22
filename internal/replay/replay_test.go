package replay

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yashik077/kernelwatch/internal/output"
	"github.com/Yashik077/kernelwatch/internal/rules"
	"github.com/Yashik077/kernelwatch/internal/score"
)

const tracePath = "../../testdata/trace_attack.jsonl"

func runBuiltin(t *testing.T, path string, format string) (Result, *bytes.Buffer, *output.Writer) {
	t.Helper()
	var buf bytes.Buffer
	w, err := output.New(&buf, format)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(Options{
		TracePath: path,
		Engine:    rules.LoadBuiltin(),
		Scorer:    score.New(score.Config{Threshold: 70, Window: time.Minute, Cooldown: 30 * time.Second}),
		Writer:    w,
		EmitStats: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res, &buf, w
}

func TestReplayAttackTrace(t *testing.T) {
	res, buf, w := runBuiltin(t, tracePath, "json")
	if res.Events != 23 {
		t.Errorf("events = %d, want 23", res.Events)
	}
	if res.Alerts != 3 {
		t.Errorf("alerts = %d, want 3", res.Alerts)
	}
	if res.Labelled != 23 {
		t.Errorf("labelled = %d, want 23", res.Labelled)
	}
	if res.Accuracy.TP != 11 || res.Accuracy.FP != 1 || res.Accuracy.FN != 0 || res.Accuracy.TN != 11 {
		t.Errorf("accuracy = %+v, want tp=11 fp=1 fn=0 tn=11", res.Accuracy)
	}
	if res.DecodeErrors != 0 {
		t.Errorf("decode errors = %d", res.DecodeErrors)
	}
	wantHits := map[string]int{
		"KW-101": 3, "KW-103": 1, "KW-104": 1, "KW-105": 1, "KW-106": 1,
		"KW-107": 1, "KW-108": 1, "KW-109": 2, "KW-110": 1,
	}
	for id, want := range wantHits {
		if res.RuleHits[id] != want {
			t.Errorf("rule %s hits = %d, want %d", id, res.RuleHits[id], want)
		}
	}
	if res.RuleHits["KW-102"] != 0 {
		t.Errorf("KW-102 should not fire on the trace, hits = %d", res.RuleHits["KW-102"])
	}

	// Per-rule accuracy: KW-102 never fires, so its recall is 0 and its
	// precision stays 0 (no predictions).
	acc102 := res.PerRule["KW-102"]
	if acc102.TP != 0 || acc102.FP != 0 || acc102.FN != 11 || acc102.TN != 12 {
		t.Errorf("KW-102 accuracy = %+v", acc102)
	}
	if w.Events() != 23 || w.Alerts() != 3 {
		t.Errorf("writer counters: events=%d alerts=%d", w.Events(), w.Alerts())
	}

	// Output must be valid JSONL: 23 events + 3 alerts + 1 stats.
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 27 {
		t.Fatalf("output lines = %d, want 27", len(lines))
	}
	kinds := map[string]int{}
	for _, line := range lines {
		var rec output.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("bad JSON line %q: %v", line, err)
		}
		kinds[rec.Kind]++
	}
	if kinds["event"] != 23 || kinds["alert"] != 3 || kinds["stats"] != 1 {
		t.Errorf("record kinds: %v", kinds)
	}
}

func TestReplayTextOutput(t *testing.T) {
	res, buf, _ := runBuiltin(t, tracePath, "text")
	if res.Alerts != 3 {
		t.Fatalf("alerts = %d", res.Alerts)
	}
	out := buf.String()
	if !strings.Contains(out, "ALERT") || !strings.Contains(out, "KW-101") {
		t.Fatalf("text output misses alert lines:\n%s", out)
	}
	if !strings.Contains(out, "STATS") {
		t.Fatalf("text output misses the stats line")
	}
}

func TestReplaySkipsBadLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trace.jsonl")
	data := strings.Join([]string{
		`{"type":"exec","ts_ns":1793700000000000000,"pid":1,"comm":"nginx","filename":"/bin/sh","label":"malicious"}`,
		``,
		`not json at all`,
		`{"type":"bogus","ts_ns":1,"pid":2}`,
		`{"type":"open","ts_ns":1793700001000000000,"pid":2,"comm":"vim","path":"/home/a/x.txt","label":"benign"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, _ := output.New(&buf, "json")
	res, err := Run(Options{
		TracePath: path,
		Engine:    rules.LoadBuiltin(),
		Scorer:    score.New(score.Config{}),
		Writer:    w,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Events != 2 || res.DecodeErrors != 2 {
		t.Fatalf("events=%d decodeErrors=%d, want 2/2", res.Events, res.DecodeErrors)
	}
	if res.Accuracy.TP != 1 || res.Accuracy.TN != 1 {
		t.Fatalf("accuracy = %+v", res.Accuracy)
	}
	if res.Alerts != 1 {
		t.Fatalf("alerts = %d, want 1", res.Alerts)
	}
}

func TestReplayMissingTrace(t *testing.T) {
	var buf bytes.Buffer
	w, _ := output.New(&buf, "json")
	_, err := Run(Options{
		TracePath: filepath.Join(t.TempDir(), "nope.jsonl"),
		Engine:    rules.LoadBuiltin(),
		Scorer:    score.New(score.Config{}),
		Writer:    w,
	})
	if err == nil {
		t.Fatal("expected an error for a missing trace")
	}
}

func TestReplayRequiresOptions(t *testing.T) {
	if _, err := Run(Options{}); err == nil {
		t.Fatal("expected an error for empty options")
	}
}

func TestFormatSummary(t *testing.T) {
	res, _, _ := runBuiltin(t, tracePath, "json")
	s := FormatSummary(res)
	for _, want := range []string{"23 events", "3 alerts", "precision=0.92", "recall=1.00", "KW-101=3"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary misses %q:\n%s", want, s)
		}
	}
}
