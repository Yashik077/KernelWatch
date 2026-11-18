package metrics

import (
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func almost(a, b float64) bool { return math.Abs(a-b) < 1e-6 }

func TestAccuracyMetrics(t *testing.T) {
	var a Accuracy
	a.Add(true, true)   // TP
	a.Add(true, true)   // TP
	a.Add(true, false)  // FP
	a.Add(false, true)  // FN
	a.Add(false, false) // TN
	a.Add(false, false) // TN
	if a.TP != 2 || a.FP != 1 || a.FN != 1 || a.TN != 2 {
		t.Fatalf("unexpected matrix: %+v", a)
	}
	if !almost(a.Precision(), 2.0/3.0) {
		t.Errorf("precision = %v", a.Precision())
	}
	if !almost(a.Recall(), 2.0/3.0) {
		t.Errorf("recall = %v", a.Recall())
	}
	if !almost(a.F1(), 2.0/3.0) {
		t.Errorf("f1 = %v", a.F1())
	}
	if !almost(a.Accuracy(), 4.0/6.0) {
		t.Errorf("accuracy = %v", a.Accuracy())
	}
	if !almost(a.FalsePositiveRate(), 1.0/3.0) {
		t.Errorf("fpr = %v", a.FalsePositiveRate())
	}
	if a.Total() != 6 || a.Labelled() != 6 {
		t.Errorf("total = %d labelled = %d", a.Total(), a.Labelled())
	}
}

func TestAccuracyZeroDivision(t *testing.T) {
	var empty Accuracy
	if empty.Precision() != 0 || empty.Recall() != 0 || empty.F1() != 0 || empty.Accuracy() != 0 || empty.FalsePositiveRate() != 0 {
		t.Fatalf("empty matrix must give zeros: %+v", empty)
	}
	var allBenign Accuracy
	allBenign.Add(false, false)
	allBenign.Add(false, false)
	if allBenign.Precision() != 0 || allBenign.Recall() != 0 || allBenign.F1() != 0 {
		t.Fatalf("no predictions must give zeros: %+v", allBenign)
	}
	if !almost(allBenign.Accuracy(), 1.0) {
		t.Fatalf("accuracy of all-benign correct = %v", allBenign.Accuracy())
	}
}

func TestAccuracyMergeAndRound(t *testing.T) {
	a := Accuracy{TP: 3, FP: 1}
	b := Accuracy{FN: 2, TN: 4}
	a.Merge(b)
	if a.TP != 3 || a.FP != 1 || a.FN != 2 || a.TN != 4 {
		t.Fatalf("merge: %+v", a)
	}
	if got := Round(0.123456); got != 0.1235 {
		t.Fatalf("Round = %v", got)
	}
}

// writeFakeProc creates a proc root with self/stat and self/statm.
func writeFakeProc(t *testing.T, ticks, residentPages int) string {
	t.Helper()
	root := t.TempDir()
	self := filepath.Join(root, "self")
	if err := os.MkdirAll(self, 0o755); err != nil {
		t.Fatal(err)
	}
	// Fields after "(kw test)": state ppid ... utime(11) stime(12).
	stat := "4321 (kw test) S 1 4321 4321 0 -1 4194304 10 0 0 0 " +
		itoa(ticks*3/4) + " " + itoa(ticks-ticks*3/4) +
		" 0 0 20 0 1 0 100 1000000 500 18446744073709551615 0 0 0\n"
	if err := os.WriteFile(filepath.Join(self, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	statm := "1000 " + itoa(residentPages) + " 0 0 0 0 0\n"
	if err := os.WriteFile(filepath.Join(self, "statm"), []byte(statm), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestSamplerReadsProc(t *testing.T) {
	root := writeFakeProc(t, 200, 256)
	s := NewSamplerAt(root, 100, 4)

	cpu, err := s.cpuSeconds()
	if err != nil {
		t.Fatal(err)
	}
	if !almost(cpu, 2.0) {
		t.Fatalf("cpuSeconds = %v, want 2.0", cpu)
	}
	rss, err := s.rssKB()
	if err != nil {
		t.Fatal(err)
	}
	if rss != 1024 {
		t.Fatalf("rssKB = %d, want 1024", rss)
	}
}

func TestSamplerTakeComputesDelta(t *testing.T) {
	root := writeFakeProc(t, 100, 128)
	s := NewSamplerAt(root, 100, 4)
	start := time.Now()
	// Pin the sampler start to the simulated clock so the expected
	// percentages do not depend on how long NewSamplerAt took to run.
	s.startWall = start

	// First snapshot: the process used 1.0s CPU (100 -> 200 ticks) over the
	// simulated 2s wall interval = 50%.
	writeFakeProcAt(t, root, 200, 128)
	snap := s.Take(0, 0, start.Add(2*time.Second))
	if snap.RSSKB != 512 {
		t.Fatalf("rss = %d", snap.RSSKB)
	}
	if math.Abs(snap.CPUPercent-50) > 0.05 {
		t.Fatalf("first cpu%% = %v, want ~50", snap.CPUPercent)
	}

	// Between snapshot 1 and 2 the process uses 0.5s CPU (200 -> 250 ticks)
	// over 1s = 50% and handles 200 events = 200 events/s.
	writeFakeProcAt(t, root, 250, 128)
	snap = s.Take(200, 3, start.Add(3*time.Second))
	if math.Abs(snap.CPUPercent-50) > 0.05 {
		t.Fatalf("second cpu%% = %v, want ~50", snap.CPUPercent)
	}
	if math.Abs(snap.EventsPerSec-200) > 0.05 {
		t.Fatalf("events/s = %v, want ~200", snap.EventsPerSec)
	}
	if snap.EventsTotal != 200 || snap.AlertsTotal != 3 {
		t.Fatalf("totals: %+v", snap)
	}
}

func writeFakeProcAt(t *testing.T, root string, ticks, residentPages int) {
	t.Helper()
	stat := "4321 (kw test) S 1 4321 4321 0 -1 4194304 10 0 0 0 " +
		itoa(ticks) + " 0 0 0 20 0 1 0 100 1000000 500 18446744073709551615 0 0 0\n"
	if err := os.WriteFile(filepath.Join(root, "self", "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSamplerMissingProc(t *testing.T) {
	s := NewSamplerAt(filepath.Join(t.TempDir(), "does-not-exist"), 100, 4)
	snap := s.Take(10, 1, time.Now().Add(time.Second))
	if snap.CPUPercent != 0 || snap.RSSKB != 0 {
		t.Fatalf("missing proc files must not produce values: %+v", snap)
	}
	if snap.EventsTotal != 10 || snap.AlertsTotal != 1 {
		t.Fatalf("counters lost: %+v", snap)
	}
}

func TestFormatSnapshot(t *testing.T) {
	got := FormatSnapshot(Snapshot{EventsTotal: 120, EventsPerSec: 12.5, AlertsTotal: 2, CPUPercent: 1.25, RSSKB: 8192})
	want := "events=120 (12.5/s) alerts=2 cpu=1.25% rss=8192 kB decode_errors=0"
	if got != want {
		t.Fatalf("FormatSnapshot = %q, want %q", got, want)
	}
}
