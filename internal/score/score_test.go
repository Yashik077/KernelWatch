package score

import (
	"testing"
	"time"

	"github.com/Yashik077/kernelwatch/internal/events"
	"github.com/Yashik077/kernelwatch/internal/rules"
)

var base = time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)

func evAt(pid uint32, comm string, offset time.Duration) events.Event {
	return events.Event{Type: events.TypeExec, PID: pid, Comm: comm, TsNs: base.Add(offset).UnixNano()}
}

func finding(id string, sev rules.Severity, score int) rules.Finding {
	return rules.Finding{RuleID: id, Severity: sev, Score: score}
}

func TestDefaultConfig(t *testing.T) {
	s := New(Config{})
	c := s.Config()
	if c.Threshold != 70 || c.Window != 60*time.Second || c.Cooldown != 30*time.Second || c.MaxTracked != 4096 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestAlertWhenThresholdReached(t *testing.T) {
	s := New(Config{Threshold: 70, Window: time.Minute, Cooldown: 30 * time.Second})

	// 50 points are not enough.
	if alerts := s.Observe(evAt(100, "bash", 0), []rules.Finding{finding("KW-103", rules.SeverityMedium, 50)}); len(alerts) != 0 {
		t.Fatalf("unexpected alert at score 50: %+v", alerts)
	}
	// 50 + 30 = 80 crosses the threshold.
	alerts := s.Observe(evAt(100, "bash", time.Second), []rules.Finding{finding("KW-109", rules.SeverityLow, 30)})
	if len(alerts) != 1 {
		t.Fatalf("alerts = %d, want 1", len(alerts))
	}
	a := alerts[0]
	if a.PID != 100 || a.Comm != "bash" || a.Score != 80 {
		t.Fatalf("unexpected alert: %+v", a)
	}
	if len(a.Rules) != 2 || a.Rules[0] != "KW-103" || a.Rules[1] != "KW-109" {
		t.Fatalf("unexpected rules: %v", a.Rules)
	}
	if a.Severity != string(rules.SeverityMedium) {
		t.Fatalf("severity = %q, want medium (highest of the two)", a.Severity)
	}
	if s.Alerts() != 1 {
		t.Fatalf("Alerts() = %d", s.Alerts())
	}
}

func TestNoFindingsNoScore(t *testing.T) {
	s := New(Config{})
	if alerts := s.Observe(evAt(1, "ls", 0), nil); alerts != nil {
		t.Fatalf("unexpected alerts: %+v", alerts)
	}
	if s.Tracked() != 0 {
		t.Fatalf("process without findings must not be tracked, tracked=%d", s.Tracked())
	}
}

func TestWindowExpiresOldPoints(t *testing.T) {
	s := New(Config{Threshold: 70, Window: 30 * time.Second, Cooldown: 10 * time.Second})
	s.Observe(evAt(200, "sh", 0), []rules.Finding{finding("KW-103", rules.SeverityMedium, 50)})
	// 45s later the first finding has expired, so 50 points do not add up.
	alerts := s.Observe(evAt(200, "sh", 45*time.Second), []rules.Finding{finding("KW-103", rules.SeverityMedium, 50)})
	if len(alerts) != 0 {
		t.Fatalf("points from outside the window must not accumulate: %+v", alerts)
	}
	// Another 50 points inside the new window do add up.
	alerts = s.Observe(evAt(200, "sh", 50*time.Second), []rules.Finding{finding("KW-101", rules.SeverityHigh, 50)})
	if len(alerts) != 1 || alerts[0].Score != 100 {
		t.Fatalf("alerts = %+v, want one alert with score 100", alerts)
	}
}

func TestCooldownSuppressesAlerts(t *testing.T) {
	s := New(Config{Threshold: 70, Window: time.Minute, Cooldown: 30 * time.Second})
	f := []rules.Finding{finding("KW-106", rules.SeverityCritical, 95)}

	if got := s.Observe(evAt(300, "dropper", 0), f); len(got) != 1 {
		t.Fatalf("first hit should alert, got %d", len(got))
	}
	// 5s later: still on cooldown, no alert, points accumulate.
	if got := s.Observe(evAt(300, "dropper", 5*time.Second), f); len(got) != 0 {
		t.Fatalf("alert during cooldown: %+v", got)
	}
	// 35s later: cooldown is over, the accumulated points trigger again.
	got := s.Observe(evAt(300, "dropper", 35*time.Second), f)
	if len(got) != 1 {
		t.Fatalf("alert after cooldown: got %d", len(got))
	}
	// 95 (suppressed hit) + 95 (this hit) = 190; the suppressed hit
	// stayed in the window.
	if got[0].Score != 190 {
		t.Fatalf("unexpected score %d, want 190", got[0].Score)
	}
	if s.Alerts() != 2 {
		t.Fatalf("Alerts() = %d, want 2", s.Alerts())
	}
}

func TestProcessesAreIsolated(t *testing.T) {
	s := New(Config{Threshold: 70})
	s.Observe(evAt(1, "a", 0), []rules.Finding{finding("KW-103", rules.SeverityMedium, 50)})
	if got := s.Observe(evAt(2, "b", 0), []rules.Finding{finding("KW-103", rules.SeverityMedium, 50)}); len(got) != 0 {
		t.Fatalf("points of pid 1 leaked to pid 2: %+v", got)
	}
}

func TestPruneBoundsTable(t *testing.T) {
	s := New(Config{Threshold: 1000, Window: time.Second, MaxTracked: 8})
	f := []rules.Finding{finding("KW-109", rules.SeverityLow, 10)}
	for i := 0; i < 20; i++ {
		s.Observe(evAt(uint32(i+1), "x", 0), f)
	}
	if s.Tracked() > 8 {
		t.Fatalf("tracked = %d, want <= 8", s.Tracked())
	}
	// A fresh event at a later time is still tracked, and the table stays
	// within the limit.
	s.Observe(evAt(999, "y", time.Minute), f)
	if s.Tracked() > 8 {
		t.Fatalf("tracked = %d, want <= 8", s.Tracked())
	}
	if _, ok := s.states[999]; !ok {
		t.Fatal("fresh process was evicted instead of an older one")
	}
	// Quiet processes are removed before recently active ones.
	if _, ok := s.states[1]; ok {
		t.Fatal("oldest process should have been evicted first")
	}
}
