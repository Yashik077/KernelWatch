// Package score implements per-process anomaly scoring.
package score

import (
	"sort"
	"time"

	"github.com/Yashik077/kernelwatch/internal/events"
	"github.com/Yashik077/kernelwatch/internal/rules"
)

// Config controls the scorer. Zero values are replaced by defaults.
type Config struct {
	Threshold int
	Window    time.Duration
	Cooldown  time.Duration
	MaxTracked int
}

func (c Config) withDefaults() Config {
	if c.Threshold <= 0 {
		c.Threshold = 70
	}
	if c.Window <= 0 {
		c.Window = 60 * time.Second
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 30 * time.Second
	}
	if c.MaxTracked <= 0 {
		c.MaxTracked = 4096
	}
	return c
}

// Alert is raised when a process crosses the score threshold.
type Alert struct {
	TsNs      int64    `json:"ts_ns"`
	PID       uint32   `json:"pid"`
	Comm      string   `json:"comm"`
	Score     int      `json:"score"`
	Severity  string   `json:"severity"`
	Rules     []string `json:"rules"`
	EventType string   `json:"event_type"`
	Details   string   `json:"details"`
}

type state struct {
	score     int
	lastEvent time.Time
	lastAlert time.Time
	comm      string
	rules     map[string]struct{}
	severity  rules.Severity
}

// Scorer keeps one score entry per pid.
type Scorer struct {
	cfg    Config
	states map[uint32]*state
	alerts uint64
}

func New(cfg Config) *Scorer {
	return &Scorer{cfg: cfg.withDefaults(), states: make(map[uint32]*state)}
}

func (s *Scorer) Config() Config { return s.cfg }

func (s *Scorer) Alerts() uint64 { return s.alerts }

func (s *Scorer) Tracked() int { return len(s.states) }

// Observe feeds one event and its findings to the scorer.
func (s *Scorer) Observe(ev events.Event, findings []rules.Finding) []Alert {
	if len(findings) == 0 {
		return nil
	}
	now := ev.Time()
	st := s.states[ev.PID]

	// Start a fresh window if the process is new or has been quiet for
	// longer than the window.
	if st == nil || now.Sub(st.lastEvent) > s.cfg.Window {
		st = &state{rules: make(map[string]struct{})}
		s.states[ev.PID] = st
	}
	st.comm = ev.Comm
	st.lastEvent = now
	for _, f := range findings {
		st.score += f.Score
		st.rules[f.RuleID] = struct{}{}
		if f.Severity.Rank() > st.severity.Rank() {
			st.severity = f.Severity
		}
	}
	if st.score < s.cfg.Threshold {
		return nil
	}
	if !st.lastAlert.IsZero() && st.lastEvent.Sub(st.lastAlert) < s.cfg.Cooldown {
		return nil
	}

	ids := make([]string, 0, len(st.rules))
	for id := range st.rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	last := findings[len(findings)-1]
	alert := Alert{
		TsNs: ev.TsNs, PID: ev.PID, Comm: ev.Comm, Score: st.score,
		Severity: string(st.severity), Rules: ids,
		EventType: ev.Type.String(), Details: last.Details,
	}
	st.score = 0
	st.rules = make(map[string]struct{})
	st.severity = ""
	st.lastAlert = now
	s.alerts++
	return []Alert{alert}
}
