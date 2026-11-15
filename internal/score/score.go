// Package score implements per-process anomaly scoring.
//
// Every rule finding adds points to the score of the process that caused the
// event. Points expire after a time window. When a process crosses the
// threshold an Alert is raised, and the process is put on cooldown so that a
// noisy episode does not flood the output.
package score

import (
	"sort"
	"time"

	"github.com/Yashik077/kernelwatch/internal/events"
	"github.com/Yashik077/kernelwatch/internal/rules"
)

// Config controls the scorer. Zero values are replaced by defaults.
type Config struct {
	// Threshold is the score needed to raise an alert. Default 70.
	Threshold int
	// Window is how long findings add up for one process. Default 60s.
	Window time.Duration
	// Cooldown is the minimum time between two alerts for one process.
	Cooldown time.Duration
	// MaxTracked bounds the number of tracked processes. Default 4096.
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
	Severity  string   `json:"severity"` // highest severity among the rules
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

// Scorer keeps one score entry per pid. It is not safe for concurrent use:
// feed events from one goroutine (the collector loop or replay).
type Scorer struct {
	cfg    Config
	states map[uint32]*state
	alerts uint64
}

// New creates a Scorer with the given configuration.
func New(cfg Config) *Scorer {
	return &Scorer{cfg: cfg.withDefaults(), states: make(map[uint32]*state)}
}

// Config returns the effective configuration.
func (s *Scorer) Config() Config { return s.cfg }

// Alerts returns the number of alerts raised so far.
func (s *Scorer) Alerts() uint64 { return s.alerts }

// Tracked returns the number of processes currently in the score table.
func (s *Scorer) Tracked() int { return len(s.states) }

// Observe feeds one event and its findings to the scorer. It returns the
// alerts raised by this event (usually zero or one).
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
		s.prune(now)
		return nil
	}
	if !st.lastAlert.IsZero() && now.Sub(st.lastAlert) < s.cfg.Cooldown {
		s.prune(now)
		return nil
	}

	ids := make([]string, 0, len(st.rules))
	for id := range st.rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	last := findings[len(findings)-1]
	alert := Alert{
		TsNs:      ev.TsNs,
		PID:       ev.PID,
		Comm:      ev.Comm,
		Score:     st.score,
		Severity:  string(st.severity),
		Rules:     ids,
		EventType: ev.Type.String(),
		Details:   last.Details,
	}

	// Reset the accumulated points but keep the entry so the cooldown and
	// the window stay anchored to this process.
	st.score = 0
	st.rules = make(map[string]struct{})
	st.severity = ""
	st.lastAlert = now
	s.alerts++
	s.prune(now)

	return []Alert{alert}
}

// prune drops tracked processes when the table grows beyond MaxTracked.
// Stale entries (quiet for more than two windows) go first; if that is not
// enough, the least recently seen processes are evicted. It is a cheap
// safeguard against unbounded memory growth on busy systems.
func (s *Scorer) prune(now time.Time) {
	if len(s.states) <= s.cfg.MaxTracked {
		return
	}
	cutoff := s.cfg.Window * 2
	for pid, st := range s.states {
		if len(s.states) <= s.cfg.MaxTracked {
			return
		}
		if now.Sub(st.lastEvent) > cutoff {
			delete(s.states, pid)
		}
	}
	if len(s.states) <= s.cfg.MaxTracked {
		return
	}
	// Still too many (a burst of new processes inside one window): evict
	// the oldest entries by lastEvent time.
	type entry struct {
		pid  uint32
		last time.Time
	}
	entries := make([]entry, 0, len(s.states))
	for pid, st := range s.states {
		entries = append(entries, entry{pid: pid, last: st.lastEvent})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].last.Before(entries[j].last) })
	for i := 0; i < len(entries)-s.cfg.MaxTracked; i++ {
		delete(s.states, entries[i].pid)
	}
}
