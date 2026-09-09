// Package rules implements the KernelWatch detection rule engine.
package rules

import (
	_ "embed"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/Yashik077/kernelwatch/internal/events"
	"gopkg.in/yaml.v3"
)

//go:embed builtin.yaml
var builtinYAML []byte

type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func (s Severity) Rank() int {
	switch s {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	default:
		return 0
	}
}

type Suite struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

type Rule struct {
	ID          string   `yaml:"id" json:"id"`
	Title       string   `yaml:"title" json:"title"`
	Description string   `yaml:"description" json:"description,omitempty"`
	Severity    Severity `yaml:"severity" json:"severity"`
	Score       int      `yaml:"score" json:"score"`
	Match       Match    `yaml:"match" json:"match"`
}

type Match struct {
	Type          string   `yaml:"type,omitempty" json:"type,omitempty"`
	CommIn        []string `yaml:"comm_in,omitempty" json:"comm_in,omitempty"`
	CommNotIn     []string `yaml:"comm_not_in,omitempty" json:"comm_not_in,omitempty"`
	FilenameRegex string   `yaml:"filename_regex,omitempty" json:"filename_regex,omitempty"`
	PathRegex     string   `yaml:"path_regex,omitempty" json:"path_regex,omitempty"`
	ModuleRegex   string   `yaml:"module_regex,omitempty" json:"module_regex,omitempty"`
	PortIn        []uint16 `yaml:"port_in,omitempty" json:"port_in,omitempty"`
	CapAtLeast    int      `yaml:"cap_at_least,omitempty" json:"cap_at_least,omitempty"`
	RetEq         *int     `yaml:"ret_eq,omitempty" json:"ret_eq,omitempty"`
	NewUID        *int     `yaml:"new_uid,omitempty" json:"new_uid,omitempty"`
}

type Finding struct {
	RuleID    string   `json:"rule_id"`
	Title     string   `json:"title"`
	Severity  Severity `json:"severity"`
	Score     int      `json:"score"`
	PID       uint32   `json:"pid"`
	Comm      string   `json:"comm"`
	TsNs      int64    `json:"ts_ns"`
	EventType string   `json:"event_type"`
	Details   string   `json:"details"`
}

type compiledRule struct {
	Rule
	filenameRe *regexp.Regexp
	pathRe     *regexp.Regexp
	moduleRe   *regexp.Regexp
	commIn     map[string]struct{}
	commNotIn  map[string]struct{}
	portIn     map[uint16]struct{}
}

type Engine struct {
	rules []compiledRule
}

func Parse(data []byte) (*Engine, error) {
	var suite Suite
	if err := yaml.Unmarshal(data, &suite); err != nil {
		return nil, fmt.Errorf("rules: parse yaml: %w", err)
	}
	if len(suite.Rules) == 0 {
		return nil, fmt.Errorf("rules: suite contains no rules")
	}
	e := &Engine{}
	for i, r := range suite.Rules {
		if r.ID == "" || r.Title == "" {
			return nil, fmt.Errorf("rules: rule #%d: id and title are required", i+1)
		}
		if r.Severity.Rank() == 0 {
			return nil, fmt.Errorf("rules: rule %s: invalid severity %q", r.ID, r.Severity)
		}
		if r.Score <= 0 || r.Score > 100 {
			return nil, fmt.Errorf("rules: rule %s: score must be 1..100", r.ID)
		}
		c := compiledRule{Rule: r, commIn: toSet(r.Match.CommIn), commNotIn: toSet(r.Match.CommNotIn)}
		for _, p := range r.Match.PortIn {
			if c.portIn == nil {
				c.portIn = make(map[uint16]struct{})
			}
			c.portIn[p] = struct{}{}
		}
		var err error
		if r.Match.FilenameRegex != "" {
			if c.filenameRe, err = regexp.Compile(r.Match.FilenameRegex); err != nil {
				return nil, fmt.Errorf("rules: rule %s filename_regex: %w", r.ID, err)
			}
		}
		if r.Match.PathRegex != "" {
			if c.pathRe, err = regexp.Compile(r.Match.PathRegex); err != nil {
				return nil, fmt.Errorf("rules: rule %s path_regex: %w", r.ID, err)
			}
		}
		if r.Match.ModuleRegex != "" {
			if c.moduleRe, err = regexp.Compile(r.Match.ModuleRegex); err != nil {
				return nil, fmt.Errorf("rules: rule %s module_regex: %w", r.ID, err)
			}
		}
		e.rules = append(e.rules, c)
	}
	return e, nil
}

func toSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(items))
	for _, it := range items {
		m[it] = struct{}{}
	}
	return m
}

func LoadFile(path string) (*Engine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("rules: read %s: %w", path, err)
	}
	return Parse(data)
}

func LoadBuiltin() *Engine {
	e, err := Parse(builtinYAML)
	if err != nil {
		panic(err)
	}
	return e
}

func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	for i := range e.rules {
		out[i] = e.rules[i].Rule
	}
	return out
}

func (e *Engine) Len() int { return len(e.rules) }

func (e *Engine) Match(ev events.Event) []Finding {
	var findings []Finding
	for i := range e.rules {
		if e.rules[i].matches(ev) {
			c := &e.rules[i]
			findings = append(findings, Finding{
				RuleID: c.ID, Title: c.Title, Severity: c.Severity, Score: c.Score,
				PID: ev.PID, Comm: ev.Comm, TsNs: ev.TsNs,
				EventType: ev.Type.String(), Details: ev.Summary(),
			})
		}
	}
	return findings
}

func (c *compiledRule) matches(ev events.Event) bool {
	m := &c.Match
	if m.Type != "" && m.Type != ev.Type.String() {
		return false
	}
	if c.commIn != nil {
		if _, ok := c.commIn[ev.Comm]; !ok {
			return false
		}
	}
	if c.commNotIn != nil {
		if _, ok := c.commNotIn[ev.Comm]; ok {
			return false
		}
	}
	if c.filenameRe != nil && !c.filenameRe.MatchString(ev.Filename) {
		return false
	}
	if c.pathRe != nil && !c.pathRe.MatchString(ev.Path) {
		return false
	}
	if c.moduleRe != nil && !c.moduleRe.MatchString(ev.Module) {
		return false
	}
	if c.portIn != nil {
		if _, ok := c.portIn[ev.Port]; !ok {
			return false
		}
	}
	if m.CapAtLeast > 0 && int(ev.Cap) < m.CapAtLeast {
		return false
	}
	if m.RetEq != nil && int(ev.Ret) != *m.RetEq {
		return false
	}
	if m.NewUID != nil && int(ev.NewUID) != *m.NewUID {
		return false
	}
	return true
}

func RuleIDs(findings []Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	sort.Strings(ids)
	return ids
}

var _ = strings.TrimSpace
