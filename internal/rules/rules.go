// Package rules implements the KernelWatch detection rule engine.
//
// A rule has a simple matcher (event type + optional conditions) and a score.
// Rules are loaded from YAML. A built-in rule set is embedded in the binary
// so that replay and tests always have something to work with.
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

// Severity of a finding.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rank returns a numeric rank for sorting and statistics.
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

func validSeverity(s Severity) bool { return s.Rank() > 0 }

// Suite is the top-level YAML document.
type Suite struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

// Rule is one detection rule. Match holds the conditions.
type Rule struct {
	ID          string   `yaml:"id" json:"id"`
	Title       string   `yaml:"title" json:"title"`
	Description string   `yaml:"description" json:"description,omitempty"`
	Severity    Severity `yaml:"severity" json:"severity"`
	Score       int      `yaml:"score" json:"score"`
	Match       Match    `yaml:"match" json:"match"`
}

// Match describes when a rule fires. All set conditions must hold (AND).
type Match struct {
	// Type is the required event type: exec, open, create, unlink,
	// connect, accept, cap, module or priv. Empty matches every type.
	Type string `yaml:"type,omitempty" json:"type,omitempty"`

	// CommIn / CommNotIn compare the process name (comm) against a list.
	CommIn    []string `yaml:"comm_in,omitempty" json:"comm_in,omitempty"`
	CommNotIn []string `yaml:"comm_not_in,omitempty" json:"comm_not_in,omitempty"`

	// Regex conditions, matched against the whole field (RE2 syntax).
	FilenameRegex string `yaml:"filename_regex,omitempty" json:"filename_regex,omitempty"`
	PathRegex     string `yaml:"path_regex,omitempty" json:"path_regex,omitempty"`
	ArgvRegex     string `yaml:"argv_regex,omitempty" json:"argv_regex,omitempty"`
	ModuleRegex   string `yaml:"module_regex,omitempty" json:"module_regex,omitempty"`

	// PortIn matches the port of connect (destination) or accept (local).
	PortIn []uint16 `yaml:"port_in,omitempty" json:"port_in,omitempty"`

	// CapAtLeast matches cap events where the capability number is >= N.
	CapAtLeast int `yaml:"cap_at_least,omitempty" json:"cap_at_least,omitempty"`

	// RetEq matches the event return value, e.g. 0 for "capability granted".
	RetEq *int `yaml:"ret_eq,omitempty" json:"ret_eq,omitempty"`

	// NewUID matches priv events that change to this uid (e.g. 0 for root).
	NewUID *int `yaml:"new_uid,omitempty" json:"new_uid,omitempty"`

	// UIDNotZero excludes events from uid 0 when true.
	UIDNotZero bool `yaml:"uid_not_zero,omitempty" json:"uid_not_zero,omitempty"`
}

// Finding is one rule match against one event.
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
	argvRe     *regexp.Regexp
	moduleRe   *regexp.Regexp
	commIn     map[string]struct{}
	commNotIn  map[string]struct{}
	portIn     map[uint16]struct{}
}

// Engine holds the compiled rules.
type Engine struct {
	rules []compiledRule
}

// Parse compiles and validates a YAML rule suite.
func Parse(data []byte) (*Engine, error) {
	var suite Suite
	if err := yaml.Unmarshal(data, &suite); err != nil {
		return nil, fmt.Errorf("rules: parse yaml: %w", err)
	}
	if len(suite.Rules) == 0 {
		return nil, fmt.Errorf("rules: suite contains no rules")
	}
	if suite.Version != 0 && suite.Version != 1 {
		return nil, fmt.Errorf("rules: unsupported suite version %d", suite.Version)
	}

	e := &Engine{}
	seen := make(map[string]struct{}, len(suite.Rules))
	for i, r := range suite.Rules {
		if err := validate(&r); err != nil {
			return nil, fmt.Errorf("rules: rule #%d (%q): %w", i+1, r.ID, err)
		}
		if _, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("rules: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = struct{}{}

		c := compiledRule{
			Rule:      r,
			commIn:    toSet(r.Match.CommIn),
			commNotIn: toSet(r.Match.CommNotIn),
		}
		for _, p := range r.Match.PortIn {
			if c.portIn == nil {
				c.portIn = make(map[uint16]struct{})
			}
			c.portIn[p] = struct{}{}
		}
		var err error
		if c.filenameRe, err = compileOpt(r.Match.FilenameRegex); err != nil {
			return nil, fmt.Errorf("rules: rule %q filename_regex: %w", r.ID, err)
		}
		if c.pathRe, err = compileOpt(r.Match.PathRegex); err != nil {
			return nil, fmt.Errorf("rules: rule %q path_regex: %w", r.ID, err)
		}
		if c.argvRe, err = compileOpt(r.Match.ArgvRegex); err != nil {
			return nil, fmt.Errorf("rules: rule %q argv_regex: %w", r.ID, err)
		}
		if c.moduleRe, err = compileOpt(r.Match.ModuleRegex); err != nil {
			return nil, fmt.Errorf("rules: rule %q module_regex: %w", r.ID, err)
		}
		e.rules = append(e.rules, c)
	}
	return e, nil
}

func validate(r *Rule) error {
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("missing id")
	}
	if strings.TrimSpace(r.Title) == "" {
		return fmt.Errorf("missing title")
	}
	if !validSeverity(r.Severity) {
		return fmt.Errorf("invalid severity %q", r.Severity)
	}
	if r.Score <= 0 || r.Score > 100 {
		return fmt.Errorf("score must be in 1..100, got %d", r.Score)
	}
	if r.Match.Type != "" {
		if _, err := events.ParseType(r.Match.Type); err != nil {
			return err
		}
	}
	if r.Match.RetEq != nil && r.Match.Type != "cap" {
		return fmt.Errorf("ret_eq is only supported for cap events")
	}
	if r.Match.NewUID != nil && r.Match.Type != "priv" {
		return fmt.Errorf("new_uid is only supported for priv events")
	}
	if len(r.Match.PortIn) > 0 && r.Match.Type != "connect" && r.Match.Type != "accept" {
		return fmt.Errorf("port_in is only supported for connect/accept events")
	}
	if r.Match.CapAtLeast != 0 && r.Match.Type != "cap" {
		return fmt.Errorf("cap_at_least is only supported for cap events")
	}
	return nil
}

func compileOpt(expr string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, nil
	}
	return regexp.Compile(expr)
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

// LoadFile loads a rule suite from a YAML file.
func LoadFile(path string) (*Engine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("rules: read %s: %w", path, err)
	}
	return Parse(data)
}

// LoadBuiltin returns the embedded default rule set.
func LoadBuiltin() *Engine {
	e, err := Parse(builtinYAML)
	if err != nil {
		// builtin.yaml is compiled in and covered by tests; a failure here
		// is a programming error.
		panic(err)
	}
	return e
}

// BuiltinYAML returns the raw embedded rule file.
func BuiltinYAML() []byte { return append([]byte(nil), builtinYAML...) }

// Rules returns a copy of the loaded rules in file order.
func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	for i := range e.rules {
		out[i] = e.rules[i].Rule
	}
	return out
}

// Len returns the number of loaded rules.
func (e *Engine) Len() int { return len(e.rules) }

// Match returns all findings for one event, in rule order.
func (e *Engine) Match(ev events.Event) []Finding {
	var findings []Finding
	for i := range e.rules {
		c := &e.rules[i]
		if c.matches(ev) {
			findings = append(findings, Finding{
				RuleID:    c.ID,
				Title:     c.Title,
				Severity:  c.Severity,
				Score:     c.Score,
				PID:       ev.PID,
				Comm:      ev.Comm,
				TsNs:      ev.TsNs,
				EventType: ev.Type.String(),
				Details:   ev.Summary(),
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
	if m.UIDNotZero && ev.UID == 0 {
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
	if c.argvRe != nil && !c.argvRe.MatchString(ev.Argv) {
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

// RuleIDs returns the sorted IDs of the findings.
func RuleIDs(findings []Finding) []string {
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	sort.Strings(ids)
	return ids
}
