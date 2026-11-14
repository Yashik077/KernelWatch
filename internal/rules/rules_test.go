package rules

import (
	"strings"
	"testing"

	"github.com/Yashik077/kernelwatch/internal/events"
)

func TestBuiltinRulesLoad(t *testing.T) {
	e := LoadBuiltin()
	if e.Len() != 10 {
		t.Fatalf("builtin rules = %d, want 10", e.Len())
	}
	ids := map[string]bool{}
	for _, r := range e.Rules() {
		ids[r.ID] = true
		if r.Score <= 0 || r.Score > 100 {
			t.Errorf("rule %s has invalid score %d", r.ID, r.Score)
		}
		if !validSeverity(r.Severity) {
			t.Errorf("rule %s has invalid severity %q", r.ID, r.Severity)
		}
	}
	for _, want := range []string{"KW-101", "KW-102", "KW-103", "KW-104", "KW-105", "KW-106", "KW-107", "KW-108", "KW-109", "KW-110"} {
		if !ids[want] {
			t.Errorf("builtin rules miss %s", want)
		}
	}
}

func ruleIDs(fs []Finding) string {
	return strings.Join(RuleIDs(fs), ",")
}

func TestMatchCases(t *testing.T) {
	e := LoadBuiltin()
	cases := []struct {
		name string
		ev   events.Event
		want string
	}{
		{
			name: "nginx spawns shell",
			ev:   events.Event{Type: events.TypeExec, Comm: "nginx", Filename: "/bin/sh", Argv: "sh"},
			want: "KW-101",
		},
		{
			name: "nginx spawns curl",
			ev:   events.Event{Type: events.TypeExec, Comm: "nginx", Filename: "/usr/bin/curl"},
			want: "KW-101",
		},
		{
			name: "nginx opens log file",
			ev:   events.Event{Type: events.TypeExec, Comm: "nginx", Filename: "/usr/sbin/nginx"},
			want: "",
		},
		{
			name: "bash spawns shell is normal",
			ev:   events.Event{Type: events.TypeExec, Comm: "bash", Filename: "/bin/bash"},
			want: "",
		},
		{
			name: "dpkg removes binary",
			ev:   events.Event{Type: events.TypeFileUnlink, Comm: "dpkg", Path: "/usr/bin/oldtool"},
			want: "",
		},
		{
			name: "bash removes system binary",
			ev:   events.Event{Type: events.TypeFileUnlink, Comm: "bash", Path: "/usr/bin/sudo"},
			want: "KW-102",
		},
		{
			name: "shadow read",
			ev:   events.Event{Type: events.TypeFileOpen, Comm: "bash", Path: "/etc/shadow"},
			want: "KW-103",
		},
		{
			name: "private key read",
			ev:   events.Event{Type: events.TypeFileOpen, Comm: "python3", Path: "/home/alice/.ssh/id_rsa"},
			want: "KW-103",
		},
		{
			name: "cron persistence",
			ev:   events.Event{Type: events.TypeFileCreate, Comm: "bash", Path: "/etc/cron.d/updater"},
			want: "KW-104",
		},
		{
			name: "plain file create",
			ev:   events.Event{Type: events.TypeFileCreate, Comm: "vim", Path: "/home/alice/notes.txt"},
			want: "",
		},
		{
			name: "backdoor port",
			ev:   events.Event{Type: events.TypeNetConnect, Comm: "nginx", Addr: "198.51.100.23", Port: 4444},
			want: "KW-105",
		},
		{
			name: "https is not a backdoor port",
			ev:   events.Event{Type: events.TypeNetConnect, Comm: "curl", Addr: "93.184.216.34", Port: 443},
			want: "",
		},
		{
			name: "module loaded by dropper",
			ev:   events.Event{Type: events.TypeModuleLoad, Comm: "dropper", Module: "rootkit"},
			want: "KW-106",
		},
		{
			name: "module loaded by modprobe",
			ev:   events.Event{Type: events.TypeModuleLoad, Comm: "modprobe", Module: "e1000e"},
			want: "",
		},
		{
			name: "sys_admin granted",
			ev:   events.Event{Type: events.TypeCapCheck, Comm: "python3", Cap: 21, Ret: 0},
			want: "KW-107",
		},
		{
			name: "sys_admin denied",
			ev:   events.Event{Type: events.TypeCapCheck, Comm: "python3", Cap: 21, Ret: -1},
			want: "",
		},
		{
			name: "net_raw granted is below threshold",
			ev:   events.Event{Type: events.TypeCapCheck, Comm: "ping", Cap: 13, Ret: 0},
			want: "",
		},
		{
			name: "sh changes uid to root",
			ev:   events.Event{Type: events.TypePrivChange, Comm: "sh", OldUID: 1000, NewUID: 0},
			want: "KW-108",
		},
		{
			name: "sudo changes uid to root",
			ev:   events.Event{Type: events.TypePrivChange, Comm: "sudo", OldUID: 1000, NewUID: 0},
			want: "",
		},
		{
			name: "shell removes temp file",
			ev:   events.Event{Type: events.TypeFileUnlink, Comm: "bash", Path: "/tmp/stage.sh"},
			want: "KW-109",
		},
		{
			name: "python bind shell accept",
			ev:   events.Event{Type: events.TypeNetAccept, Comm: "python3", Addr: "203.0.113.9", Port: 4444},
			want: "KW-110",
		},
		{
			name: "sshd accept is fine",
			ev:   events.Event{Type: events.TypeNetAccept, Comm: "sshd", Addr: "203.0.113.9", Port: 22},
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ruleIDs(e.Match(tc.ev))
			if got != tc.want {
				t.Fatalf("Match = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseValidation(t *testing.T) {
	bad := map[string]string{
		"empty":           ``,
		"no rules":        "version: 1\nrules: []\n",
		"bad severity":    "version: 1\nrules:\n  - id: X-1\n    title: t\n    severity: extreme\n    score: 10\n    match:\n      type: exec\n",
		"score zero":      "version: 1\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    score: 0\n    match:\n      type: exec\n",
		"score too big":   "version: 1\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    score: 101\n    match:\n      type: exec\n",
		"bad type":        "version: 1\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    score: 10\n    match:\n      type: frobnicate\n",
		"bad regex":       "version: 1\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    score: 10\n    match:\n      type: open\n      path_regex: \"(\"\n",
		"ret_eq on exec":  "version: 1\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    score: 10\n    match:\n      type: exec\n      ret_eq: 0\n",
		"bad version":     "version: 9\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    score: 10\n    match:\n      type: exec\n",
		"new_uid on exec": "version: 1\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    score: 10\n    match:\n      type: exec\n      new_uid: 0\n",
		"port on exec":    "version: 1\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    score: 10\n    match:\n      type: exec\n      port_in: [4444]\n",
		"no id":           "version: 1\nrules:\n  - title: t\n    severity: low\n    score: 10\n    match:\n      type: exec\n",
	}
	for name, doc := range bad {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}

	dup := "version: 1\nrules:\n  - id: X-1\n    title: a\n    severity: low\n    score: 10\n    match:\n      type: exec\n  - id: X-1\n    title: b\n    severity: low\n    score: 10\n    match:\n      type: exec\n"
	if _, err := Parse([]byte(dup)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate id: got %v", err)
	}
}

func TestParseCustomRule(t *testing.T) {
	doc := `version: 1
rules:
  - id: LAB-1
    title: whoami executed
    severity: low
    score: 15
    match:
      type: exec
      filename_regex: '/whoami$'
      uid_not_zero: true
`
	e, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	ev := events.Event{Type: events.TypeExec, Comm: "bash", Filename: "/usr/bin/whoami", UID: 1000}
	if got := ruleIDs(e.Match(ev)); got != "LAB-1" {
		t.Fatalf("root user should match: %q", got)
	}
	ev.UID = 0
	if got := ruleIDs(e.Match(ev)); got != "" {
		t.Fatalf("uid 0 should be excluded: %q", got)
	}
}

func TestFindingFields(t *testing.T) {
	e := ParseMust(t, "version: 1\nrules:\n  - id: X-1\n    title: test rule\n    severity: medium\n    score: 42\n    match:\n      type: open\n      path_regex: '^/secret'\n")
	ev := events.Event{Type: events.TypeFileOpen, PID: 99, Comm: "cat", Path: "/secret/file", TsNs: 1234}
	fs := e.Match(ev)
	if len(fs) != 1 {
		t.Fatalf("findings = %d", len(fs))
	}
	f := fs[0]
	if f.RuleID != "X-1" || f.Title != "test rule" || f.Severity != SeverityMedium || f.Score != 42 ||
		f.PID != 99 || f.Comm != "cat" || f.TsNs != 1234 || f.EventType != "open" || f.Details != "open /secret/file" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}

func ParseMust(t *testing.T, doc string) *Engine {
	t.Helper()
	e, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return e
}
