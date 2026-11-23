// Package replay feeds recorded JSONL event traces through the same rule
// engine and scorer that the live collector uses. It makes detections and
// detection accuracy testable without root, a kernel or eBPF: replay works
// on any platform and on recorded attack traces.
package replay

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Yashik077/kernelwatch/internal/events"
	"github.com/Yashik077/kernelwatch/internal/metrics"
	"github.com/Yashik077/kernelwatch/internal/output"
	"github.com/Yashik077/kernelwatch/internal/rules"
	"github.com/Yashik077/kernelwatch/internal/score"
)

// Options configures a replay run.
type Options struct {
	// TracePath is a JSONL file with one events.Event per line.
	TracePath string
	// Engine and Scorer are required.
	Engine *rules.Engine
	Scorer *score.Scorer
	// Writer receives event, alert and (optionally) stats records. Required.
	Writer *output.Writer
	// EmitStats writes a final stats record to Writer.
	EmitStats bool
}

// Result summarises a replay run.
type Result struct {
	Events       int                         `json:"events"`
	Alerts       int                         `json:"alerts"`
	RuleHits     map[string]int              `json:"rule_hits"`
	Labelled     int                         `json:"labelled"`
	Accuracy     metrics.Accuracy            `json:"accuracy"`
	PerRule      map[string]metrics.Accuracy `json:"per_rule,omitempty"`
	DurationMs   float64                     `json:"duration_ms"`
	EventsPerSec float64                     `json:"events_per_sec"`
	CPUPercent   float64                     `json:"cpu_percent"`
	RSSKB        uint64                      `json:"rss_kb"`
	DecodeErrors int                         `json:"decode_errors"`
}

// Run replays the trace. It reads events, matches rules, updates the scorer
// and writes output records. Malformed lines are counted and skipped; a
// missing or unreadable trace is an error.
func Run(opts Options) (Result, error) {
	if opts.Engine == nil || opts.Scorer == nil || opts.Writer == nil {
		return Result{}, errors.New("replay: Options.Engine, Scorer and Writer are required")
	}
	f, err := os.Open(opts.TracePath)
	if err != nil {
		return Result{}, fmt.Errorf("replay: open trace: %w", err)
	}
	defer f.Close()

	res := Result{
		RuleHits: make(map[string]int),
		PerRule:  make(map[string]metrics.Accuracy),
	}
	sampler := newSampler()
	start := time.Now()
	defer func() {
		res.DurationMs = float64(time.Since(start).Microseconds()) / 1000
		if d := time.Since(start).Seconds(); d > 0 {
			res.EventsPerSec = float64(res.Events) / d
		}
	}()

	sc := bufio.NewScanner(f)
	// Events with long paths can exceed the default 64 KiB line limit.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	ruleIDs := make([]string, 0, opts.Engine.Len())
	for _, r := range opts.Engine.Rules() {
		ruleIDs = append(ruleIDs, r.ID)
	}

	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev events.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			res.DecodeErrors++
			fmt.Fprintf(os.Stderr, "replay: %s:%d: bad event: %v\n", opts.TracePath, lineNo, err)
			continue
		}
		res.Events++

		findings := opts.Engine.Match(ev)
		if err := opts.Writer.Event(ev, findings); err != nil {
			return res, fmt.Errorf("replay: write event: %w", err)
		}
		matched := make(map[string]bool, len(findings))
		for _, fd := range findings {
			res.RuleHits[fd.RuleID]++
			matched[fd.RuleID] = true
		}

		alerts := opts.Scorer.Observe(ev, findings)
		for _, a := range alerts {
			res.Alerts++
			if err := opts.Writer.Alert(a, ev); err != nil {
				return res, fmt.Errorf("replay: write alert: %w", err)
			}
		}

		if ev.HasLabel() {
			res.Labelled++
			actual := ev.IsMalicious()
			res.Accuracy.Add(len(findings) > 0, actual)
			for _, id := range ruleIDs {
				acc := res.PerRule[id]
				acc.Add(matched[id], actual)
				res.PerRule[id] = acc
			}
		}
	}
	if err := sc.Err(); err != nil {
		return res, fmt.Errorf("replay: read trace: %w", err)
	}

	snap := sampler.Take(uint64(res.Events), uint64(res.Alerts), time.Now())
	snap.DecodeErrors = uint64(res.DecodeErrors)
	res.CPUPercent = snap.CPUPercent
	res.RSSKB = snap.RSSKB
	if opts.EmitStats {
		if err := opts.Writer.Stats(snap); err != nil {
			return res, fmt.Errorf("replay: write stats: %w", err)
		}
	}
	return res, nil
}

// FormatSummary renders the human readable replay summary.
func FormatSummary(res Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "replay: %d events, %d alerts, %.2f seconds\n",
		res.Events, res.Alerts, res.DurationMs/1000)
	if len(res.RuleHits) > 0 {
		ids := make([]string, 0, len(res.RuleHits))
		for id := range res.RuleHits {
			ids = append(ids, id)
		}
		sortStrings(ids)
		parts := make([]string, 0, len(ids))
		for _, id := range ids {
			parts = append(parts, fmt.Sprintf("%s=%d", id, res.RuleHits[id]))
		}
		fmt.Fprintf(&b, "rule hits: %s\n", strings.Join(parts, " "))
	}
	if res.Labelled > 0 {
		a := res.Accuracy
		fmt.Fprintf(&b, "accuracy on %d labelled events: precision=%.2f recall=%.2f f1=%.2f (tp=%d fp=%d fn=%d tn=%d)\n",
			res.Labelled, a.Precision(), a.Recall(), a.F1(), a.TP, a.FP, a.FN, a.TN)
	} else {
		b.WriteString("accuracy: no labelled events in trace (add \"label\":\"malicious\" or \"benign\")\n")
	}
	fmt.Fprintf(&b, "overhead (replay process): %.0f events/s, cpu=%.2f%%, rss=%d kB\n",
		res.EventsPerSec, res.CPUPercent, res.RSSKB)
	return b.String()
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
