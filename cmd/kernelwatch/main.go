// Command kernelwatch is the KernelWatch CLI.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/Yashik077/kernelwatch/internal/loader"
	"github.com/Yashik077/kernelwatch/internal/metrics"
	"github.com/Yashik077/kernelwatch/internal/output"
	"github.com/Yashik077/kernelwatch/internal/replay"
	"github.com/Yashik077/kernelwatch/internal/rules"
	"github.com/Yashik077/kernelwatch/internal/score"
	"github.com/Yashik077/kernelwatch/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kernelwatch <run|replay|version> [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		os.Exit(cmdRun(os.Args[2:]))
	case "replay":
		os.Exit(cmdReplay(os.Args[2:]))
	case "version":
		fmt.Println("kernelwatch " + version.Version)
	default:
		fmt.Fprintf(os.Stderr, "kernelwatch: unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

func cmdReplay(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	trace := fs.String("trace", "testdata/trace_attack.jsonl", "JSONL event trace to replay")
	rulesPath := fs.String("rules", "rules/default.yaml", "rule file")
	format := fs.String("format", "text", "output format: json or text")
	outPath := fs.String("out", "-", "output file (- = stdout)")
	threshold := fs.Int("threshold", 70, "alert score threshold")
	window := fs.Duration("window", 60*time.Second, "score accumulation window")
	cooldown := fs.Duration("cooldown", 30*time.Second, "minimum time between alerts per pid")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	engine, err := rules.LoadFile(*rulesPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelwatch replay:", err)
		return 1
	}
	w, err := output.Open(*outPath, *format)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelwatch replay:", err)
		return 1
	}
	defer w.Close()
	scorer := score.New(score.Config{Threshold: *threshold, Window: *window, Cooldown: *cooldown})
	res, err := replay.Run(replay.Options{
		TracePath: *trace, Engine: engine, Scorer: scorer, Writer: w, EmitStats: true,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelwatch replay:", err)
		return 1
	}
	fmt.Fprint(os.Stderr, replay.FormatSummary(res))
	return 0
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	obj := fs.String("obj", "ebpf/kernelwatch.bpf.o", "compiled eBPF object")
	rulesPath := fs.String("rules", "rules/default.yaml", "rule file")
	format := fs.String("format", "text", "output format: json or text")
	outPath := fs.String("out", "-", "output file (- = stdout)")
	threshold := fs.Int("threshold", 70, "alert score threshold")
	window := fs.Duration("window", 60*time.Second, "score accumulation window")
	cooldown := fs.Duration("cooldown", 30*time.Second, "minimum time between alerts per pid")
	enableLSM := fs.Bool("lsm", false, "attach the optional LSM task_fix_setuid probe")
	ringKB := fs.Int("ring-kb", 0, "override ring buffer size in KiB (0 = object default)")
	statsInterval := fs.Duration("stats-interval", 5*time.Second, "overhead stats interval (0 = off)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	engine, err := rules.LoadFile(*rulesPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelwatch:", err)
		return 1
	}
	w, err := output.Open(*outPath, *format)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelwatch:", err)
		return 1
	}
	defer w.Close()
	coll, err := loader.New(loader.Config{ObjectPath: *obj, EnableLSM: *enableLSM, RingSizeKB: *ringKB})
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelwatch:", err)
		return 1
	}
	defer coll.Close()

	_ = statsInterval
	_ = cooldown
	sampler := metrics.NewSampler()
	scorer := score.New(score.Config{Threshold: *threshold, Window: *window, Cooldown: *cooldown})
	fmt.Fprintln(os.Stderr, "kernelwatch: collecting, press Ctrl-C to stop")
	var eventsTotal uint64
	for {
		ev, err := coll.Read()
		if err != nil {
			if !errors.Is(err, ringbuf.ErrClosed) {
				fmt.Fprintln(os.Stderr, "kernelwatch: read:", err)
			}
			break
		}
		eventsTotal++
		if eventsTotal%1000 == 0 {
			snap := sampler.Take(eventsTotal, scorer.Alerts(), time.Now())
			if err := w.Stats(snap); err != nil {
				fmt.Fprintln(os.Stderr, "kernelwatch:", err)
			}
			fmt.Fprintf(os.Stderr, "kernelwatch: %s\n", metrics.FormatSnapshot(snap))
		}
		findings := engine.Match(ev)
		if err := w.Event(ev, findings); err != nil {
			fmt.Fprintln(os.Stderr, "kernelwatch:", err)
			break
		}
		for _, a := range scorer.Observe(ev, findings) {
			if err := w.Alert(a, ev); err != nil {
				fmt.Fprintln(os.Stderr, "kernelwatch:", err)
			}
		}
	}
	return 0
}
