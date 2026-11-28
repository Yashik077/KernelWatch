//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/Yashik077/kernelwatch/internal/events"
	"github.com/Yashik077/kernelwatch/internal/loader"
	"github.com/Yashik077/kernelwatch/internal/metrics"
	"github.com/Yashik077/kernelwatch/internal/output"
	"github.com/Yashik077/kernelwatch/internal/rules"
	"github.com/Yashik077/kernelwatch/internal/score"
)

func init() { runCollector = cmdRun }

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	obj := fs.String("obj", "ebpf/kernelwatch.bpf.o", "compiled eBPF object")
	rulesPath := fs.String("rules", "rules/default.yaml", "rule file (missing file falls back to built-in rules)")
	format := fs.String("format", "json", "output format: json or text")
	outPath := fs.String("out", "-", "output file for events/alerts (- = stdout)")
	duration := fs.Duration("duration", 0, "stop after this duration (0 = run until SIGINT/SIGTERM)")
	enableLSM := fs.Bool("lsm", false, "attach the optional LSM task_fix_setuid probe (needs BPF LSM)")
	ringKB := fs.Int("ring-kb", 0, "override ring buffer size in KiB (0 = object default 8192)")
	threshold := fs.Int("threshold", 70, "alert score threshold")
	window := fs.Duration("window", 60*time.Second, "score accumulation window")
	cooldown := fs.Duration("cooldown", 30*time.Second, "minimum time between alerts per pid")
	statsInterval := fs.Duration("stats-interval", 5*time.Second, "overhead stats interval (0 = off)")
	statsOut := fs.String("stats-out", "", "also write stats records to this JSONL file")
	quiet := fs.Bool("quiet", false, "do not print stats lines to stderr")
	emitEvents := fs.Bool("events", true, "write every event record (false = findings and alerts only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	engine, err := loadEngineOrBuiltin(*rulesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kernelwatch run: %v\n", err)
		return 1
	}
	w, err := output.Open(*outPath, *format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kernelwatch run: %v\n", err)
		return 1
	}
	defer w.Close()

	var statsW *output.Writer
	if *statsOut != "" {
		statsW, err = output.Open(*statsOut, "json")
		if err != nil {
			fmt.Fprintf(os.Stderr, "kernelwatch run: %v\n", err)
			return 1
		}
		defer statsW.Close()
	}

	coll, err := loader.New(loader.Config{
		ObjectPath: *obj,
		EnableLSM:  *enableLSM,
		RingSizeKB: *ringKB,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "kernelwatch run: %v\n", err)
		return 1
	}
	defer coll.Close()

	fmt.Fprintf(os.Stderr, "kernelwatch: attached %d probes (%s)\n",
		len(coll.Attached()), strings.Join(coll.Attached(), ", "))
	if coll.LSMEnabled() {
		fmt.Fprintln(os.Stderr, "kernelwatch: optional LSM probe attached (task_fix_setuid)")
	} else if *enableLSM {
		fmt.Fprintf(os.Stderr, "kernelwatch: LSM probe skipped: %s\n", coll.LSMSkipped())
	}
	fmt.Fprintf(os.Stderr, "kernelwatch: %d rules loaded, threshold=%d window=%s cooldown=%s\n",
		engine.Len(), *threshold, *window, *cooldown)

	scorer := score.New(score.Config{Threshold: *threshold, Window: *window, Cooldown: *cooldown})
	sampler := metrics.NewSampler()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}

	type readResult struct {
		ev  events.Event
		err error
	}
	ch := make(chan readResult, 256)
	go func() {
		for {
			ev, err := coll.Read()
			select {
			case ch <- readResult{ev: ev, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	var statsC <-chan time.Time
	if *statsInterval > 0 {
		ticker := time.NewTicker(*statsInterval)
		defer ticker.Stop()
		statsC = ticker.C
	}

	start := time.Now()
	var eventsTotal, alertsTotal uint64
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-statsC:
			snap := sampler.Take(eventsTotal, alertsTotal, time.Now())
			snap.DecodeErrors = coll.DecodeErrors()
			if err := w.Stats(snap); err != nil {
				fmt.Fprintf(os.Stderr, "kernelwatch run: write stats: %v\n", err)
			}
			if statsW != nil {
				if err := statsW.Stats(snap); err != nil {
					fmt.Fprintf(os.Stderr, "kernelwatch run: write stats file: %v\n", err)
				}
			}
			if !*quiet {
				fmt.Fprintf(os.Stderr, "kernelwatch: stats %s\n", metrics.FormatSnapshot(snap))
			}
		case r := <-ch:
			if r.err != nil {
				if !errors.Is(r.err, ringbuf.ErrClosed) {
					fmt.Fprintf(os.Stderr, "kernelwatch run: ring buffer: %v\n", r.err)
				}
				break loop
			}
			ev := r.ev
			eventsTotal++
			findings := engine.Match(ev)
			if *emitEvents || len(findings) > 0 {
				if err := w.Event(ev, findings); err != nil {
					fmt.Fprintf(os.Stderr, "kernelwatch run: write event: %v\n", err)
					break loop
				}
			}
			for _, a := range scorer.Observe(ev, findings) {
				alertsTotal++
				if err := w.Alert(a, ev); err != nil {
					fmt.Fprintf(os.Stderr, "kernelwatch run: write alert: %v\n", err)
				}
			}
		}
	}

	coll.Close()
	fmt.Fprintf(os.Stderr, "kernelwatch: stopped after %s: %d events, %d alerts, %d decode errors\n",
		time.Since(start).Round(time.Second), eventsTotal, alertsTotal, coll.DecodeErrors())
	return 0
}

// loadEngineOrBuiltin loads a rule file, or falls back to the built-in
// rules if the file does not exist.
func loadEngineOrBuiltin(path string) (*rules.Engine, error) {
	if path == "" {
		return rules.LoadBuiltin(), nil
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "kernelwatch: rule file %s not found, using built-in rules\n", path)
			return rules.LoadBuiltin(), nil
		}
		return nil, err
	}
	return rules.LoadFile(path)
}
