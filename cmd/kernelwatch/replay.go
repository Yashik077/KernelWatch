package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Yashik077/kernelwatch/internal/output"
	"github.com/Yashik077/kernelwatch/internal/replay"
	"github.com/Yashik077/kernelwatch/internal/score"
)

func cmdReplay(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	trace := fs.String("trace", "testdata/trace_attack.jsonl", "JSONL event trace to replay")
	rulesPath := fs.String("rules", "rules/default.yaml", "rule file (missing file falls back to built-in rules)")
	format := fs.String("format", "text", "output format: json or text")
	outPath := fs.String("out", "-", "output file for records (- = stdout)")
	threshold := fs.Int("threshold", 70, "alert score threshold")
	window := fs.Duration("window", 60*time.Second, "score accumulation window")
	cooldown := fs.Duration("cooldown", 30*time.Second, "minimum time between alerts per pid")
	emitStats := fs.Bool("stats", true, "append a stats record at the end of the output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	engine, err := loadEngineOrBuiltin(*rulesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kernelwatch replay: %v\n", err)
		return 1
	}
	w, err := output.Open(*outPath, *format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kernelwatch replay: %v\n", err)
		return 1
	}
	defer w.Close()

	scorer := score.New(score.Config{Threshold: *threshold, Window: *window, Cooldown: *cooldown})
	res, err := replay.Run(replay.Options{
		TracePath: *trace,
		Engine:    engine,
		Scorer:    scorer,
		Writer:    w,
		EmitStats: *emitStats,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "kernelwatch replay: %v\n", err)
		return 1
	}
	// The summary goes to stderr so that stdout stays machine readable
	// (JSON Lines when -format json -out -).
	fmt.Fprint(os.Stderr, replay.FormatSummary(res))
	return 0
}
