// Command kernelwatch is the KernelWatch CLI: a live eBPF collector (Linux),
// a replay mode for recorded traces, and rule management commands.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/Yashik077/kernelwatch/internal/rules"
	"github.com/Yashik077/kernelwatch/internal/version"
)

// runCollector is implemented in run_linux.go (live eBPF collector) and
// stubbed in run_other.go for non-Linux platforms.
var runCollector func(args []string) int

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "run":
		return runCollector(args[1:])
	case "replay":
		return cmdReplay(args[1:])
	case "rules":
		return cmdRules(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("%s %s\n", version.Name, version.Version)
		return 0
	case "help", "-h", "--help":
		usage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "kernelwatch: unknown command %q\n\n", args[0])
		usage(os.Stderr)
		return 2
	}
}

func usage(w *os.File) {
	fmt.Fprintf(w, `%s %s - educational eBPF EDR

usage: kernelwatch <command> [flags]

commands:
  run       start the live collector (Linux only, needs root)
  replay    run a recorded JSONL event trace through rules and scoring
  rules     list the rules of a rule file (or the built-in rules)
  version   print the version
  help      show this help

Run "kernelwatch <command> -h" for the flags of a command.
`, version.Name, version.Version)
}

func cmdRules(args []string) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "rule file (empty = built-in rules)")
	format := fs.String("format", "table", "output format: table or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	engine, err := loadEngine(*rulesPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kernelwatch rules: %v\n", err)
		return 1
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(engine.Rules()); err != nil {
			fmt.Fprintf(os.Stderr, "kernelwatch rules: %v\n", err)
			return 1
		}
	case "table":
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSEVERITY\tSCORE\tTYPE\tTITLE")
		for _, r := range engine.Rules() {
			typ := r.Match.Type
			if typ == "" {
				typ = "*"
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", r.ID, r.Severity, r.Score, typ, r.Title)
		}
		tw.Flush()
	default:
		fmt.Fprintf(os.Stderr, "kernelwatch rules: unknown format %q (want table or json)\n", *format)
		return 2
	}
	return 0
}

// loadEngine loads the rule file at path, or the embedded rules when path is
// empty. A missing file is only an error if path was given explicitly.
func loadEngine(path string) (*rules.Engine, error) {
	if path == "" {
		return rules.LoadBuiltin(), nil
	}
	return rules.LoadFile(path)
}
