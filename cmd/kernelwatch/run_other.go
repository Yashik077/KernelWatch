//go:build !linux

package main

import (
	"fmt"
	"os"

	"github.com/Yashik077/kernelwatch/internal/rules"
)

func init() {
	runCollector = func(args []string) int {
		fmt.Fprintln(os.Stderr, "kernelwatch: the live collector needs Linux with eBPF support")
		fmt.Fprintln(os.Stderr, "kernelwatch: on this platform, use `kernelwatch replay` on a recorded trace instead")
		return 1
	}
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
