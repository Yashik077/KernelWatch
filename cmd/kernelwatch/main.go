package main

import (
	"fmt"
	"os"
	"os/signal"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func main() {
	obj := "ebpf/kernelwatch.bpf.o"
	if len(os.Args) > 1 {
		obj = os.Args[1]
	}
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load spec:", err)
		os.Exit(1)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load collection:", err)
		os.Exit(1)
	}
	defer coll.Close()

	prog, ok := coll.Programs["hello_execve"]
	if !ok {
		fmt.Fprintln(os.Stderr, "hello_execve program not found")
		os.Exit(1)
	}
	l, err := link.Tracepoint("syscalls", "sys_enter_execve", prog, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "attach:", err)
		os.Exit(1)
	}
	defer l.Close()

	fmt.Println("attached, Ctrl-C to stop (tracing output: cat /sys/kernel/debug/tracing/trace_pipe)")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	select {
	case <-sig:
	case <-time.After(10 * time.Second):
	}
}
