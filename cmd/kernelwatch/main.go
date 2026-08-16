package main

import (
	"fmt"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/Yashik077/kernelwatch/internal/events"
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

	l, err := link.Tracepoint("syscalls", "sys_enter_execve", coll.Programs["trace_enter_execve"], nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "attach:", err)
		os.Exit(1)
	}
	defer l.Close()

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		fmt.Fprintln(os.Stderr, "ringbuf:", err)
		os.Exit(1)
	}
	defer rd.Close()

	fmt.Println("attached, waiting for exec events")
	for {
		rec, err := rd.Read()
		if err != nil {
			fmt.Fprintln(os.Stderr, "read:", err)
			break
		}
		ev, err := events.Decode(rec.RawSample)
		if err != nil {
			fmt.Fprintln(os.Stderr, "decode:", err)
			continue
		}
		fmt.Printf("exec pid=%d ppid=%d uid=%d comm=%s file=%s argv=%s\n",
			ev.PID, ev.PPID, ev.UID, ev.Comm, ev.Filename, ev.Argv)
	}
}
