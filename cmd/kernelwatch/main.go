// Command kernelwatch is the KernelWatch CLI.
package main

import (
	"fmt"
	"os"

	"github.com/Yashik077/kernelwatch/internal/loader"
)

func main() {
	obj := "ebpf/kernelwatch.bpf.o"
	if len(os.Args) > 1 {
		obj = os.Args[1]
	}
	coll, err := loader.New(loader.Config{ObjectPath: obj})
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelwatch:", err)
		os.Exit(1)
	}
	defer coll.Close()

	fmt.Println("attached, waiting for events (Ctrl-C to stop)")
	for {
		ev, err := coll.Read()
		if err != nil {
			fmt.Fprintln(os.Stderr, "kernelwatch:", err)
			break
		}
		fmt.Printf("%s pid=%d ppid=%d uid=%d comm=%s %s\n",
			ev.Type, ev.PID, ev.PPID, ev.UID, ev.Comm, ev.Summary())
	}
}
