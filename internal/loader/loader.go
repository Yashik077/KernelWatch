//go:build linux

// Package loader loads the eBPF object, attaches the KernelWatch probes and
// reads the event ring buffer.
package loader

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/Yashik077/kernelwatch/internal/events"
)

type Config struct {
	// ObjectPath is the compiled eBPF object (ebpf/kernelwatch.bpf.o).
	ObjectPath string
	// EnableLSM attaches the optional lsm/task_fix_setuid program. It is
	// skipped with a warning when the kernel has no BPF LSM support.
	EnableLSM bool
	// RingSizeKB overrides the size of the events ring buffer. Zero keeps
	// the size compiled into the object.
	RingSizeKB int
}

const lsmProbeName = "lsm_task_fix_setuid"

type probe struct {
	name   string // program (function) name in the object
	kind   string // tracepoint | kprobe | kretprobe
	group  string // tracepoint group
	tp     string // tracepoint name
	symbol string // kprobe symbol
}

var probes = []probe{
	{name: "trace_enter_execve", kind: "tracepoint", group: "syscalls", tp: "sys_enter_execve"},
	{name: "trace_enter_openat", kind: "tracepoint", group: "syscalls", tp: "sys_enter_openat"},
	{name: "trace_enter_unlinkat", kind: "tracepoint", group: "syscalls", tp: "sys_enter_unlinkat"},
	{name: "trace_enter_connect", kind: "tracepoint", group: "syscalls", tp: "sys_enter_connect"},
	{name: "trace_inet_sock_set_state", kind: "tracepoint", group: "sock", tp: "inet_sock_set_state"},
	{name: "kprobe_cap_capable", kind: "kprobe", symbol: "cap_capable"},
	{name: "kretprobe_cap_capable", kind: "kretprobe", symbol: "cap_capable"},
	{name: "trace_module_load", kind: "tracepoint", group: "module", tp: "module_load"},
}

type Collector struct {
	coll   *ebpf.Collection
	links  []link.Link
	reader *ringbuf.Reader
	boot   time.Time

	decodeErrs uint64
	lsmEnabled bool
	lsmSkipped string
}

// DecodeErrors returns the number of samples that could not be decoded.
func (c *Collector) DecodeErrors() uint64 { return c.decodeErrs }

func New(cfg Config) (*Collector, error) {
	spec, err := ebpf.LoadCollectionSpec(cfg.ObjectPath)
	if err != nil {
		return nil, fmt.Errorf("loader: read %s: %w", cfg.ObjectPath, err)
	}
	if cfg.RingSizeKB > 0 {
		ringMap, ok := spec.Maps["events"]
		if !ok {
			return nil, fmt.Errorf("loader: object has no 'events' map")
		}
		ringMap.MaxEntries = uint32(cfg.RingSizeKB) * 1024
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("loader: load collection: %w", err)
	}
	c := &Collector{coll: coll}
	for _, p := range probes {
		prog, ok := coll.Programs[p.name]
		if !ok {
			c.Close()
			return nil, fmt.Errorf("loader: program %q missing", p.name)
		}
		var l link.Link
		switch p.kind {
		case "tracepoint":
			l, err = link.Tracepoint(p.group, p.tp, prog, nil)
		case "kprobe":
			l, err = link.Kprobe(p.symbol, prog, nil)
		case "kretprobe":
			l, err = link.Kretprobe(p.symbol, prog, nil)
		default:
			err = fmt.Errorf("unknown probe kind %q", p.kind)
		}
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("loader: attach %s: %w", p.name, err)
		}
		c.links = append(c.links, l)
	}
	if cfg.EnableLSM {
		if err := c.attachLSM(); err != nil {
			// LSM is optional: remember why it was skipped and continue.
			c.lsmSkipped = err.Error()
		}
	}

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("loader: ring buffer: %w", err)
	}
	c.reader = rd
	c.boot = bootTime()
	return c, nil
}

func (c *Collector) attachLSM() error {
	if !lsmSupported() {
		return fmt.Errorf("kernel has no BPF LSM support (needs CONFIG_BPF_LSM=y and lsm=...,bpf on the cmdline)")
	}
	prog, ok := c.coll.Programs[lsmProbeName]
	if !ok {
		return fmt.Errorf("program %q missing from object", lsmProbeName)
	}
	l, err := link.AttachLSM(link.LSMOptions{Program: prog})
	if err != nil {
		return fmt.Errorf("attach %s: %w", lsmProbeName, err)
	}
	c.links = append(c.links, l)
	c.lsmEnabled = true
	return nil
}

// lsmSupported reports whether the kernel has BPF LSM enabled.
func lsmSupported() bool {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, name := range strings.Split(strings.TrimSpace(string(data)), ",") {
		if name == "bpf" {
			return true
		}
	}
	return false
}

// LSMEnabled reports whether the optional LSM probe is attached.
func (c *Collector) LSMEnabled() bool { return c.lsmEnabled }

// LSMSkipped returns the reason why the LSM probe was not attached, or "".
func (c *Collector) LSMSkipped() string { return c.lsmSkipped }

// bootTime returns the wall clock time of boot (realtime minus monotonic).
func bootTime() time.Time {
	var real, mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_REALTIME, &real); err != nil {
		return time.Now()
	}
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return time.Now()
	}
	return time.Unix(real.Sec, real.Nsec).Add(-time.Duration(mono.Sec)*time.Second - time.Duration(mono.Nsec))
}

// Read blocks until the next valid event arrives. Samples that fail to
// decode are counted and skipped.
func (c *Collector) Read() (events.Event, error) {
	for {
	rec, err := c.reader.Read()
	if err != nil {
		return events.Event{}, err
	}
	ev, err := events.Decode(rec.RawSample)
	if err != nil {
		c.decodeErrs++
		if c.decodeErrs <= 3 {
			fmt.Fprintf(os.Stderr, "loader: decode error: %v (sample size %d)\n", err, len(rec.RawSample))
		}
		continue
	}
	ev.TsNs = c.boot.Add(time.Duration(ev.TsNs)).UnixNano()
	return ev, nil
	}
}

// Close closes the reader, detaches the probes and frees the maps.
func (c *Collector) Close() error {
	if c.reader != nil {
		c.reader.Close()
	}
	for i := len(c.links) - 1; i >= 0; i-- {
		c.links[i].Close()
	}
	c.links = nil
	if c.coll != nil {
		c.coll.Close()
	}
	return nil
}
