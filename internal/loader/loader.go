//go:build linux

// Package loader loads the eBPF object, attaches the KernelWatch probes and
// reads the event ring buffer. It only builds on Linux.
package loader

import (
	"errors"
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

// Config controls which probes are attached and how big the ring buffer is.
type Config struct {
	// ObjectPath is the compiled eBPF object (ebpf/kernelwatch.bpf.o).
	ObjectPath string
	// EnableLSM attaches the optional lsm/task_fix_setuid program. It is
	// skipped with a warning when the kernel has no BPF LSM support.
	EnableLSM bool
	// RingSizeKB overrides the size of the events ring buffer. Zero keeps
	// the size compiled into the object (8192 KiB).
	RingSizeKB int
}

// probe describes one program of the object and where it attaches.
type probe struct {
	name string // program (function) name in the object
	kind string // tracepoint | kprobe | kretprobe | lsm
	// tracepoint only
	group string
	tp    string
	// kprobe / kretprobe only
	symbol string
}

// probes lists every program in ebpf/kernelwatch.bpf.c except the LSM hook,
// which is attached separately.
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

const lsmProbeName = "lsm_task_fix_setuid"

// Collector owns the loaded collection, the attached links and the ring
// buffer reader.
type Collector struct {
	coll   *ebpf.Collection
	links  []link.Link
	reader *ringbuf.Reader

	bootTime   time.Time
	attached   []string
	lsmEnabled bool
	lsmSkipped string
	decodeErrs uint64
	closed     bool
}

// New loads the object, attaches the probes and opens the ring buffer.
// It needs root (or CAP_BPF + CAP_PERFMON + CAP_SYS_ADMIN on newer kernels).
func New(cfg Config) (*Collector, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("loader: kernelwatch needs root (try: sudo kernelwatch run)")
	}
	if cfg.ObjectPath == "" {
		return nil, errors.New("loader: object path is empty")
	}

	spec, err := ebpf.LoadCollectionSpec(cfg.ObjectPath)
	if err != nil {
		return nil, fmt.Errorf("loader: read %s: %w (did you run `make bpf`?)", cfg.ObjectPath, err)
	}
	if cfg.RingSizeKB > 0 {
		ringMap, ok := spec.Maps["events"]
		if !ok {
			return nil, errors.New("loader: object has no 'events' map")
		}
		ringMap.MaxEntries = uint32(cfg.RingSizeKB) * 1024
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("loader: load eBPF collection: %w", err)
	}

	c := &Collector{coll: coll}
	if err := c.attachAll(cfg); err != nil {
		c.Close()
		return nil, err
	}

	ringMap, ok := coll.Maps["events"]
	if !ok {
		c.Close()
		return nil, errors.New("loader: object has no 'events' map")
	}
	rd, err := ringbuf.NewReader(ringMap)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("loader: open ring buffer: %w", err)
	}
	c.reader = rd
	c.bootTime = bootTime()
	return c, nil
}

func (c *Collector) attachAll(cfg Config) error {
	for _, p := range probes {
		prog, ok := c.coll.Programs[p.name]
		if !ok {
			return fmt.Errorf("loader: program %q missing from object", p.name)
		}
		var (
			l   link.Link
			err error
		)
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
			return fmt.Errorf("loader: attach %s (%s %s/%s): %w", p.name, p.kind, p.group, p.tpOrSymbol(), err)
		}
		c.links = append(c.links, l)
		c.attached = append(c.attached, p.name)
	}

	if cfg.EnableLSM {
		if err := c.attachLSM(); err != nil {
			// LSM is optional: remember why it was skipped and continue.
			c.lsmSkipped = err.Error()
		}
	}
	return nil
}

func (p probe) tpOrSymbol() string {
	if p.kind == "tracepoint" {
		return p.tp
	}
	return p.symbol
}

func (c *Collector) attachLSM() error {
	if !lsmSupported() {
		return errors.New("kernel has no BPF LSM support (needs CONFIG_BPF_LSM=y and lsm=...,bpf on the cmdline)")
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
	c.attached = append(c.attached, lsmProbeName)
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

// bootTime returns the wall clock time at which the system booted, derived
// from CLOCK_REALTIME minus CLOCK_MONOTONIC. Event timestamps from the kernel
// (bpf_ktime_get_ns, monotonic) are added to this value.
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
// decode are counted and skipped. When Close is called, Read returns
// ringbuf.ErrClosed.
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
		// kernel monotonic -> wall clock
		ev.TsNs = c.bootTime.Add(time.Duration(ev.TsNs)).UnixNano()
		return ev, nil
	}
}

// Attached returns the names of the attached probes.
func (c *Collector) Attached() []string { return append([]string(nil), c.attached...) }

// LSMEnabled reports whether the optional LSM probe is attached.
func (c *Collector) LSMEnabled() bool { return c.lsmEnabled }

// LSMSkipped returns the reason why the LSM probe was not attached, or "".
func (c *Collector) LSMSkipped() string { return c.lsmSkipped }

// DecodeErrors returns the number of ring buffer samples that could not be
// decoded.
func (c *Collector) DecodeErrors() uint64 { return c.decodeErrs }

// Close closes the ring buffer, detaches all probes and frees the maps.
// It is safe to call more than once.
func (c *Collector) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true

	var firstErr error
	if c.reader != nil {
		if err := c.reader.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for i := len(c.links) - 1; i >= 0; i-- {
		if err := c.links[i].Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	c.links = nil
	if c.coll != nil {
		c.coll.Close()
	}
	return firstErr
}
