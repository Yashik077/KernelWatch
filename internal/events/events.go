// Package events defines the KernelWatch event model and the decoder for
// the raw samples produced by the eBPF programs (see ebpf/kernelwatch.h).
package events

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Type identifies the kind of event. The numeric values match the
// KW_EVENT_* defines in ebpf/kernelwatch.h.
type Type uint32

const (
	TypeUnknown    Type = 0
	TypeExec       Type = 1
	TypeFileOpen   Type = 2
	TypeFileUnlink Type = 3
)

// String returns the short name of the event type.
func (t Type) String() string {
	switch t {
	case TypeExec:
		return "exec"
	case TypeFileOpen:
		return "open"
	case TypeFileUnlink:
		return "unlink"
	default:
		return "unknown"
	}
}

const (
	HeaderSize = 32
	ExecSize   = 368 // header(32) + comm[16] + filename[128] + argv[192]
	FileSize   = 304 // header(32) + comm[16] + path[256]
)

var (
	ErrShortSample = errors.New("events: sample shorter than event layout")
	ErrUnknownType = errors.New("events: unknown event type")
)

// Event is the user-space representation of one kernel event.
type Event struct {
	Type  Type   `json:"type"`
	TsNs  int64  `json:"ts_ns"`
	PID   uint32 `json:"pid"`
	PPID  uint32 `json:"ppid"`
	UID   uint32 `json:"uid"`
	Ret   int32  `json:"ret,omitempty"`
	Flags uint32 `json:"flags,omitempty"`

	Comm string `json:"comm,omitempty"`

	Filename string `json:"filename,omitempty"`
	Argv     string `json:"argv,omitempty"`

	Path string `json:"path,omitempty"`
}

// Summary returns a one-line human description of the event.
func (e Event) Summary() string {
	switch e.Type {
	case TypeExec:
		if e.Argv != "" {
			return fmt.Sprintf("exec %s (argv0=%s)", e.Filename, e.Argv)
		}
		return fmt.Sprintf("exec %s", e.Filename)
	case TypeFileOpen, TypeFileUnlink:
		return fmt.Sprintf("%s %s", e.Type, e.Path)
	default:
		return "unknown event"
	}
}

// Decode turns one raw ring buffer sample into an Event. Every read is
// bounds checked against the length of the sample.
func Decode(raw []byte) (Event, error) {
	if len(raw) < HeaderSize {
		return Event{}, fmt.Errorf("%w: header needs %d bytes, got %d", ErrShortSample, HeaderSize, len(raw))
	}
	// (kept the explicit sizes so decode errors point at the struct)
	le := binary.LittleEndian
	ev := Event{
		Type:  Type(le.Uint32(raw[0:4])),
		PID:   le.Uint32(raw[4:8]),
		PPID:  le.Uint32(raw[8:12]),
		UID:   le.Uint32(raw[12:16]),
		TsNs:  int64(le.Uint64(raw[16:24])),
		Ret:   int32(le.Uint32(raw[24:28])),
		Flags: le.Uint32(raw[28:32]),
	}
	switch ev.Type {
	case TypeExec:
		if err := need(raw, ExecSize); err != nil {
			return Event{}, err
		}
		ev.Comm = cString(raw[32:48])
		ev.Filename = cString(raw[48:176])
		ev.Argv = cString(raw[176:368])
	case TypeFileOpen, TypeFileUnlink:
		if err := need(raw, FileSize); err != nil {
			return Event{}, err
		}
		ev.Comm = cString(raw[32:48])
		ev.Path = cString(raw[48:304])
	default:
		return Event{}, fmt.Errorf("%w: %d", ErrUnknownType, uint32(ev.Type))
	}
	return ev, nil
}

func need(raw []byte, size int) error {
	if len(raw) < size {
		return fmt.Errorf("%w: need %d bytes, got %d", ErrShortSample, size, len(raw))
	}
	return nil
}

// CapName returns the Linux capability name for a capability number.
func CapName(cap int32) string {
	names := []string{
		"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER",
		"CAP_FSETID", "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP",
		"CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST",
		"CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
		"CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE",
		"CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE",
		"CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD",
		"CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP",
		"CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
		"CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF",
		"CAP_CHECKPOINT_RESTORE",
	}
	if cap >= 0 && int(cap) < len(names) {
		return names[cap]
	}
	return "CAP_UNKNOWN"
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// Net constants and decode helpers are extended as probes are added.
