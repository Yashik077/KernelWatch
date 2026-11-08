// Package events defines the KernelWatch event model and the decoder for
// the raw samples produced by the eBPF programs (see ebpf/kernelwatch.h).
package events

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"
)

// Type identifies the kind of event. The numeric values match the
// KW_EVENT_* defines in ebpf/kernelwatch.h and must not change.
type Type uint32

const (
	TypeUnknown    Type = 0
	TypeExec       Type = 1
	TypeFileOpen   Type = 2
	TypeFileCreate Type = 3
	TypeFileUnlink Type = 4
	TypeNetConnect Type = 5
	TypeNetAccept  Type = 6
	TypeCapCheck   Type = 7
	TypeModuleLoad Type = 8
	TypePrivChange Type = 9
)

var typeNames = map[Type]string{
	TypeExec:       "exec",
	TypeFileOpen:   "open",
	TypeFileCreate: "create",
	TypeFileUnlink: "unlink",
	TypeNetConnect: "connect",
	TypeNetAccept:  "accept",
	TypeCapCheck:   "cap",
	TypeModuleLoad: "module",
	TypePrivChange: "priv",
}

var nameTypes = map[string]Type{
	"exec":    TypeExec,
	"open":    TypeFileOpen,
	"create":  TypeFileCreate,
	"unlink":  TypeFileUnlink,
	"connect": TypeNetConnect,
	"accept":  TypeNetAccept,
	"cap":     TypeCapCheck,
	"module":  TypeModuleLoad,
	"priv":    TypePrivChange,
}

// String returns the short name of the event type ("exec", "open", ...).
func (t Type) String() string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return "unknown"
}

// ParseType maps a type name back to its Type value.
func ParseType(s string) (Type, error) {
	if t, ok := nameTypes[s]; ok {
		return t, nil
	}
	return TypeUnknown, fmt.Errorf("events: unknown event type %q", s)
}

// MarshalJSON writes the type as its short name instead of a number.
func (t Type) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.String())
}

// UnmarshalJSON accepts the short name ("exec") or the numeric value.
func (t *Type) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		parsed, err := ParseType(s)
		if err != nil {
			return err
		}
		*t = parsed
		return nil
	}
	var n uint32
	if err := json.Unmarshal(data, &n); err != nil {
		return fmt.Errorf("events: cannot decode type %s", string(data))
	}
	*t = Type(n)
	return nil
}

// Sizes of the binary records emitted by the eBPF programs.
const (
	HeaderSize = 32
	ExecSize   = 368
	FileSize   = 304
	NetSize    = 72
	CapSize    = 56
	ModuleSize = 104
	PrivSize   = 56
)

var (
	// ErrShortSample means the ring buffer sample is smaller than the
	// layout of its event type. Usually a sign of a struct mismatch
	// between kernel and user space.
	ErrShortSample = errors.New("events: sample shorter than event layout")
	// ErrUnknownType means the type field does not match a known probe.
	ErrUnknownType = errors.New("events: unknown event type")
)

// Event is the user-space representation of one kernel event. Only the
// fields that make sense for the event type are filled in; a single struct
// keeps the JSON output and the rule engine simple.
type Event struct {
	Type Type   `json:"type"`
	TsNs int64  `json:"ts_ns"` // wall clock, unix nanoseconds
	PID  uint32 `json:"pid"`
	PPID uint32 `json:"ppid"`
	UID  uint32 `json:"uid"`
	Ret  int32  `json:"ret,omitempty"`
	// Flags holds open(2) flags, unlinkat flags or module taint flags.
	Flags uint32 `json:"flags,omitempty"`

	Comm string `json:"comm,omitempty"` // process name (comm)

	// exec events
	Filename string `json:"filename,omitempty"`
	Argv     string `json:"argv,omitempty"` // argv[0] only

	// file events (open / create / unlink)
	Path string `json:"path,omitempty"`

	// network events (connect / accept)
	Family uint16 `json:"family,omitempty"` // 2 = IPv4, 10 = IPv6
	Port   uint16 `json:"port,omitempty"`
	Addr   string `json:"addr,omitempty"`

	// capability events
	Cap int32 `json:"cap,omitempty"`

	// module events
	Module string `json:"module,omitempty"`

	// privilege change events (LSM task_fix_setuid)
	OldUID uint32 `json:"old_uid,omitempty"`
	NewUID uint32 `json:"new_uid,omitempty"`

	// Label is ground truth for replay traces: "malicious" or "benign".
	// The live collector never sets it.
	Label string `json:"label,omitempty"`
}

// Time returns the event timestamp as a time.Time.
func (e Event) Time() time.Time { return time.Unix(0, e.TsNs) }

// IsMalicious reports whether the replay label marks the event as an attack.
func (e Event) IsMalicious() bool {
	return e.Label == "malicious" || e.Label == "attack"
}

// HasLabel reports whether the event carries ground truth.
func (e Event) HasLabel() bool {
	return e.Label == "malicious" || e.Label == "attack" || e.Label == "benign"
}

// Summary returns a one-line human description of the event. It is used by
// the text output format, the rule findings and the alerts.
func (e Event) Summary() string {
	switch e.Type {
	case TypeExec:
		if e.Argv != "" {
			return fmt.Sprintf("exec %s (argv0=%s)", e.Filename, e.Argv)
		}
		return fmt.Sprintf("exec %s", e.Filename)
	case TypeFileOpen, TypeFileCreate, TypeFileUnlink:
		return fmt.Sprintf("%s %s", e.Type, e.Path)
	case TypeNetConnect:
		return fmt.Sprintf("connect %s:%d", e.Addr, e.Port)
	case TypeNetAccept:
		return fmt.Sprintf("accept from %s to port %d", e.Addr, e.Port)
	case TypeCapCheck:
		return fmt.Sprintf("capable(CAP_%d) ret=%d", e.Cap, e.Ret)
	case TypeModuleLoad:
		return fmt.Sprintf("module_load %s (taint=0x%x)", e.Module, e.Flags)
	case TypePrivChange:
		return fmt.Sprintf("setuid %d -> %d", e.OldUID, e.NewUID)
	default:
		return "unknown event"
	}
}

// Decode turns one raw ring buffer sample into an Event. It follows the
// layout of the structs in ebpf/kernelwatch.h and never trusts the sample
// length: every read is bounds checked.
func Decode(raw []byte) (Event, error) {
	if len(raw) < HeaderSize {
		return Event{}, fmt.Errorf("%w: header needs %d bytes, got %d",
			ErrShortSample, HeaderSize, len(raw))
	}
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

	case TypeFileOpen, TypeFileCreate, TypeFileUnlink:
		if err := need(raw, FileSize); err != nil {
			return Event{}, err
		}
		ev.Comm = cString(raw[32:48])
		ev.Path = cString(raw[48:304])

	case TypeNetConnect, TypeNetAccept:
		if err := need(raw, NetSize); err != nil {
			return Event{}, err
		}
		ev.Comm = cString(raw[32:48])
		ev.Family = le.Uint16(raw[48:50])
		ev.Port = le.Uint16(raw[50:52])
		ev.Addr = ipString(ev.Family, raw[52:68])

	case TypeCapCheck:
		if err := need(raw, CapSize); err != nil {
			return Event{}, err
		}
		ev.Comm = cString(raw[32:48])
		ev.Cap = int32(le.Uint32(raw[48:52]))

	case TypeModuleLoad:
		if err := need(raw, ModuleSize); err != nil {
			return Event{}, err
		}
		ev.Comm = cString(raw[32:48])
		ev.Module = cString(raw[48:104])

	case TypePrivChange:
		if err := need(raw, PrivSize); err != nil {
			return Event{}, err
		}
		ev.Comm = cString(raw[32:48])
		ev.OldUID = le.Uint32(raw[48:52])
		ev.NewUID = le.Uint32(raw[52:56])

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

// cString returns the NUL terminated string at the start of b.
func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func ipString(family uint16, b []byte) string {
	switch family {
	case 2: // AF_INET
		return net.IP(b[:4]).String()
	case 10: // AF_INET6
		return net.IP(b[:16]).String()
	default:
		return ""
	}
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
	return "CAP_" + strconv.Itoa(int(cap))
}
